"""Count only verified client credentials. No resets, private links or sessions."""
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
from datetime import datetime, timezone

ENDPOINT = '127.0.0.1:10095'
DIRECTIONS = ('uplink', 'downlink')


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def clients(config):
    for inbound in config.get('inbounds', []):
        if inbound.get('protocol') == 'vless':
            for client in inbound.get('settings', {}).get('clients', []):
                yield inbound['tag'], client


def prepare(original):
    """Build a candidate. Never write a running configuration."""
    cfg = copy.deepcopy(original)
    if 'api' not in cfg:
        if any(i.get('port') == 10095 for i in cfg['inbounds']):
            raise ValueError('Local statistics port already used')
        cfg['api'] = {'tag': 'dkbox-stats', 'listen': ENDPOINT, 'services': ['StatsService']}
    api = cfg['api']
    if api.get('listen') != ENDPOINT or 'StatsService' not in api.get('services', []):
        raise ValueError('Incompatible statistics endpoint')
    cfg.setdefault('stats', {})
    level = cfg.setdefault('policy', {}).setdefault('levels', {}).setdefault('0', {})
    level.update(statsUserUplink=True, statsUserDownlink=True)
    labels = set()
    for tag, client in clients(cfg):
        if not client.get('email') and tag == 'pilot-raw':
            client['email'] = 'owner-raw@dkbox'
        label = client.get('email', '').lower()
        if not label or label in labels or client.get('level', 0) != 0:
            raise ValueError('Missing or ambiguous client label or unsupported level')
        labels.add(label)
    return cfg


def transit(config):
    return {digest(user['id']) for outbound in config.get('outbounds', [])
            for peer in outbound.get('settings', {}).get('vnext', [])
            for user in peer.get('users', [])}


def inventory(config):
    keys = [digest(client['id']) for _, client in clients(config)]
    if len(keys) != len(set(keys)):
        raise ValueError('Duplicate inbound identity')
    return {'inputs': keys, 'transit': sorted(transit(config))}


def plans(subscribers, cores):
    """Require a fleet-wide join. Exclude credentials also used by a relay."""
    seen, repeated, relays = set(), set(), set()
    for row in cores.values():
        incoming = set(row['inputs'])
        repeated.update(seen & incoming)
        seen.update(incoming)
        relays.update(row['transit'])
    ambiguous = (repeated | relays) & subscribers.keys()
    plans = {core: {key: subscribers[key] for key in row['inputs']
                    if key in subscribers and key not in ambiguous}
             for core, row in cores.items()}
    return plans, {'shared': len(ambiguous), 'missing': len(subscribers.keys()-seen)}


def bind(config, plan):
    """Fail closed on identity drift. Discard internal users before grouping."""
    flags = config.get('policy', {}).get('levels', {}).get('0', {})
    api = config.get('api', {})
    if ('stats' not in config or api.get('listen') != ENDPOINT
            or 'StatsService' not in api.get('services', [])
            or not all(flags.get(k) is True for k in ('statsUserUplink', 'statsUserDownlink'))):
        raise ValueError('Statistics not prepared')
    allowed = {}
    if set(plan) & transit(config):
        raise ValueError('Transit collision')
    labels = set()
    for _, client in clients(config):
        label = client.get('email', '').lower()
        if label and label in labels:
            raise ValueError('Ambiguous label')
        labels.add(label)
        key = digest(client['id'])
        if key in plan:
            subject = plan[key]
            if not re.fullmatch('[a-f0-9]{64}', subject):
                raise ValueError('Expected opaque subject')
            if not label or client.get('level', 0) != 0:
                raise ValueError('Unsupported identity')
            label = client['email']
            if label.startswith('user-') and not label.startswith('user-'+subject[:24]+'-'):
                raise ValueError('Unexpected personal label')
            allowed[label] = subject
    if not plan or len(allowed) != len(plan):
        raise ValueError('Incomplete mapping')
    return allowed


def sample(allowed, rows, epoch, observed):
    """Xray creates a pair on first use. Both absent is dormant, one is invalid."""
    if not isinstance(rows, list) or not re.fullmatch('[0-9a-f]{64}', epoch):
        raise ValueError('Invalid counter reply')
    totals = {uid: [0, 0] for uid in allowed.values()}
    observed_users = set()
    values = {}
    for item in rows:
        parts = item['name'].split('>>>')
        if len(parts) != 4 or parts[0] != 'user' or parts[1] not in allowed:
            continue
        _, label, kind, direction = parts
        if kind != 'traffic' or direction not in DIRECTIONS:
            continue
        value = item.get('value', 0)
        if (label, direction) in values or not re.fullmatch('[0-9]{1,19}',str(value)):
            raise ValueError('Malformed user counter')
        values[label, direction] = int(value)
    for label, uid in allowed.items():
        pair = [values.get((label, d)) for d in DIRECTIONS]
        if pair == [None, None]:
            continue
        if None in pair:
            raise ValueError('Incomplete counter pair')
        observed_users.add(uid)
        for index, value in enumerate(pair):
            totals[uid][index] += value
    return {'schema': 1, 'status': 'available', 'scope': 'user-at-node',
            'observedAt': observed, 'epoch': epoch, 'observedPairs': len(values)//2,
            'clients': [{'userId': uid, 'dormant': uid not in observed_users, 'uplinkBytes': sums[0], 'downlinkBytes': sums[1]}
                        for uid, sums in sorted(totals.items())]}


def running(unit='dkbox-xray.service'):
    if unit not in ('dkbox-xray.service','dkbox-warp-tests.service'):
        from ingress_aux import UNITS
        if unit not in UNITS:
            raise ValueError('Unapproved service')
    pid = subprocess.check_output(['systemctl','show','-p','MainPID','--value',
                                   unit], text=True, timeout=3).strip()
    if not pid.isdigit() or int(pid) < 2:
        raise ValueError('Xray unavailable')
    proc = Path('/proc')/pid
    args = (proc/'cmdline').read_bytes().decode().split('\0')
    flags = [i for i, arg in enumerate(args) if arg in ('-c', '-config')]
    if len(flags) != 1 or flags[0]+1 >= len(args) or '-confdir' in args:
        raise ValueError('Expected exactly one config file')
    path = Path(args[flags[0]+1])
    if not path.is_absolute():
        raise ValueError('Unexpected config path')
    raw = path.read_bytes()
    start = (proc/'stat').read_text().rsplit(')',1)[1].split()[19]
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    identity = digest('|'.join((boot, pid, start, hashlib.sha256(raw).hexdigest())))
    return identity, json.loads(raw)


def collect(plan):
    return _collect(plan,running,ENDPOINT,bind)


def _collect(plan,read,endpoint,validate):
    epoch, config = read()
    allowed = validate(config,plan)
    result = subprocess.run(['/usr/local/lib/dkbox-xray/xray','api','statsquery',
                             '--server='+endpoint,'-timeout=3','-pattern=user>>>','-reset=false'],
                            capture_output=True, timeout=5, check=True)
    obj = json.loads(result.stdout)
    if not isinstance(obj, dict) or set(obj)-{'stat'}:
        raise ValueError('Invalid API response')
    if read()[0] != epoch:
        raise ValueError('Xray changed during sample')
    return sample(allowed, obj.get('stat', []),
                  digest(epoch+json.dumps(plan,sort_keys=True)), datetime.now(timezone.utc).isoformat())


class WarpTestMeter:
    '''Separate process using Xray's legacy loopback API inbound.'''
    @staticmethod
    def running():
        return running('dkbox-warp-tests.service')

    @staticmethod
    def endpoint(cfg):
        api=cfg['api']
        ins=[i for i in cfg['inbounds'] if i.get('tag')=='api-in']
        rules=[r for r in cfg['routing']['rules'] if 'api-in' in r.get('inboundTag',[])]
        if (len(ins)!=1 or ins[0].get('listen')!='127.0.0.1' or
                ins[0].get('protocol')!='dokodemo-door' or api.get('listen') or
                api.get('tag')!='api' or len(rules)!=1 or rules[0].get('outboundTag')!='api' or
                type(ins[0].get('port')) is not int or not 1024<=ins[0]['port']<=65535):
            raise ValueError('Not a verified loopback API')
        return '127.0.0.1:'+str(ins[0]['port'])

    @classmethod
    def collect(cls,plan):
        epoch, config=cls.running()
        endpoint=cls.endpoint(config)
        def verify(cfg,approved):
            if cfg!=config or cls.endpoint(cfg)!=endpoint:
                raise ValueError('Statistics changed')
            # bind validates stats flags, labels, plan and non-transit scope.
            return bind(dict(cfg,api=dict(cfg['api'],listen=ENDPOINT)),approved)
        result=_collect(plan,cls.running,endpoint,verify)
        if cls.running()[0]!=epoch:
            raise ValueError('Test process changed')
        return result
