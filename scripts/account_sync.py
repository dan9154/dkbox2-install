"""Pull confirmed registrations and daily ingress totals over pinned cluster channels.

The source of registrations is the configured registrar, never an arbitrary
replica. Only bounded device model and OS hints, no link, UUID, raw HWID, IP or path. The existing
adapter consumes enrolled_devices as a positive cache. New admissions remain
serialized at the registrar. Subject rotation fences a new generation.
"""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time

BASE = Path('/var/lib/dkbox2-ingress-observation')
POLICY = Path('/etc/dkbox2/device-group.json')
MAX_BYTES = 2 * 1024 * 1024
HEX = re.compile('[0-9a-f]{64}')
APPS = {'incy','happ','rawline','v2rayng','nextgateway','dkbox-check','other'}


def policy():
    if not POLICY.exists():
        return None
    if POLICY.is_symlink() or POLICY.stat().st_mode & 0o077:
        raise ValueError('Unsafe policy')
    return json.loads(POLICY.read_bytes())


def fingerprint(cfg):
    parts=[cfg['registrar'],cfg['links']]
    if cfg['registrar']=='@cluster':
        parts.extend([cfg['voters'],cfg['baseline']])
        if cfg.get('app_bindings'):
            parts.append(cfg['app_bindings'])
    raw = json.dumps(parts,sort_keys=True).encode()
    return hashlib.sha256(raw).hexdigest()


def authority(cfg,state):
    if cfg['registrar']!='@cluster':
        return cfg['registrar']
    if (not 1 <= len(set(cfg['voters'])) <= 7 or len(set(cfg['voters']))!=len(cfg['voters'])
            or sorted(cfg['voters'])!=sorted(state['members']) or state['primary'] not in state['members']):
        raise ValueError('Unverified device roster')
    return state['primary']


def subjects(db, cfg):
    result = {}
    for key, rule in cfg['links'].items():
        if not db.execute('SELECT 1 FROM subscription_responses WHERE path_hash=?',(key,)).fetchone():
            continue
        uid, limit = rule['subject'], rule['limit']
        if not HEX.fullmatch(uid) or type(limit) is not int or not 1 <= limit <= 128:
            raise ValueError('Invalid subject')
        if rule['mode'] in ('transition','strict','mixed','lease'):
            result[uid] = limit
    return result


def confirmed(db, cfg):
    rows = []
    for uid, limit in subjects(db,cfg).items():
        found = db.execute('SELECT subject,device,agent,enrolled FROM enrolled_devices WHERE subject=?',
                           (uid,)).fetchall()
        if len(found)>limit:
            raise ValueError('Over limit')
        for _,device,agent,stamp in found:
            if not HEX.fullmatch(device) or agent not in APPS or type(stamp) is not int:
                raise ValueError('Invalid registration')
            rows.append([uid,device,agent,stamp])
    return {'policy':fingerprint(cfg),'rows':rows}


def cache(db, cfg, node, source, data, epoch):
    if node == source or data['policy'] != fingerprint(cfg):
        raise ValueError('Untrusted source or different policy')
    with db:
        db.execute('BEGIN IMMEDIATE')
        if db.execute('SELECT frozen FROM cluster_state WHERE id=1').fetchone() != (0,):
            raise ValueError('Frozen')
        with db.blobopen('cluster_state','snapshot',1,readonly=True) as blob:
            raw = blob.read(4096)
        state = json.JSONDecoder().raw_decode(raw[9:].decode('utf8','ignore').lstrip())[0] if raw.startswith(b'{"state":') else None
        if not state or state['epoch'] != epoch or not {node,source} <= set(state['members']) or source!=authority(cfg,state):
            raise ValueError('Cluster changed')
        limits = subjects(db, cfg)
        # Time-limited rosters can shrink. Replace the reporting copy as a
        # unit. A stale copy never authorizes a download in this mode.
        for rule in cfg['links'].values():
            if rule['mode']=='lease' and rule['subject'] in limits:
                db.execute('DELETE FROM enrolled_devices WHERE subject=?',(rule['subject'],))
        added = 0
        for uid,device,app,stamp in data['rows']:
            if (uid not in limits or not HEX.fullmatch(device) or app not in APPS or
                    type(stamp) is not int or not 0 < stamp <= time.time()+300):
                raise ValueError('Invalid registration')
            added += db.execute('INSERT OR IGNORE INTO enrolled_devices(subject,device,agent,enrolled) VALUES(?,?,?,?)',
                                (uid,device,app,stamp)).rowcount
        if any(db.execute('SELECT COUNT(*) FROM enrolled_devices WHERE subject=?',(uid,)).fetchone()[0] > limit
               for uid,limit in limits.items()):
            raise ValueError('Conflict with local cache')
    return added


def ledger():
    import ingress_history
    return ingress_history


def export(c, state, remote=False):
    node = c['node']
    if node not in state['members']:
        raise ValueError('Retired')
    packet = dict(node=node,epoch=state['epoch'],registrations=None,usage=None)
    cfg = policy()
    try:
        source_node=authority(cfg,state) if cfg else None
    except (ValueError,TypeError,KeyError):
        # A roster change must stop device admission, not traffic accounting.
        source_node=None
        packet['roster_changed']=True
    if node == source_node:
        with closing(sqlite3.connect(Path(c['database']).as_uri()+'?mode=ro', uri=True, timeout=1)) as db:
            db.execute('BEGIN')
            packet['registrations'] = confirmed(db,cfg)
    source = BASE/'observed.db'
    if source.is_file():
        if remote:
            with closing(sqlite3.connect(source.as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
                db.execute('BEGIN')
                origin, = db.execute("SELECT instance FROM ingress_origin WHERE singleton=1").fetchone()
                rows = db.execute("SELECT user_id,day,source,up,down,first_at,last_at,gaps FROM ingress_day").fetchall()
                packet['usage'] = {'instance':origin,'days':rows}
        else:
            with closing(sqlite3.connect(source,timeout=1)) as db:
                packet['usage'] = ledger().snapshot(db)
    try:
        import usage_coverage
        plan=usage_coverage.local_map(BASE)
        # Keep the optional inventory within the existing packet limit.
        if len(json.dumps(packet))+len(json.dumps(plan))+32<MAX_BYTES:
            packet['coverage']=plan
    except (ImportError,OSError,ValueError,TypeError,KeyError):
        pass
    if cfg:
        try:
            import device_receipts
            receipts=device_receipts.export(c,cfg)
            if receipts and len(json.dumps(packet))+len(json.dumps(receipts))+32>=MAX_BYTES:
                receipts.pop('labels',None)
            if len(json.dumps(packet))+len(json.dumps(receipts))+32<MAX_BYTES:
                packet['deliveries']=receipts
        except (ImportError,OSError,sqlite3.Error,ValueError,TypeError,KeyError):
            pass
    return packet


def serve(c, sender, status):
    if (status['frozen'] or sender not in status['state']['members'] or sender==c['node']
            or sys.stdin.isatty() or sys.stdout.isatty()):
        raise ValueError('Denied')
    request = sys.stdin.buffer.read(9)
    if request == b'meter-v1':
        from meter_enrollment import report
        response = report(c, status['state'])
    elif not request:
        response = export(c,status['state'],remote=True)
    else:
        raise ValueError('Denied')
    body = json.dumps(response, separators=(',',':')).encode()
    if len(body)>MAX_BYTES:
        raise ValueError('Oversize')
    sys.stdout.buffer.write(body)


def receive(c, state, source, packet):
    if (packet['node']!=source or source not in state['members'] or c['node'] not in state['members']
            or state['epoch']!=packet['epoch']):
        raise ValueError('Different membership')
    usage = devices = 0
    data = packet['usage']
    if data is not None:
        BASE.mkdir(mode=0o700,exist_ok=True)
        history = ledger()
        with closing(sqlite3.connect(BASE/'history.db',timeout=2)) as db:
            history.initialize(db)
            usage = history.merge(db,source,data)
    reg = packet['registrations']
    if reg is not None and source != c['node']:
        cfg = policy()
        if not cfg:
            raise ValueError('Missing local device policy')
        with closing(sqlite3.connect(Path(c['database']).as_uri()+'?mode=rw',uri=True,timeout=1)) as db:
            devices = cache(db,cfg,c['node'],source,reg,state['epoch'])
    return usage,devices


def sync():
    from cluster_menu import settings, remote_args
    from cluster_election import probe
    c = settings()
    state,_,frozen = probe(c)
    if frozen or c['node'] not in state['members']:
        raise ValueError('Not participating')
    result = {}
    plans = {}
    deliveries = {}
    for source in state['members']:
        try:
            if source == c['node']:
                packet = export(c,state)
            else:
                cmd = remote_args(c,source,'handover')
                cmd[-1] = 'handover-account-snapshot'
                r = subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,timeout=12,check=True)
                if len(r.stdout)>MAX_BYTES:
                    raise ValueError('Oversize')
                packet = json.loads(r.stdout)
            current,_,busy = probe(c)
            if busy or current['epoch']!=state['epoch']:
                raise ValueError('Membership changed')
            days,devices = receive(c,current,source,packet)
            if 'deliveries' in packet:
                deliveries[source]=packet['deliveries']
            if 'coverage' in packet:
                plans[source]=packet['coverage']
            result[source] = dict(days=days,devices=devices,collector=packet['usage'] is not None)
            if packet.get('roster_changed'):
                result[source]['error']='UnverifiedDeviceRoster'
        except Exception as exc:
            result[source] = {'error':type(exc).__name__}
    try:
        import usage_coverage
        usage_coverage.save(BASE,state,plans)
    except (ImportError,OSError,ValueError,TypeError,KeyError):
        pass  # Old peers may not export coverage. Keep the last dated sample.
    if deliveries:
        try:
            import device_receipts
            with closing(sqlite3.connect(Path(c['database']).as_uri()+'?mode=rw',uri=True,timeout=1)) as db:
                device_receipts.merge(db,policy(),state,deliveries)
        except (ImportError,OSError,sqlite3.Error,ValueError,TypeError,KeyError):
            result[c['node']]['deliveries']='incomplete'
    if not any('error' in row for row in result.values()):
        try:
            import meter_enrollment
            status = meter_enrollment.enroll(c, state)
            if status:
                result[c['node']]['enrollment'] = status
        except Exception as exc:
            # A pending enrollment must never interrupt registration or history.
            result[c['node']]['enrollment'] = 'deferred:' + type(exc).__name__
    print(json.dumps(result))
    return int(any('error' in row for row in result.values()))


if __name__ == '__main__':
    os.umask(0o077)
    from cluster_membership import transition
    with transition(periodic=True) as ready:
        if ready:raise SystemExit(sync())
        print(json.dumps({'reason':'membership-change','retry':'next-timer'}))
