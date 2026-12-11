"""Standalone TorrServer management; bounded API, private snapshots, recovery.

Settings API writes drop ongoing torrents in upstream MatriX.150. Preview must
disclose that disruption. Never copy a running Bolt database as a backup.
"""
from contextlib import contextmanager
import base64
import copy
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
import urllib.request
import urllib.error
import uuid
import native_transaction as tx

CONFIG = Path('/etc/dkbox2-torrserver/registry.json')
ACCOUNTS = Path('/var/lib/dkbox2-torrserver/accs.db')
BASE = Path('/var/lib/dkbox2/torrserver-transactions')
LOCK = Path('/run/dkbox2-torrserver.lock')
SERVICE = 'dkbox2-torrserver'
ENDPOINT = 'http://127.0.0.1:9086'
ADMIN = 'dkbox_admin'


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}', value) or value == ADMIN:
        raise ValueError('Invalid TorrServer account name')
    return value


def initial(owner):
    identifier(owner)
    return {'schema': 1, 'owner': owner, 'users': {ADMIN: secrets.token_hex(24), owner: secrets.token_hex(24)}}


def validate(value):
    if not isinstance(value, dict) or set(value) - {'schema', 'owner', 'users', 'disabled'} or not {'schema', 'owner', 'users'} <= set(value) or value['schema'] != 1:
        raise ValueError('Invalid standalone TorrServer registry')
    identifier(value['owner'])
    users = value['users']
    if not isinstance(users, dict) or not 2 <= len(users) <= 1000 or ADMIN not in users or value['owner'] not in users:
        raise ValueError('Owner and administrator accounts are required')
    for name, password in users.items():
        if name != ADMIN: identifier(name)
        if not isinstance(password, str) or not re.fullmatch('[a-f0-9]{48}', password):
            raise ValueError('Invalid private TorrServer credential')
    disabled = value.get('disabled', [])
    if (not isinstance(disabled, list) or any(not isinstance(n, str) for n in disabled)
            or len(disabled) != len(set(disabled)) or not set(disabled) <= set(users)
            or {ADMIN, value['owner']} & set(disabled)):
        raise ValueError('Invalid disabled TorrServer accounts; owner is protected')
    return value


def active_users(value):
    return {n: p for n, p in value['users'].items() if n not in value.get('disabled', [])}


def load():
    if CONFIG.is_symlink() or ACCOUNTS.is_symlink(): raise ValueError('Symbolic links are not managed')
    value = validate(json.loads(CONFIG.read_text()))
    if json.loads(ACCOUNTS.read_text()) != active_users(value):
        raise ValueError('TorrServer accounts differ from the managed registry')
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): raise ValueError('Local API redirected')


def api(action='get', sets=None, credentials=None):
    data = {'action': action}
    if sets is not None: data['sets'] = sets
    result=request_api('/settings',data,credentials)
    if action == 'get' and not isinstance(result, dict): raise ValueError('Invalid local settings response')
    return result


def request_api(endpoint,data,credentials=None,timeout=45):
    if endpoint not in ('/settings','/torrents'):raise ValueError('Unsupported local API path')
    value=credentials or load()
    header = base64.b64encode((ADMIN + ':' + value['users'][ADMIN]).encode()).decode()
    request = urllib.request.Request(ENDPOINT + endpoint, json.dumps(data).encode(),
                                    {'Authorization': 'Basic ' + header, 'Content-Type': 'application/json'})
    with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=timeout) as response:
        content = response.read(1024 * 1024 + 1)
        if len(content) > 1024 * 1024: raise ValueError('Oversized local settings response')
    return json.loads(content) if content else None


def torrent_hash(value):
    if not isinstance(value,str) or not re.fullmatch('[a-f0-9]{40}',value):raise ValueError('Invalid torrent hash')
    return value


def torrent_rows():
    # GET a particular torrent in upstream starts it from DB. Only list is a
    # read-only observation. Timestamp is addition time, NOT last playback.
    rows=request_api('/torrents',{'action':'list'},timeout=5)
    if not isinstance(rows,list) or len(rows)>5000:raise ValueError('Invalid torrent list')
    result=[];seen=set()
    for row in rows:
        if not isinstance(row,dict):raise ValueError('Invalid torrent record')
        key=torrent_hash(row.get('hash'))
        if key in seen:raise ValueError('Duplicate torrent record')
        seen.add(key)
        state=row.get('stat');created=row.get('timestamp')
        if type(state) is not int or type(created) is not int:raise ValueError('Invalid torrent state')
        result.append({'hash':key,'state':state,'added_at':created,
                       'label':''.join(c for c in str(row.get('title') or row.get('name') or key[:12])[:100] if c.isprintable()),
                       'can_stop':state in (0,1,2,3)})
    return sorted(result,key=lambda row:(-row['added_at'],row['hash']))


def torrents():
    return {'checked_at':time.time(),'torrents':torrent_rows(),'timestamp_means':'added_at','automatic_cleanup':False}


def drop_plan(key):
    torrent_hash(key)
    row=next((r for r in torrent_rows() if r['hash']==key),None)
    if not row or not row['can_stop']:raise ValueError('Selected torrent is no longer active')
    return {'hash':key,'label':row['label'],'stamp':digest({'files':files(),'hash':key,'added_at':row['added_at']}),
            'stream_interrupted':True,'saved_record_deleted':False,'client_may_start_again':True,'vpn_restarted':False}


def drop(key,expected):
    with locked():
        from native_core_update import ensure_idle
        ensure_idle();preview=drop_plan(key)
        if preview['stamp']!=expected:raise ValueError('Torrent or credentials changed; repeat preview')
        before=files();path=BASE/uuid.uuid4().hex;path.mkdir(mode=0o700)
        state={'kind':'torrent-drop','state':'requested','created':time.time(),'deadline':time.time()+60,'hash':key}
        save(path,state)
        # Deliberately never call rem/wipe or replay a drop after a lost reply.
        request_error=False
        try:request_api('/torrents',{'action':'drop','hash':key},timeout=15)
        except Exception:request_error=True
        try:
            deadline=time.monotonic()+15
            for attempt in range(25):
                row=next((r for r in torrent_rows() if r['hash']==key),None)
                if row is None or row['state'] in (4,5):break
                if time.monotonic()>=deadline:raise TimeoutError('Torrent stop observation expired')
                time.sleep(.2)
            else:raise RuntimeError('Torrent remained active or was restarted by a client')
            if files()!=before:raise RuntimeError('TorrServer credentials changed during observation')
            state.update(state='committed',verified=time.time(),reply_lost=request_error);save(path,state)
        except Exception:
            state.update(state='uncertain');save(path,state)
            raise RuntimeError('Stop outcome uncertain; inspect current torrents before another operation') from None
        return {'operation':path.name,'stopped_at_check':True,'reply_lost':request_error,'saved_record_deleted':False,'vpn_restarted':False}


def run(*args): return subprocess.run(args, check=True, capture_output=True, timeout=60)


def health():
    run('systemctl', 'is-active', '--quiet', SERVICE)
    return api()


def authenticate(name, password):
    header = base64.b64encode((name + ':' + password).encode()).decode()
    request = urllib.request.Request(ENDPOINT + '/settings', b'{"action":"get"}',
                                    {'Authorization': 'Basic ' + header, 'Content-Type': 'application/json'})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=5) as response:
            return response.status == 200
    except urllib.error.HTTPError as error:
        if error.code == 401: return False
        raise


def activate():
    run('systemctl', 'restart', SERVICE)
    for attempt in range(30):
        try: return health()
        except Exception:
            if attempt == 29: raise RuntimeError('Standalone TorrServer did not become ready')
            time.sleep(.2)


def encoded(value): return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()
def digest(value): return tx.digest(encoded(value))


def files():
    return {str(p): tx.digest(p.read_bytes()) for p in (CONFIG, ACCOUNTS)}


def stamp(settings): return digest({'files': files(), 'settings': settings})


def candidate(current, mb, disconnect):
    if type(mb) is not int or not 32 <= mb <= 65536: raise ValueError('Cache must be 32–65536 MiB')
    if type(disconnect) is not int or not 30 <= disconnect <= 3600: raise ValueError('Disconnect timeout must be 30–3600 seconds')
    result = copy.deepcopy(current)
    result.update(CacheSize=mb * 1024 * 1024, TorrentDisconnectTimeout=disconnect)
    return result


def fresh_settings(current):
    result=candidate(current,96,180)
    result.update(EnableDLNA=False,EnableBonjour=False,EnableLPD=False,DisableUPNP=True,RetrackersMode=0)
    # Keep upstream's stored tracker defaults. Emptying both fields is normalized
    # again at startup, which would break exact readback on an account restart.
    return result


def plan(mb, disconnect):
    old = health(); new = candidate(old, mb, disconnect)
    return {'stamp': stamp(old), 'cache_mib': mb, 'disconnect_seconds': disconnect,
            'changed': new != old, 'ongoing_torrents_will_disconnect': new != old,
            'vpn_restarted': False, 'backup': 'private full settings API snapshot'}


def status():
    if not CONFIG.exists():return {'installed':False,'service':SERVICE,'checked_at':time.time()}
    value = load(); settings = health()
    return {'installed':True,'checked_at': time.time(), 'service': SERVICE, 'active': True,
            'cache_mib': settings.get('CacheSize', 0) // 1048576,
            'disconnect_seconds': settings.get('TorrentDisconnectTimeout'),
            'accounts': [{'id': name, 'owner': name == value['owner'], 'enabled': name not in value.get('disabled', [])} for name in sorted(value['users']) if name != ADMIN]}


@contextmanager
def locked():
    import fcntl
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700); BASE.chmod(0o700)
    tx.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (tx.BASE / '.lock').open('a') as config, LOCK.open('a') as local:
        fcntl.flock(config, fcntl.LOCK_EX); fcntl.flock(local, fcntl.LOCK_EX)
        yield


def folder(operation):
    if not isinstance(operation, str) or not re.fullmatch('[a-f0-9]{32}', operation): raise ValueError('Invalid operation ID')
    return BASE / operation


def save(path, state): tx.atomic(path / 'state.json', encoded(state))


def restore(operation):
    path = folder(operation); state = json.loads((path / 'state.json').read_text())
    if state['state'] in ('committed', 'rolled_back'): return state
    if state['kind']=='torrent-drop':raise ValueError('Interrupted playback cannot be restored automatically; inspect current torrents')
    # Validate ALL private backup bytes before changing anything.
    originals = {}
    for name, expected in state['backups'].items():
        data = (path / name).read_bytes()
        if tx.digest(data) != expected: raise ValueError('Damaged TorrServer backup')
        originals[name] = data
    current = files()
    if any(current[name] not in (state['before'][name], state['after'][name]) for name in current):
        raise ValueError('TorrServer changed outside transaction; refusing stale restore')
    if state['kind'] == 'accounts':
        # Registry and runtime file may have been interrupted between replacements.
        for target, name in ((CONFIG, 'registry.before'), (ACCOUNTS, 'accounts.before')):
            tx.atomic(target, originals[name], target.stat())
        activate()
    else:
        previous = json.loads(originals['settings.before'])
        observed = health()
        if digest(observed) not in (state['settings_before'], state['settings_after']):
            raise ValueError('Settings changed outside transaction; refusing stale restore')
        if observed != previous: api('set', previous)
        if health() != previous: raise RuntimeError('Settings restoration readback failed')
    if files() != state['before']: raise RuntimeError('Accounts restoration checksum failed')
    state.update(state='rolled_back', restored=time.time()); save(path, state)
    return state


def rollback(operation):
    with locked(): return restore(operation)


def transact(kind, settings, new_settings=None, new_registry=None):
    """Caller holds shared lock. API backup stays private; audit contains no keys."""
    path = BASE / uuid.uuid4().hex; path.mkdir(mode=0o700)
    original = {'registry.before': CONFIG.read_bytes(), 'accounts.before': ACCOUNTS.read_bytes(), 'settings.before': encoded(settings)}
    state = {'state': 'prepared', 'kind': kind, 'created': time.time(), 'deadline': time.time() + 180,
             'before': files(), 'after': files(), 'backups': {k: tx.digest(v) for k, v in original.items()},
             'settings_before': digest(settings), 'settings_after': digest(new_settings or settings)}
    changes = {CONFIG: encoded(new_registry), ACCOUNTS: encoded(active_users(new_registry))} if new_registry else {}
    for target, data in changes.items(): state['after'][str(target)] = tx.digest(data)
    for name, data in original.items(): tx.atomic(path / name, data)
    save(path, state); unit = 'dkbox2-ts-' + path.name
    try:
        run('systemd-run', '--unit=' + unit, '--on-active=3m', '--timer-property=AccuracySec=1s',
            '/usr/bin/python3', str(Path(__file__).resolve()), path.name)
        run('systemctl', 'is-active', '--quiet', unit + '.timer')
    except BaseException:
        state.update(state='rolled_back', reason='recovery-not-armed-no-changes'); save(path, state); raise
    try:
        if kind == 'accounts':
            for target, data in changes.items(): tx.atomic(target, data, target.stat())
            activate()
            before_users = json.loads(original['registry.before'])['users']
            for name in set(before_users) | set(new_registry['users']):
                password = new_registry['users'].get(name, before_users.get(name))
                if authenticate(name, password) != (name in active_users(new_registry)): raise RuntimeError('Account authentication verification failed')
        else: api('set', new_settings)
        if files() != state['after'] or health() != (new_settings or settings): raise RuntimeError('TorrServer readback mismatch')
        if time.time() >= state['deadline']: raise RuntimeError('TorrServer operation expired')
        state.update(state='committed', completed=time.time()); save(path, state)
        run('systemctl', 'stop', unit + '.timer')
    except BaseException:
        if state['state'] != 'committed': restore(path.name)
        raise
    return {'changed': True, 'operation': path.name, 'verified': True, 'vpn_restarted': False}


def apply(mb, disconnect, expected):
    with locked():
        from native_core_update import ensure_idle
        ensure_idle(); old = health(); new = candidate(old, mb, disconnect)
        if stamp(old) != expected: raise ValueError('Settings changed; repeat preview')
        if old == new: return {'changed': False, 'verified': True}
        return transact('settings', old, new_settings=new)


def account(action, name, new_name=None):
    identifier(name)
    with locked():
        from native_core_update import ensure_idle
        ensure_idle(); value = load(); old = health()
        if name == value['owner']: raise ValueError('The existing owner is protected')
        if action == 'create':
            if name in value['users']: raise ValueError('Account already exists')
            value['users'][name] = secrets.token_hex(24)
        elif action == 'delete':
            if name not in value['users']: raise ValueError('Account does not exist')
            del value['users'][name]
            if name in value.get('disabled', []): value['disabled'].remove(name)
        elif action == 'rename':
            identifier(new_name)
            if name not in value['users'] or new_name in value['users']:raise ValueError('Missing source or occupied login')
            value['users'][new_name]=value['users'].pop(name)
            if name in value.get('disabled', []): value['disabled'] = [new_name if n == name else n for n in value['disabled']]
        else: raise ValueError('Unknown account operation')
        validate(value)
        return transact('accounts', old, new_registry=value)


def history():
    result = []
    for p in sorted(BASE.glob('*/state.json')):
        value = json.loads(p.read_text())
        result.append({'operation': p.parent.name, **{k: value[k] for k in ('state', 'kind', 'created', 'deadline')}})
    return result


def recover_due():
    result = []
    for entry in history():
        if entry['state'] == 'prepared' and entry['deadline'] <= time.time():
            try: result.append({'operation': entry['operation'], 'state': rollback(entry['operation'])['state']})
            except Exception: result.append({'operation': entry['operation'], 'state': 'recovery_needed'})
    return result


if __name__ == '__main__':
    import sys
    if os.geteuid() != 0: raise SystemExit('root required')
    if len(sys.argv) != 2: raise SystemExit('Operation ID or --due required')
    result = recover_due() if sys.argv[1] == '--due' else {'state': rollback(sys.argv[1])['state']}
    print(json.dumps(result))
