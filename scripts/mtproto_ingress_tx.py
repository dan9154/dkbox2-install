"""Checked Nginx-only MTProto publication with a five-minute acceptance window."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from types import SimpleNamespace
import uuid
import mtproto_ingress as ingress
import mtproto_native as mtg
import native_transaction as tx

BASE = Path('/var/lib/dkbox2/mtproto-ingress')
NGINX = Path('/etc/nginx')
COVER = NGINX / 'conf.d/dkbox-local-cover.conf'
STREAM = NGINX / 'modules-enabled/99-dkbox2-mtproto.conf'
FRONT = NGINX / 'conf.d/24-dkbox2-mtproto-cover.conf'
XRAY = Path('/etc/dkbox-xray/server.json')
NODE = Path('/opt/dkbox2/config/node.json')
LOCK = Path('/run/dkbox2-mtproto-ingress.lock')


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=60)


def snapshot():
    result = {}
    for path in (COVER, STREAM, FRONT):
        if path.is_symlink() or path.exists() and not path.is_file():
            raise ValueError('Unmanaged MTProto Nginx path')
        result[str(path)] = tx.digest(path.read_bytes()) if path.exists() else None
    return result


def stamp():
    value = {'targets': snapshot()}
    for path in (XRAY, NODE, mtg.CONFIG, mtg.RUNTIME, NGINX / 'nginx.conf'):
        value[str(path)] = tx.digest(path.read_bytes())
    return tx.digest(json.dumps(value, sort_keys=True).encode())


def check_xray():
    value = json.loads(XRAY.read_text())
    raw = next((i for i in value.get('inbounds', []) if i.get('tag') == 'pilot-raw'), None)
    if not raw or raw.get('port') != 443:
        raise ValueError('Expected native RAW listener on 443')
    settings = raw.get('streamSettings', {}).get('realitySettings', {})
    if settings.get('target') != '127.0.0.1:18443' or settings.get('xver') != 1:
        raise ValueError('Expected native real-IP REALITY target; Xray will not be rewritten')
    return tx.digest(XRAY.read_bytes())


def certificates(host):
    from mtproto_model import hostname
    hostname(host)
    directory = Path('/etc/letsencrypt/live') / host
    certificate = directory / 'fullchain.pem'; key = directory / 'privkey.pem'
    matched = run('openssl', 'x509', '-in', str(certificate), '-noout', '-checkhost', host).stdout
    if b'does match certificate' not in matched: raise ValueError('Certificate does not cover the MTProto name')
    run('openssl', 'x509', '-in', str(certificate), '-noout', '-checkend', '604800')
    first = run('openssl', 'x509', '-in', str(certificate), '-pubkey', '-noout').stdout
    second = run('openssl', 'pkey', '-in', str(key), '-pubout').stdout
    if first != second: raise ValueError('MTProto certificate and key differ')
    return certificate, key


def probe(host):
    context = ssl.create_default_context()
    with socket.create_connection(('127.0.0.1', 18443), timeout=5) as raw:
        raw.sendall(b'PROXY TCP4 127.0.0.1 127.0.0.1 42001 443\r\n')
        with context.wrap_socket(raw, server_hostname=host) as connection:
            connection.sendall(('GET / HTTP/1.1\r\nHost: ' + host + '\r\nConnection: close\r\n\r\n').encode())
            data = b''
            while b'\r\n' not in data and len(data) < 8192:
                part = connection.recv(1024)
                if not part: break
                data += part
    if not re.match(rb'HTTP/1\.[01] (200|301|302|401)\b', data):
        raise RuntimeError('MTProto own-site HTTPS probe failed')


def validate(changes):
    with tempfile.TemporaryDirectory(prefix='dkbox2-mtg-nginx-') as name:
        candidate = Path(name) / 'nginx'
        shutil.copytree(NGINX, candidate, symlinks=False)
        for target, data in changes.items():
            path = candidate / target.relative_to(NGINX)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        for path in candidate.rglob('*'):
            if path.is_file() and (path.suffix == '.conf' or path.name == 'nginx.conf'):
                path.write_bytes(path.read_bytes().replace(str(NGINX).encode() + b'/', str(candidate).encode() + b'/'))
        run('nginx', '-t', '-c', str(candidate / 'nginx.conf'))


def candidate():
    check_xray(); value = mtg.load(); mtg.verify(value)
    if not any(row['enabled'] for row in value['users'].values()):
        raise ValueError('Enable a dedicated MTProto test account before publication')
    if STREAM.exists() or FRONT.exists():
        raise ValueError('MTProto ingress already exists; refusing to overwrite it')
    if not (NGINX / 'modules-enabled').is_dir() or 'include '+str(NGINX)+'/modules-enabled/*.conf;' not in (NGINX / 'nginx.conf').read_text():
        raise ValueError('Unsupported Nginx top-level module layout')
    certificate, key = certificates(value['site_host'])
    cover, stream, front = ingress.build(COVER.read_text(), value['site_host'], str(certificate), str(key))
    changes = {COVER: cover.encode(), STREAM: stream.encode(), FRONT: front.encode()}
    validate(changes)
    return changes, value


@contextmanager
def locked():
    import fcntl
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700); BASE.chmod(0o700)
    tx.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (tx.BASE / '.lock').open('a') as common, LOCK.open('a') as own:
        fcntl.flock(common, fcntl.LOCK_EX); fcntl.flock(own, fcntl.LOCK_EX)
        yield


def folder(identifier):
    if not isinstance(identifier, str) or not re.fullmatch('[a-f0-9]{32}', identifier):
        raise ValueError('Invalid MTProto ingress operation ID')
    return BASE / identifier


def save(path, state): tx.atomic(path / 'state.json', json.dumps(state).encode())


def plan():
    with locked():
        from native_core_update import ensure_idle
        ensure_idle(); before = stamp(); _, value = candidate()
        if before != stamp(): raise ValueError('Configuration changed during preview')
        return {'stamp': before, 'site_host': value['site_host'], 'dial_host': value['dial_host'],
                'xray_changed': False, 'nginx_reload': True, 'acceptance_seconds': 300,
                'required_external_check': 'VPN traffic and real MTProto exchange on public 443'}


def reload_nginx():
    run('nginx', '-t'); run('systemctl', 'reload', 'nginx'); run('systemctl', 'is-active', '--quiet', 'nginx')


def verify_sites():
    value = mtg.load(); mtg.verify(value)
    node = json.loads(NODE.read_text())
    # reload is asynchronous; old workers may briefly accept the previous
    # listener and serve its certificate. Require verified TLS, with a bounded
    # readiness window, instead of immediately rolling back a valid reload.
    for host in (node['site'], value['site_host']):
        for attempt in range(20):
            try:probe(host);break
            except (OSError,RuntimeError):
                if attempt==19:raise
                time.sleep(.25)


def restore(identifier):
    path = folder(identifier); state = json.loads((path / 'state.json').read_text())
    if state['state'] in ('committed', 'rolled_back'): return state
    current = snapshot()
    if set(state['before']) != set(current) or state['state'] not in ('applying', 'awaiting_acceptance'):
        raise ValueError('Unknown MTProto ingress recovery state')
    originals = {}
    for index, target in enumerate((COVER, STREAM, FRONT)):
        previous = state['before'][str(target)]
        if current[str(target)] not in (previous, state['after'][str(target)]):
            raise ValueError('Nginx changed externally; stale restore refused')
        if previous is not None:
            data = (path / (str(index) + '.before')).read_bytes()
            if tx.digest(data) != previous: raise ValueError('Damaged Nginx recovery copy')
            originals[target] = data
    for target in (COVER, STREAM, FRONT):
        if target not in originals: target.unlink(missing_ok=True)
        else: tx.atomic(target, originals[target], SimpleNamespace(**state['metadata'][str(target)]))
    reload_nginx(); probe(json.loads(NODE.read_text())['site'])
    if snapshot() != state['before']: raise RuntimeError('Nginx rollback checksum mismatch')
    state.update(state='rolled_back', restored=time.time()); save(path, state)
    return state


def rollback(identifier):
    with locked(): return restore(identifier)


def apply(expected):
    if not isinstance(expected, str) or not re.fullmatch('[a-f0-9]{64}', expected): raise ValueError('Preview fingerprint required')
    with locked():
        from native_core_update import ensure_idle
        ensure_idle()
        if stamp() != expected: raise ValueError('Repeat the MTProto ingress preview')
        changes, _ = candidate(); before = snapshot()
        if stamp() != expected: raise ValueError('Configuration changed during validation')
        probe(json.loads(NODE.read_text())['site'])
        path = BASE / uuid.uuid4().hex; path.mkdir(mode=0o700)
        import install_safety as safety
        fresh = safety.active()
        state = {'state': 'applying', 'created': time.time(), 'deadline': fresh['deadline'] if fresh else time.time() + 300,
                 'xray_sha256': check_xray(), 'before': before,
                 'after': {str(p): tx.digest(data) for p, data in changes.items()}, 'metadata': {}}
        for index, target in enumerate((COVER, STREAM, FRONT)):
            if target.exists():
                tx.atomic(path / (str(index) + '.before'), target.read_bytes())
                metadata = target.stat()
                state['metadata'][str(target)] = {name: getattr(metadata, name) for name in ('st_mode', 'st_uid', 'st_gid')}
        save(path, state); timer = 'dkbox2-mtproto-ingress-' + path.name
        try:
            window = safety.rollback_window(timer, '5m')
            command = safety.timer_command(timer, ['/usr/bin/python3', str(Path(__file__).resolve()), 'rollback', path.name])
            run('systemd-run', '--unit=' + timer, '--on-active=' + window, '--timer-property=AccuracySec=1s', *command)
            run('systemctl', 'is-active', '--quiet', timer + '.timer')
        except BaseException:
            state.update(state='rolled_back', reason='recovery-not-armed-no-files-changed'); save(path, state)
            raise
        try:
            for target, data in changes.items(): tx.atomic(target, data, target.stat() if target.exists() else None)
            reload_nginx(); verify_sites()
            if snapshot() != state['after'] or check_xray() != state['xray_sha256']:
                raise RuntimeError('Configuration changed during ingress verification')
            state['state'] = 'awaiting_acceptance'; save(path, state)
        except BaseException:
            restore(path.name); raise
        return {'operation': path.name, 'state': state['state'], 'deadline': state['deadline'],
                'local_https_verified': True, 'external_mtproto_verified': False, 'xray_changed': False}


def accept(identifier, external_verified):
    if external_verified is not True: raise ValueError('External VPN and MTProto checks must be confirmed')
    with locked():
        path = folder(identifier); state = json.loads((path / 'state.json').read_text())
        if state['state'] != 'awaiting_acceptance' or time.time() >= state['deadline']:
            raise ValueError('MTProto ingress is not awaiting timely acceptance')
        if snapshot() != state['after'] or check_xray() != state['xray_sha256']:
            raise ValueError('Configuration changed after ingress publication')
        verify_sites()
        if time.time() >= state['deadline']: raise ValueError('Acceptance deadline expired during checks')
        if snapshot() != state['after'] or check_xray() != state['xray_sha256']:
            raise ValueError('Configuration changed during acceptance checks')
        state.update(state='committed', accepted=time.time(), external_check_confirmed=True); save(path, state)
        run('systemctl', 'stop', 'dkbox2-mtproto-ingress-' + identifier + '.timer')
        return {'operation': identifier, 'state': 'committed', 'external_check_confirmed': True}


def recover_due():
    results = []
    with locked():
        for path in BASE.glob('*/state.json'):
            state = json.loads(path.read_text())
            if state['state'] in ('applying', 'awaiting_acceptance') and time.time() >= state['deadline']:
                try: results.append({'operation': path.parent.name, 'state': restore(path.parent.name)['state']})
                except Exception: results.append({'operation': path.parent.name, 'state': 'recovery_needed'})
    return results


def status():
    rows = []
    for path in BASE.glob('*/state.json'):
        value = json.loads(path.read_text())
        rows.append({'operation': path.parent.name, 'state': value['state'], 'created': value['created'],
                     'deadline': value['deadline'], 'external_check_confirmed': value.get('external_check_confirmed', False)})
    return {'operations': sorted(rows, key=lambda row: row['created'], reverse=True)[:50],
            'nginx_files_present': STREAM.exists() and FRONT.exists(),
            'scope': 'operation history and file presence; not a current external connection test'}


def require_accepted(allow_testing=False):
    current = snapshot(); xray = check_xray(); access = None
    for path in BASE.glob('*/state.json'):
        value = json.loads(path.read_text())
        if value['state'] in ('applying', 'awaiting_acceptance'):
            if not (allow_testing and value['state']=='awaiting_acceptance' and time.time()<value['deadline'] and current==value['after'] and xray==value['xray_sha256']):
                raise ValueError('MTProto ingress is awaiting acceptance or recovery')
            access={'state':'awaiting_acceptance','deadline':value['deadline']}
        # Once accepted, unrelated managed Xray users/routes may change. The
        # current 443 target is still validated above; an old whole-file hash
        # must not permanently hide links after an ordinary user operation.
        if value['state'] == 'committed' and value.get('external_check_confirmed') and current == value['after'] and (access is None or access['state']!='awaiting_acceptance'):
            access={'state':'committed'}
    if access is None: raise ValueError('Public MTProto ingress has not been accepted')
    verify_sites()
    if snapshot()!=current or check_xray()!=xray:raise ValueError('Ingress changed during the link check')
    if access['state']=='awaiting_acceptance' and time.time()>=access['deadline']:
        raise ValueError('MTProto testing window expired during checks')
    return access


if __name__ == '__main__':
    import sys
    if os.geteuid() != 0 or len(sys.argv) != 3 or sys.argv[1] != 'rollback': raise SystemExit('Root recovery ID required')
    print(json.dumps({'state': rollback(sys.argv[2])['state']}))
