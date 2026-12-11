"""Private MTG state and durable hot-reload transactions, independent of Xray."""
from contextlib import contextmanager
import base64
from datetime import datetime, timezone
import json
import hmac
import os
from pathlib import Path
import re
import subprocess
import time
from types import SimpleNamespace
import urllib.request
import uuid
import mtproto_model as model
import native_transaction as tx

BASE = Path('/var/lib/dkbox2/mtproto-transactions')
CONFIG = Path('/etc/dkbox2-mtproto/registry.json')
RUNTIME = Path('/etc/dkbox2-mtproto/config.toml')
LOCK = Path('/run/dkbox2-mtproto.lock')
SERVICE = 'dkbox2-mtproto'
API = 'http://127.0.0.1:31005'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise RuntimeError('MTProto management must remain on loopback')


def request(value, path, method='GET'):
    if (method, path) not in (('GET', '/secrets'), ('GET', '/stats'), ('POST', '/reload')):
        raise ValueError('Unsupported MTProto API request')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    req = urllib.request.Request(API + path, method=method,
                                 headers={'Authorization': 'Bearer ' + value['api_token']})
    try:
        with opener.open(req, timeout=5) as response:
            data = response.read(8 * 1024 * 1024 + 1)
            if len(data) > 8 * 1024 * 1024:
                raise ValueError('oversized response')
            return json.loads(data)
    except Exception:
        # Engine error messages/config diagnostics may contain secret values.
        raise RuntimeError('MTProto local API check failed') from None


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=60)


def snapshot():
    result = {}
    for path in (CONFIG, RUNTIME):
        if path.is_symlink() or not path.is_file():
            raise ValueError('Native MTProto installation is missing or unmanaged')
        result[str(path)] = tx.digest(path.read_bytes())
    return result


def load():
    snapshot()
    value = model.validate(json.loads(CONFIG.read_text()))
    if RUNTIME.read_bytes() != model.render(value):
        raise ValueError('MTProto runtime configuration differs from the native registry')
    return value


def verify(value):
    run('systemctl', 'is-active', '--quiet', SERVICE)
    payload = request(value, '/secrets')
    rows = payload.get('secrets') if isinstance(payload, dict) else None
    if not isinstance(rows, list) or len(rows) != len(value['users']):
        raise RuntimeError('MTProto account readback mismatch')
    actual = {}
    for row in rows:
        if not isinstance(row, dict) or row.get('name') in actual:
            raise RuntimeError('Invalid MTProto account readback')
        actual[row.get('name')] = row
    if set(actual) != set(value['users']):
        raise RuntimeError('MTProto account IDs differ')
    for name, row in value['users'].items():
        remote = actual[name]
        encoded = remote.get('secret')
        try:
            if not isinstance(encoded, str) or len(encoded) > 1024: raise ValueError()
            decoded = (bytes.fromhex(encoded) if re.fullmatch('ee[0-9a-f]+', encoded)
                       else base64.b64decode(encoded + '=' * (-len(encoded) % 4), altchars=b'-_', validate=True))
        except ValueError:
            raise RuntimeError('Invalid MTProto secret readback encoding') from None
        if (not hmac.compare_digest(decoded, bytes.fromhex(model.secret(value, name))) or
                remote.get('host') != value['site_host'] or
                remote.get('disabled', False) is not (not row['enabled'])):
            raise RuntimeError('MTProto account state differs')


def activate(value):
    request(value, '/reload', 'POST')
    verify(value)


@contextmanager
def locked():
    import fcntl
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700); BASE.chmod(0o700)
    tx.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (tx.BASE / '.lock').open('a') as configuration, LOCK.open('a') as own:
        fcntl.flock(configuration, fcntl.LOCK_EX); fcntl.flock(own, fcntl.LOCK_EX)
        yield


def folder(identifier):
    if not isinstance(identifier, str) or not re.fullmatch('[a-f0-9]{32}', identifier):
        raise ValueError('Invalid MTProto operation ID')
    return BASE / identifier


def save(path, state):
    tx.atomic(path / 'state.json', json.dumps(state).encode())


def idle():
    for path in BASE.glob('*/state.json'):
        if json.loads(path.read_text())['state'] == 'prepared':
            raise ValueError('MTProto operation needs recovery first')


def restore(identifier):
    path = folder(identifier); state = json.loads((path / 'state.json').read_text())
    if state['state'] in ('committed', 'rolled_back'):
        return state
    if state['state'] != 'prepared' or set(state['before']) != {str(CONFIG), str(RUNTIME)}:
        raise ValueError('Unsupported MTProto recovery state')
    current = snapshot()
    for name, before in state['before'].items():
        if current[name] not in (before, state['after'][name]):
            raise ValueError('MTProto changed externally; stale recovery refused')
    original = {}
    for index, target in enumerate((CONFIG, RUNTIME)):
        data = (path / (str(index) + '.before')).read_bytes()
        if tx.digest(data) != state['before'][str(target)]:
            raise ValueError('Damaged MTProto backup')
        original[target] = data
    value = model.validate(json.loads(original[CONFIG]))
    if original[RUNTIME] != model.render(value):
        raise ValueError('MTProto backup files are inconsistent')
    for target, data in original.items():
        metadata = state['metadata'][str(target)]
        tx.atomic(target, data, SimpleNamespace(**metadata))
    activate(value)
    if snapshot() != state['before']:
        raise RuntimeError('MTProto rollback checksum mismatch')
    state.update(state='rolled_back', restored=time.time()); save(path, state)
    return state


def rollback(identifier):
    with locked():
        return restore(identifier)


def change(action, account):
    with locked():
        from native_core_update import ensure_idle
        ensure_idle(); idle()
        before = snapshot(); value = load(); verify(value)
        after = model.candidate(value, action, account)
        if after == value:
            return {'changed': False, 'verified': True}
        changes = {CONFIG: (json.dumps(after, indent=2) + '\n').encode(), RUNTIME: model.render(after)}
        path = BASE / uuid.uuid4().hex; path.mkdir(mode=0o700)
        state = {'state': 'prepared', 'created': time.time(), 'before': before,
                 'after': {str(p): tx.digest(data) for p, data in changes.items()}, 'metadata': {}}
        for index, target in enumerate((CONFIG, RUNTIME)):
            metadata = target.stat()
            state['metadata'][str(target)] = {name: getattr(metadata, name) for name in ('st_mode', 'st_uid', 'st_gid')}
            tx.atomic(path / (str(index) + '.before'), target.read_bytes())
        save(path, state); unit = 'dkbox2-mtproto-recover-' + path.name
        try:
            run('systemd-run', '--unit=' + unit, '--on-active=3m', '--timer-property=AccuracySec=1s',
                '/usr/bin/python3', str(Path(__file__).resolve()), 'rollback', path.name)
            run('systemctl', 'is-active', '--quiet', unit + '.timer')
        except BaseException:
            state.update(state='rolled_back', reason='recovery-not-armed-no-files-changed'); save(path, state)
            raise
        try:
            if snapshot() != before:
                raise ValueError('MTProto changed before publication')
            for target, data in changes.items():
                tx.atomic(target, data, target.stat())
            activate(after)
            if snapshot() != state['after']:
                raise RuntimeError('MTProto changed during verification')
            state.update(state='committed', completed=time.time()); save(path, state)
            run('systemctl', 'stop', unit + '.timer')
        except BaseException:
            if state['state'] != 'committed':
                restore(path.name)
            raise
        return {'changed': True, 'verified': True, 'account': account, 'transaction': path.name,
                'backup': str(path), 'vpn_restarted': False, 'mtproto_restarted': False}


def recover_due():
    result = []
    with locked():
        for path in BASE.glob('*/state.json'):
            state = json.loads(path.read_text())
            if state['state'] == 'prepared' and time.time() >= state['created'] + 180:
                try:
                    result.append({'operation': path.parent.name, 'state': restore(path.parent.name)['state']})
                except Exception:
                    result.append({'operation': path.parent.name, 'state': 'recovery_needed'})
    return result


def history():
    rows = []
    for path in BASE.glob('*/state.json'):
        value = json.loads(path.read_text())
        rows.append({'operation': path.parent.name, 'state': value['state'], 'created': value['created']})
    return {'operations': sorted(rows, key=lambda row: row['created'], reverse=True)[:50]}


def status():
    if not CONFIG.exists() and not RUNTIME.exists():
        return {'installed': False, 'source': 'native MTProto registry', 'checked_at': datetime.now(timezone.utc).isoformat()}
    value = load(); verify(value); stats = request(value, '/stats')
    result = model.public(value)
    users = stats.get('users', {}) if isinstance(stats, dict) else {}
    for row in result['accounts']:
        measured = users.get(row['id'], {})
        row['metrics'] = {name: measured[name] for name in ('connections', 'bytes_in', 'bytes_out')
                          if type(measured.get(name)) is int and measured[name] >= 0}
    result.update(installed=True, verified=True, checked_at=datetime.now(timezone.utc).isoformat(),
                  source='authenticated loopback MTG API and native files',
                  scope='local service and account state; not external MTProto connectivity')
    return result


if __name__ == '__main__':
    import sys
    if os.geteuid() != 0:
        raise SystemExit('Root recovery required')
    if len(sys.argv) == 3 and sys.argv[1] == 'rollback':
        print(json.dumps({'state': rollback(sys.argv[2])['state']}))
    elif sys.argv[1:] == ['recover-due']:
        result = recover_due(); print(json.dumps(result))
        raise SystemExit(1 if any(x['state'] == 'recovery_needed' for x in result) else 0)
    else:
        raise SystemExit('Recovery action required')
