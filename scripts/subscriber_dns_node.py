"""Bounded private channel for new subscriber keys, never legacy identities.

Only the authenticated primary can reach this through the forced SSH command.
Secrets travel on stdin and are kept in root-only recovery receipts, not RPC
arguments or operation output. Existing owner, infrastructure and device keys
cannot be overwritten. Removing a key requires its original issue receipt.
"""
import json
import os
from pathlib import Path
import re
import time
from contextlib import contextmanager
import importlib.util
import native_transaction as tx
from doh_devices import parse

BASE = Path('/var/lib/dkbox2/subscriber-dns-node')
MAP = Path('/etc/nginx/conf.d/00-dkbox2-dns.conf')
DEVICE_LOCK = Path('/var/lib/dkbox2/dns-devices/.lock')


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch('[a-z][a-z0-9_-]{0,47}', value) or value in ('owner', 'nodes'):
        raise ValueError('Personal subscriber ID required; infrastructure protected')
    return 'subscriber_' + value


def token(value):
    if not isinstance(value, str) or not re.fullmatch('[a-f0-9]{32}', value):
        raise ValueError('Invalid subscriber DNS operation')
    return value


def folder(operation): return BASE / token(operation)
def read(operation): return json.loads((folder(operation) / 'state.json').read_text())
def save(operation, state): tx.atomic(folder(operation) / 'state.json', json.dumps(state).encode())


@contextmanager
def locked():
    import fcntl
    from native_core_update import config_lock
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    BASE.chmod(0o700)
    DEVICE_LOCK.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with config_lock(), DEVICE_LOCK.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def probe(key, expected=200):
    spec = importlib.util.spec_from_file_location('doh_device_probe', Path(__file__).with_name('manage-doh-devices.py'))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    module.probe(key, expected)


def render(text, name, key):
    keys, match = parse(text)
    if key is None: keys.pop(name, None)
    else: keys[name] = key
    body = '    default "";\n' + ''.join('    /resolve/' + value + ' ' + user + ';\n' for user, value in keys.items())
    return text[:match.start(2)] + body + text[match.end(2):]


def reload():
    tx.run(['nginx', '-t'])
    tx.run(['systemctl', 'reload', 'nginx'])


def remove(operation):
    """Idempotent compensation/revocation of exactly this newly issued key."""
    state = read(operation)
    if state['state'] == 'removed': return public(operation, state)
    keys, _ = parse(MAP.read_text())
    if state['identity'] in keys and keys[state['identity']] != state['key']:
        raise ValueError('Subscriber key changed outside operation; refusing removal')
    # Preserve all unrelated entries, including devices added after issue.
    current = MAP.read_bytes()
    tx.atomic(MAP, render(current.decode(), state['identity'], None).encode(), MAP.stat())
    reload()
    probe(state['key'], 403)
    state.update(state='removed', removed=time.time()); save(operation, state)
    return public(operation, state)


def public(operation, state):
    return {'operation': operation, 'user': state['user'], 'state': state['state'],
            'key_fingerprint': tx.digest(state['key'].encode()), 'secret_not_returned': True}


def handle(request):
    if not isinstance(request, dict): raise ValueError('Object required')
    action = request.get('action')
    required = {'action', 'operation'} | ({'user', 'key'} if action == 'prepare' else set())
    if set(request) != required or action not in ('prepare', 'commit', 'remove', 'status', 'expire'):
        raise ValueError('Unsupported private subscriber DNS request')
    operation = token(request['operation'])
    with locked():
        if action == 'prepare':
            name = identifier(request['user']); key = request['key']
            if not isinstance(key, str) or not re.fullmatch('[a-f0-9]{64}', key): raise ValueError('Invalid private key')
            if folder(operation).exists():
                state = read(operation)
                if state['user'] != request['user'] or state['key'] != key: raise ValueError('Operation replay mismatch')
                if state['state'] not in ('prepared', 'committed'): raise ValueError('Operation already removed')
                probe(key); return public(operation, state)
            text = MAP.read_text(); keys, _ = parse(text)
            if name in keys or key in keys.values(): raise ValueError('Existing identity or key is protected')
            folder(operation).mkdir(mode=0o700)
            tx.atomic(folder(operation) / 'map.before', text.encode())
            state = {'user': request['user'], 'identity': name, 'key': key, 'state': 'prepared', 'created': time.time()}
            save(operation, state)
            unit = 'dkbox2-subscriber-key-' + operation
            try:
                tx.run(['systemd-run', '--unit=' + unit, '--on-active=5m', '--timer-property=AccuracySec=1s',
                        '/usr/bin/python3', str(Path(__file__).resolve()), 'expire', operation])
                tx.run(['systemctl', 'is-active', '--quiet', unit + '.timer'])
                tx.atomic(MAP, render(text, name, key).encode(), MAP.stat())
                reload(); probe(key); probe('invalid', 403)
            except BaseException:
                remove(operation)
                raise RuntimeError('Subscriber key preparation failed; see private receipt') from None
            return public(operation, state)
        if not folder(operation).exists(): return {'operation': operation, 'state': 'absent'}
        state = read(operation)
        if action == 'status':
            if state.get('access_change', {}).get('state') == 'prepared':
                raise ValueError('Personal DNS access change needs recovery')
            keys, _ = parse(MAP.read_text())
            matches = keys.get(state['identity']) == state['key']
            if state['state'] in ('prepared', 'committed'):
                if not matches: raise ValueError('Subscriber DNS receipt does not match Nginx')
                probe(state['key'])
            elif state['state'] == 'paused':
                if state['identity'] in keys: raise ValueError('Paused personal DNS still has a map entry')
                probe(state['key'], 403)
            return public(operation, state)
        if action == 'expire':
            if state['state'] != 'prepared': return public(operation, state)
            return remove(operation)
        if action == 'remove': return remove(operation)
        if state['state'] not in ('prepared', 'committed'): raise ValueError('Key no longer prepared')
        keys, _ = parse(MAP.read_text())
        if keys.get(state['identity']) != state['key']: raise ValueError('Key changed before commit')
        probe(state['key']); state['state'] = 'committed'; save(operation, state)
        tx.run(['systemctl', 'stop', 'dkbox2-subscriber-key-' + operation + '.timer'])
        return public(operation, state)


def main():
    import sys
    if os.geteuid() != 0: raise PermissionError('root required')
    os.umask(0o077)
    if len(sys.argv) == 3 and sys.argv[1] == 'expire':
        request = {'action': 'expire', 'operation': sys.argv[2]}
    else:
        raw = sys.stdin.buffer.read(4097)
        if len(raw) > 4096: raise ValueError('Request too large')
        request = json.loads(raw)
    try: result = handle(request)
    except Exception:
        # Neither invalid input nor Nginx stderr may disclose a key.
        print(json.dumps({'ok': False, 'error': 'Private DNS operation failed; inspect local receipt'})); return 1
    print(json.dumps({'ok': True, **result})); return 0


if __name__ == '__main__': raise SystemExit(main())
