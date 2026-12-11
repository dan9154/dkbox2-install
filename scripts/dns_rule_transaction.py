"""Recoverable OxiDNS rule-file changes; never restore over newer state."""
import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid
import native_transaction as tx

BASE = Path('/var/lib/dkbox2/dns-rule-transactions')
RULES = Path('/var/lib/dkbox2-dns/rules')
CONFIG = Path('/etc/dkbox2-dns/config.json')
ALLOWED = {'allowlist.txt', 'category-ru.txt', 'category-ads-all.txt'}


def lock():
    from native_core_update import config_lock
    return config_lock()


def folder(identifier):
    if not isinstance(identifier, str) or not re.fullmatch('[a-f0-9]{32}', identifier):
        raise ValueError('Invalid DNS rule transaction')
    return BASE / identifier


def save(path, state):
    tx.atomic(path / 'state.json', json.dumps(state).encode())


def validate():
    tx.validate('dns', CONFIG)


def activate():
    tx.run(['systemctl', 'restart', 'dkbox2-dns'])
    tx.run(['systemctl', 'is-active', '--quiet', 'dkbox2-dns'])
    for _ in range(15):
        try:
            tx.run(['systemctl', 'start', 'dkbox2-dns-health'])
            return
        except subprocess.CalledProcessError:
            time.sleep(2)
    raise RuntimeError('DNS health did not recover')


def _rollback(identifier):
    path = folder(identifier)
    state = json.loads((path / 'state.json').read_text())
    if state['state'] in ('committed', 'rolled_back'):
        return state
    if tx.digest(CONFIG.read_bytes()) != state['config_hash']:
        raise RuntimeError('DNS configuration changed externally; refusing stale restore')
    # Check every file before writing any, including partially applied changes.
    for name, hashes in state['files'].items():
        if name not in ALLOWED or (RULES / name).is_symlink() or tx.digest((RULES / name).read_bytes()) not in hashes.values():
            raise RuntimeError('DNS rules changed externally; refusing stale restore')
    for name in state['files']:
        target = RULES / name
        tx.atomic(target, (path / ('before-' + name)).read_bytes(), target.stat())
    validate()
    activate()
    for name, hashes in state['files'].items():
        if tx.digest((RULES / name).read_bytes()) != hashes['before']:
            raise RuntimeError('DNS rule restoration verification failed')
    state['state'] = 'rolled_back'
    save(path, state)
    return state


def rollback(identifier):
    with lock():
        return _rollback(identifier)


def apply(candidates, expected, config_hash, verify=None, rehearse=False):
    if not candidates or set(candidates) != set(expected) or not set(candidates) <= ALLOWED:
        raise ValueError('Unsupported DNS rule files')
    with lock():
        from native_core_update import ensure_idle
        ensure_idle()
        if tx.digest(CONFIG.read_bytes()) != config_hash:
            raise ValueError('DNS configuration changed; repeat operation')
        originals = {}
        for name, data in candidates.items():
            target = RULES / name
            if target.is_symlink() or not isinstance(data, bytes):
                raise ValueError('Regular rule files and byte content required')
            originals[name] = target.read_bytes()
            if tx.digest(originals[name]) != expected[name]:
                raise ValueError('DNS rules changed; repeat operation')
        if originals == candidates and not rehearse:
            return {'changed': False, 'verified': True}
        BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        identifier = uuid.uuid4().hex
        path = folder(identifier)
        path.mkdir(mode=0o700)
        state = {'state': 'prepared', 'config_hash': config_hash, 'files': {}}
        for name, original in originals.items():
            tx.atomic(path / ('before-' + name), original)
            state['files'][name] = {'before': tx.digest(original), 'after': tx.digest(candidates[name])}
        save(path, state)
        unit = 'dkbox2-dns-rules-' + identifier
        try:
            tx.run(['systemd-run', '--unit=' + unit, '--on-active=3m', '--timer-property=AccuracySec=1s',
                    '/usr/bin/python3', str(Path(__file__).resolve()), 'rollback', identifier])
        except BaseException:
            state['state'] = 'rolled_back'
            save(path, state)  # Nothing was written; an ambiguously armed callback is harmless.
            raise
        try:
            for name, data in candidates.items():
                target = RULES / name
                tx.atomic(target, data, target.stat())
            validate()
            activate()
            detail = verify() if verify else {}
            if tx.digest(CONFIG.read_bytes()) != config_hash or any(
                tx.digest((RULES / name).read_bytes()) != state['files'][name]['after'] for name in candidates
            ):
                raise RuntimeError('Applied DNS rules changed unexpectedly')
            state['state'] = 'committed'
            save(path, state)  # Commit before stopping: a queued callback must not undo success.
            tx.run(['systemctl', 'stop', unit + '.timer'])
        except BaseException:
            if state['state'] != 'committed':
                _rollback(identifier)
            raise
        return {'changed': True, 'transaction': identifier, 'backup': str(path), 'verified': True, **(detail or {})}


if __name__ == '__main__':
    import sys
    if os.geteuid() != 0 or len(sys.argv) != 3 or sys.argv[1] != 'rollback':
        raise SystemExit('root rollback ID required')
    print(json.dumps(rollback(sys.argv[2])))
