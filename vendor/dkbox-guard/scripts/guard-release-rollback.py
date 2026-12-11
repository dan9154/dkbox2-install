#!/usr/bin/env python3
"""Independent systemd rollback for an unfinished Fail2Ban unban transaction."""

from __future__ import annotations

import ipaddress
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from contextlib import contextmanager


ROOT = pathlib.Path('/var/lib/dkbox-guard/release-rollback')
ACTION = 'dkbox-guard-restore'
PROTOCOL = 'dkbox-exact-restore-1'


def boot_id():
    return pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def recover_pending(root=None, now=None, current_boot=None):
    """Retry persisted unfinished releases, including after loss of transient timers."""
    root = ROOT if root is None else root
    now = datetime.now(timezone.utc) if now is None else now
    current_boot = boot_id() if current_boot is None else current_boot
    results, errors = [], []
    if not root.exists():
        return {'recovered': results, 'errors': errors}
    for path in sorted(root.glob('*.json')):
        if not re.fullmatch(r'[0-9a-f]{32}', path.stem):
            continue
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
                raise ValueError('Unsafe recovery manifest')
            with transaction_lock(path):
                value = json.loads(path.read_text(encoding='utf-8'))
                if value.get('committed') or value.get('rollback_applied'):
                    continue
                created = datetime.fromisoformat(value['created_at'])
                if created.tzinfo is None:
                    raise ValueError('Recovery timestamp requires timezone')
                previous_boot = value.get('boot_id')
                if (not previous_boot or previous_boot == current_boot) and (now - created).total_seconds() < 120:
                    continue
                result = _rollback_locked(path)
                results.append({'transaction': path.stem, 'result': result})
        except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
            errors.append({'transaction': path.stem, 'error': str(error)})
    return {'recovered': results, 'errors': errors}


def command(*args):
    try:
        return subprocess.run(['fail2ban-client', *args], check=True, capture_output=True,
                              text=True, timeout=20).stdout.strip()
    except subprocess.SubprocessError as error:
        raise RuntimeError('Fail2Ban не подтвердил точное восстановление. '
                           'Проверьте совместимость версии и журнал Fail2Ban.') from error


def ensure_adapter(jail):
    if jail not in {'sshd', 'dkbox-nginx-scanner'}:
        raise ValueError('Unsupported rollback jail')
    # Do not replace a foreign action which happens to have the same name.
    actions = re.findall(r'[\w.-]+', '\n'.join(command('get', jail, 'actions').splitlines()[1:]))
    if ACTION not in actions:
        source = pathlib.Path(__file__).with_name('fail2ban-guard-restore.py')
        if not source.is_file():
            raise RuntimeError('Exact restore adapter is not installed')
        command('set', jail, 'addaction', ACTION, str(source), '{}')
    if command('set', jail, 'action', ACTION, 'capability', '{}') != PROTOCOL:
        raise RuntimeError('Exact restore adapter contract is not supported')


def snapshot(jail, address):
    ensure_adapter(jail)
    value = json.loads(command('set', jail, 'action', ACTION, 'snapshot',
                               json.dumps({'address': address})))
    if value.get('jail') != jail or value.get('address') != address:
        raise ValueError('Snapshot identity mismatch')
    return value


def save(path: pathlib.Path, value: dict) -> None:
    with tempfile.NamedTemporaryFile('w', dir=path.parent, prefix='.rollback-', delete=False,
                                     encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
        temporary = pathlib.Path(stream.name)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


@contextmanager
def transaction_lock(path: pathlib.Path):
    with path.with_suffix('.lock').open('a') as stream:
        if os.name == 'posix':
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == 'posix':
                fcntl.flock(stream, fcntl.LOCK_UN)


def rollback(path: pathlib.Path) -> dict:
    with transaction_lock(path):
        return _rollback_locked(path)


def _rollback_locked(path: pathlib.Path) -> dict:
    value = json.loads(path.read_text(encoding='utf-8'))
    if value.get('schema_version') != 1 or value.get('operation') != 'fail2ban-unban':
        raise ValueError('Invalid rollback manifest')
    if value.get('committed'):
        return {'status': 'committed', 'changed': False}
    address = str(ipaddress.ip_address(value['address']))
    jails = value.get('jails')
    if not isinstance(jails, list) or not jails or any(
            not isinstance(jail, str) or not re.fullmatch(r'[\w.-]+', jail)
            for jail in jails):
        raise ValueError('Invalid rollback jails')
    outcomes = {}
    errors = []
    for jail in jails:
        try:
            ensure_adapter(jail)
            result = json.loads(command('set', jail, 'action', ACTION, 'restore',
                                        json.dumps({'transaction': path.stem})))
            if result.get('status') not in {'restored', 'expired', 'newer-ban-preserved', 'committed'}:
                raise RuntimeError('Exact restore not confirmed')
            outcomes[jail] = result
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
            errors.append(jail + ': ' + str(error))
    if errors:
        value['rollback_errors'] = errors
        save(path, value)
        raise RuntimeError('; '.join(errors))
    value['rollback_applied'] = True
    value['rollback_outcomes'] = outcomes
    save(path, value)
    return {'status': 'restored', 'changed': any(r.get('changed') for r in outcomes.values()),
            'jails': jails, 'outcomes': outcomes}


if __name__ == '__main__':
    if sys.argv[1:] == ['--recover-pending']:
        result = recover_pending()
        print(json.dumps(result))
        raise SystemExit(1 if result['errors'] else 0)
    if len(sys.argv) != 2 or not re.fullmatch(r'[0-9a-f]{32}', sys.argv[1]):
        raise SystemExit('usage: guard-release-rollback.py HEX_TRANSACTION_ID')
    print(json.dumps(rollback(ROOT / (sys.argv[1] + '.json'))))
