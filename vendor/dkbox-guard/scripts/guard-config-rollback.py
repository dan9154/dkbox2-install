#!/usr/bin/env python3
"""Independent restoration of an unfinished Guard Fail2Ban configuration change."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile


ROOT = pathlib.Path('/var/lib/dkbox-guard/config-rollback')
ALLOWED = {
    'sshd': pathlib.Path('/etc/fail2ban/jail.d/zz-dkbox-guard.local'),
    'dkbox-nginx-scanner': pathlib.Path('/etc/fail2ban/jail.d/zz-dkbox-guard-web.local'),
}


def atomic_bytes(path: pathlib.Path, content: bytes) -> None:
    with tempfile.NamedTemporaryFile('wb', dir=path.parent, prefix='.guard-restore-',
                                     delete=False) as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
        temporary = pathlib.Path(stream.name)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def rollback(path: pathlib.Path) -> dict:
    manifest = json.loads(path.read_text(encoding='utf-8'))
    if manifest.get('schema_version') != 1 or manifest.get('operation') != 'fail2ban-config':
        raise ValueError('Invalid config rollback manifest')
    if manifest.get('committed'):
        return {'status': 'committed', 'changed': False}
    jail = manifest.get('jail')
    config_path = ALLOWED.get(jail)
    if config_path is None:
        raise ValueError('Unexpected Fail2Ban jail')
    original = manifest.get('original_config')
    if original is not None:
        if not isinstance(original, str):
            raise ValueError('Invalid original configuration')
        original = base64.b64decode(original, validate=True)
    expected = manifest.get('candidate_sha256')
    if not isinstance(expected, str) or not re.fullmatch(r'[0-9a-f]{64}', expected):
        raise ValueError('Invalid candidate hash')
    current = config_path.read_bytes() if config_path.is_file() else None
    if current is not None and current != original and hashlib.sha256(current).hexdigest() != expected:
        return {'status': 'configuration-changed-or-restored', 'changed': False}
    if current is None and original is not None:
        return {'status': 'configuration-changed-or-restored', 'changed': False}
    bans = manifest.get('banned_addresses')
    if not isinstance(bans, list) or any(not isinstance(ip, str) for ip in bans):
        raise ValueError('Invalid ban snapshot')
    addresses = [str(ipaddress.ip_address(ip)) for ip in bans]
    if original is None and current is not None:
        config_path.unlink()
    elif current != original:
        atomic_bytes(config_path, original)
    subprocess.run(['fail2ban-client', '-t'], check=True, capture_output=True, text=True, timeout=20)
    subprocess.run(['fail2ban-client', 'reload', '--restart', jail], check=True,
                   capture_output=True, text=True, timeout=20)
    for address in addresses:
        subprocess.run(['fail2ban-client', 'set', jail, 'banip', address],
                       check=True, capture_output=True, text=True, timeout=15)
    return {'status': 'restored', 'changed': True, 'jail': jail, 'bans_restored': len(addresses)}


if __name__ == '__main__':
    if len(sys.argv) != 2 or not re.fullmatch(r'[0-9a-f]{32}', sys.argv[1]):
        raise SystemExit('usage: guard-config-rollback.py HEX_TRANSACTION_ID')
    print(json.dumps(rollback(ROOT / (sys.argv[1] + '.json'))))
