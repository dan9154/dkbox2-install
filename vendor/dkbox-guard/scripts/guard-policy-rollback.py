#!/usr/bin/env python3
"""Independent rollback for a Guard policy activation trial."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile


ROOT = pathlib.Path('/var/lib/dkbox-guard/policy-rollback')
POLICY = pathlib.Path('/etc/dkbox-guard/policy.json')
GUARD = pathlib.Path('/usr/local/bin/dkbox-guard')


def atomic(path: pathlib.Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('wb', dir=path.parent, prefix='.policy-rollback-',
                                     delete=False) as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
        temporary = pathlib.Path(stream.name)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def rollback(identifier: str) -> dict:
    if not re.fullmatch(r'[0-9a-f]{32}', identifier):
        raise ValueError('неверный номер отката')
    manifest_path = ROOT / (identifier + '.json')
    item = json.loads(manifest_path.read_text(encoding='utf-8'))
    if item.get('schema_version') != 1 or item.get('operation') != 'guard-policy-activation':
        raise ValueError('неизвестная транзакция Guard')
    if item.get('committed'):
        return {'status': 'committed', 'changed': False}
    if item.get('rolled_back'):
        return {'status': 'already-restored', 'changed': False}
    original = base64.b64decode(item['policy_before'], validate=True)
    candidate_hash = item['candidate_sha256']
    if not re.fullmatch(r'[0-9a-f]{64}', candidate_hash):
        raise ValueError('неверная контрольная сумма политики')
    current = POLICY.read_bytes()
    if current != original and hashlib.sha256(current).hexdigest() != candidate_hash:
        raise ValueError('политика Guard изменена извне; автоматический откат остановлен')
    if current != original:
        atomic(POLICY, original)
    subprocess.run([str(GUARD), 'validate-policy'], check=True, capture_output=True,
                   text=True, timeout=30)
    subprocess.run([str(GUARD), 'enforcement', '--action', 'sync'], check=True,
                   capture_output=True, text=True, timeout=30)
    item['rolled_back'] = True
    atomic(manifest_path, (json.dumps(item, sort_keys=True) + '\n').encode())
    return {'status': 'restored', 'changed': current != original}


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: guard-policy-rollback.py HEX_TRANSACTION_ID')
    print(json.dumps(rollback(sys.argv[1]), ensure_ascii=False))
