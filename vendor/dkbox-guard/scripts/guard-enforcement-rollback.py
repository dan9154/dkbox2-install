#!/usr/bin/env python3
"""Independent timer target for an unconfirmed first Guard executor install."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys


ROOT = pathlib.Path('/var/lib/dkbox-guard/enforcement-rollback')
MARKER = pathlib.Path('/var/lib/dkbox-guard/enforcement.json')
RULES = pathlib.Path('/etc/dkbox-guard/firewall.nft')
UNIT = pathlib.Path('/etc/systemd/system/dkbox-guard-firewall.service')


def rollback(path: pathlib.Path) -> dict:
    manifest = json.loads(path.read_text(encoding='utf-8'))
    if manifest.get('schema_version') != 1 or manifest.get('operation') != 'first-enforcement-install':
        raise ValueError('Invalid Guard rollback manifest')
    if manifest.get('committed'):
        return {'status': 'committed', 'changed': False}
    subprocess.run(['systemctl', 'disable', '--now', 'dkbox-guard-firewall.service'],
                   capture_output=True, text=True, timeout=20, check=False)
    subprocess.run(['nft', 'delete', 'table', 'inet', 'dkbox_guard'],
                   capture_output=True, text=True, timeout=15, check=False)
    for target in (MARKER, RULES, UNIT):
        target.unlink(missing_ok=True)
    subprocess.run(['systemctl', 'daemon-reload'], check=True,
                   capture_output=True, text=True, timeout=20)
    manifest['rolled_back'] = True
    path.write_text(json.dumps(manifest) + '\n', encoding='utf-8')
    return {'status': 'restored', 'changed': True}


if __name__ == '__main__':
    if len(sys.argv) != 2 or not re.fullmatch(r'[0-9a-f]{32}', sys.argv[1]):
        raise SystemExit('usage: guard-enforcement-rollback.py HEX_TRANSACTION_ID')
    print(json.dumps(rollback(ROOT / (sys.argv[1] + '.json'))))
