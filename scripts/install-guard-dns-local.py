#!/usr/bin/env python3
"""Enable Guard IP-list observation after both Guard and OxiDNS are installed."""

import argparse
import json
import os
from pathlib import Path
import subprocess

from guard_dns_sync import sync
from guard_dot_policy import candidate
import native_transaction as tx

CONFIG = Path('/etc/dkbox2-dns/config.json')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    if not args.apply:
        print(json.dumps({'operation': 'observe Guard IP lists in DoH/DoT', 'blocking': False}))
        return
    if os.geteuid() != 0 or not CONFIG.is_file():
        raise ValueError('Run as root after OxiDNS installation')
    # Fresh Guard timers may not have run yet. Build verified lists before DNS consumes them.
    if not Path('/var/lib/dkbox-guard/lists/current.json').is_file():
        subprocess.run(['systemctl', 'start', 'dkbox-guard-update.service'],
                       check=True, capture_output=True, timeout=300)
    copied = sync()
    before = CONFIG.read_bytes()
    result = tx.apply('dns', candidate(json.loads(before)), tx.digest(before))
    subprocess.run(['systemctl', 'start', 'dkbox2-guard-dns-observer.service'],
                   check=True, capture_output=True, timeout=30)
    state = json.loads(Path('/var/lib/dkbox2-dns/guard-observer.json').read_text())
    if state['list_status'] != 'ready' or state['sync_status'] != 'ready':
        if result['changed']:
            tx.apply('dns', json.loads(before), tx.digest(CONFIG.read_bytes()))
        raise RuntimeError('Guard DNS observation failed verification')
    print(json.dumps({'observing': True, 'list_version': copied['list_version'],
                      'dns_healthy': True, 'transaction': result.get('transaction')}))


if __name__ == '__main__':main()
