#!/usr/bin/env python3
"""Local optional installer. Run on a node with a reviewed targets JSON file."""
import argparse
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from link_monitor import targets, inventory_targets

SERVICE = '''[Unit]
Description=DKBOX inter-node TCP TLS history (observation only)
After=network-online.target
[Service]
Type=oneshot
DynamicUser=yes
StateDirectory=dkbox2-link-monitor
StateDirectoryMode=0700
ExecStart=/usr/bin/python3 /opt/dkbox2/scripts/link_monitor.py
TimeoutStartSec=50
CPUQuota=10%
CPUWeight=10
Nice=15
MemoryMax=80M
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
UMask=0077
'''
TIMER = '''[Unit]
Description=DKBOX inter-node observation every 30 seconds
[Timer]
OnBootSec=45
OnUnitActiveSec=30
AccuracySec=1
RandomizedDelaySec=3
[Install]
WantedBy=timers.target
'''


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--config', type=Path)
    p.add_argument('--inventory', type=Path)
    p.add_argument('--node')
    args = p.parse_args()
    if args.config and args.inventory:
        raise ValueError('Choose config or inventory')
    if args.inventory:
        node = args.node or json.loads(Path('/opt/dkbox2/config/node.json').read_text())['node']
        config = inventory_targets(json.loads(args.inventory.read_text()), node)
    else:
        existing = Path('/etc/dkbox2/link-monitor.json')
        saved = Path('/etc/dkbox2/link-inventory.json')
        if not args.config and not existing.exists() and saved.is_file():
            node=json.loads(Path('/opt/dkbox2/config/node.json').read_text())['node']
            config=inventory_targets(json.loads(saved.read_text()),node)
        else:
            config = json.loads((args.config or existing).read_text()) if (args.config or existing).exists() else {'targets':[]}
    targets(config)
    if os.geteuid() != 0:
        raise SystemExit('Run installer as root')
    files = {
        '/opt/dkbox2/scripts/link_monitor.py': Path(__file__).with_name('link_monitor.py').read_text(),
        '/etc/dkbox2/link-monitor.json': json.dumps(config, indent=2),
        '/etc/systemd/system/dkbox2-link-monitor.service': SERVICE,
        '/etc/systemd/system/dkbox2-link-monitor.timer': TIMER,
        '/usr/local/bin/dkbox-link-status': '#!/bin/sh\nexec /usr/bin/python3 /opt/dkbox2/scripts/link_monitor.py --status "$@"\n',
    }
    if args.inventory:
        files['/etc/dkbox2/link-inventory.json'] = args.inventory.read_text()
    backup = Path('/var/backups/dkbox2') / ('link-monitor-' + str(time.time_ns()))
    backup.mkdir(parents=True, mode=0o700)
    for dest, content in files.items():
        path = Path(dest)
        if path.exists():
            shutil.copy2(path, backup / path.name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        path.chmod(0o755 if dest.startswith('/usr/local/bin/') else 0o644)
    subprocess.run(['systemctl','daemon-reload'],check=True)
    subprocess.run(['systemctl','enable','--now','dkbox2-link-monitor.timer'],check=True)
    subprocess.run(['systemctl','start','dkbox2-link-monitor.service'],check=True)
    print('Монитор установлен. Сводка: dkbox-link-status')


if __name__ == '__main__':
    main()
