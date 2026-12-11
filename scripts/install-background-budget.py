#!/usr/bin/env python3
"""Stagger existing checks, preserve recovery cadence, never restart VPN."""
import argparse
import json
from pathlib import Path
import subprocess
import time

SYSTEM=Path('/etc/systemd/system')

def files():
    result={}
    for name,second in [('dkbox2-dns-health',5),('dkbox2-guard-dns-observer',25),('dkbox2-relay-recovery',50)]:
        result[name+'.timer']='[Timer]\nOnBootSec=\nOnUnitActiveSec=\nOnCalendar=\nOnCalendar=*-*-* *:*:'+str(second).zfill(2)+'\nAccuracySec=1s\n'
    result['dkbox2-management-jobs.timer']='[Timer]\nOnUnitInactiveSec=\nOnUnitInactiveSec=15s\nAccuracySec=1s\n'
    for name in ['dkbox2-dns-health','dkbox2-guard-dns-observer','dkbox2-relay-recovery','dkbox2-management-jobs']:
        result[name+'.service']='[Service]\nNice=10\nCPUWeight=10\nIOWeight=10\n'
    result['dkbox-guard-collect.service']='[Service]\nNice=10\nCPUWeight=10\nIOWeight=10\nCPUQuota=25%\n'
    return result

def run(*args):return subprocess.run(args,check=True,capture_output=True,timeout=60)

def main():
    p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');a=p.parse_args()
    selected={unit:text for unit,text in files().items() if (SYSTEM/unit).exists()}
    if not a.apply:print(json.dumps({'units':list(selected),'vpn_restart':False}));return
    backup=Path('/var/backups/dkbox-background')/str(time.time_ns());backup.mkdir(parents=True,mode=0o700)
    paths={SYSTEM/(unit+'.d')/'40-dkbox-budget.conf':text for unit,text in selected.items()}
    old={str(path):path.read_text() if path.exists() else None for path in paths}
    (backup/'files.json').write_text(json.dumps(old))
    active=[unit for unit in selected if unit.endswith('.timer') and subprocess.run(['systemctl','is-active','--quiet',unit]).returncode==0]
    try:
        for path,text in paths.items():path.parent.mkdir(exist_ok=True);path.write_text(text)
        run('systemctl','daemon-reload')
        if active:run('systemctl','restart',*active)
        for unit in active:run('systemctl','is-active','--quiet',unit)
    except BaseException:
        for name,text in old.items():
            path=Path(name)
            if text is None:path.unlink(missing_ok=True)
            else:path.write_text(text)
        run('systemctl','daemon-reload')
        if active:run('systemctl','restart',*active)
        raise
    print(json.dumps({'backup':str(backup),'timers_restarted':active,'vpn_restarted':False}))

if __name__=='__main__':main()
