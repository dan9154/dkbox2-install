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

def small_host():
    # Keep bigger hosts on their existing schedule.
    kib = next(int(l.split()[1]) for l in Path('/proc/meminfo').read_text().splitlines()
               if l.startswith('MemTotal:'))
    return kib < 2 * 1024 * 1024


def small_files():
    # Preserve the actual cadence, especially the 30s cleanup deadline.
    # No changes to WARP, cluster elections, or the execution of rollbacks.
    jobs = {
        'dkbox2-config-recovery': ('02', 'transactions'),
        'dkbox2-connections-recovery': ('10', 'connection-transactions'),
        'dkbox2-chain-entry-recovery': ('14', 'chain-entry'),
        'dkbox2-node-cleanup-recovery': ('18,48', 'node-cleanup'),
        'dkbox2-dns-enrollment-node-recovery': ('22', 'dns-enrollment-node'),
        'dkbox2-relay-exit-recovery': ('28', 'relay-exit'),
        'dkbox-guard-collect': ('32', None),
        'dkbox2-subscriber-dns-recovery': ('53', None),
        'dkbox-guard-standard-recovery': ('57', None),
    }
    result = {}
    for unit, (seconds, folder) in jobs.items():
        result[unit+'.timer'] = (
            '[Timer]\nOnBootSec=\nOnUnitActiveSec=\nOnUnitInactiveSec=\nOnCalendar=\n'
            'OnCalendar=*-*-* *:*:'+seconds+'\nRandomizedDelaySec=0\nAccuracySec=1s\n')
        if folder:
            result[unit+'.service'] = (
                "[Service]\nExecCondition=/bin/sh -c '/usr/bin/python3 -IS "
                "/opt/dkbox2/scripts/background_probe.py "+folder+"; test $$? -ne 42'\n")
    return result


def run(*args):return subprocess.run(args,check=True,capture_output=True,timeout=60)

def main():
    p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');a=p.parse_args()
    small=small_host()
    paths={}
    units=set()
    for profile,filename in [(files(),'40-dkbox-budget.conf'),(small_files(),'60-dkbox-small.conf')]:
        for unit,value in profile.items():
            path=SYSTEM/(unit+'.d')/filename
            if not (SYSTEM/unit).exists():continue
            if path.is_symlink():raise ValueError('Unsafe systemd override')
            if filename.startswith('60-') and not small:
                if not path.exists():continue
                if path.read_text()!=value:raise ValueError('Modified small-host override')
                value=None
            units.add(unit)
            if (path.read_text() if path.exists() else None)!=value:paths[path]=value
    if not a.apply or not paths:
        print(json.dumps({'units':sorted(units),'small':small,'changed':len(paths),'vpn_restart':False}));return
    backup=Path('/var/backups/dkbox-background')/str(time.time_ns());backup.mkdir(parents=True,mode=0o700)
    old={str(path):path.read_text() if path.exists() else None for path in paths}
    (backup/'files.json').write_text(json.dumps(old))
    timers={p.parent.name[:-2] for p in paths if p.parent.name.endswith('.timer.d')}
    active=[unit for unit in sorted(timers) if subprocess.run(['systemctl','is-active','--quiet',unit]).returncode==0]
    try:
        for path,text in paths.items():
            if text is None:path.unlink()
            else:path.parent.mkdir(exist_ok=True);path.write_text(text)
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
