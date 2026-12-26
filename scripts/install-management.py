#!/usr/bin/env python3
"""Install the native-Xray management layer on an existing DKBOX2 node.

No Xray/3x-ui installation or production user changes. Guard first enters observe.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--role',choices=['primary','secondary'])
    parser.add_argument('--primary',help='Management primary node ID')
    args=parser.parse_args()
    # Fail before touching services if a distribution missed a routing dependency.
    from route_diagnostic import diagnose,egress,links
    from ingress_transition import stage,verify
    if not callable(stage) or not callable(verify):
        raise RuntimeError('Не найдена защита учёта при изменении Xray')
    observation=Path('/var/lib/dkbox2-ingress-observation')
    if (observation/'approved.json').is_file() and not (observation/'ingress_recorder.py').is_file():
        raise RuntimeError('Карта учёта есть, но отсутствует сборщик трафика')
    from warp_profiles import load_catalog as warp_catalog
    from warp_menu import profiles as select_warp
    from route_activity import summarize
    from route_services import normalize
    from route_library import categories
    from route_sites import query_name
    from route_geo import category,lookup
    from route_policy import client_command,render
    from route_menu import server,client,explain,exit_picker,select_extra_nodes,apply_nodes
    if not all(map(callable,(client_command,render,server,client,explain,select_extra_nodes,apply_nodes,category,lookup,summarize,normalize,categories,query_name,diagnose,egress,links,warp_catalog,select_warp,exit_picker))):
        raise RuntimeError('Не найдены компоненты управления маршрутами')
    node=json.loads((ROOT/'config/node.json').read_text())
    if Path('/etc/x-ui/x-ui.db').exists():raise RuntimeError('Refusing installation over 3x-ui')
    existing=Path('/etc/dkbox2/management.json')
    if not existing.exists() and (not args.role or not args.primary):
        raise ValueError('New management installation requires explicit --role and --primary')
    settings=json.loads(existing.read_text()) if existing.exists() else {'schema':1,'node':node['node'],'role':args.role,'primary':args.primary,'backend':'native-xray'}
    if args.role:settings['role']=args.role
    if args.primary:
        import re
        if not re.fullmatch('[a-z][a-z0-9-]{0,20}',args.primary):raise ValueError('Invalid primary ID')
        settings['primary']=args.primary
    source=ROOT/'vendor/dkbox-guard/scripts/install-dkbox-guard.py'
    spec=importlib.util.spec_from_file_location('guard_install',source)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    policy=json.loads((ROOT/'vendor/dkbox-guard/inventory/guardian-policy.standalone.example.json').read_text())
    policy['node']={'id':node['node'],'role':'standalone'}
    # Local Guard autonomy is independent of the management primary role.
    with tempfile.TemporaryDirectory() as temp:
        candidate=Path(temp)/'policy.json';candidate.write_text(json.dumps(policy))
        plan=module.plan('standalone',candidate,False)
        if not args.apply:
            print(json.dumps({'management':settings,'guard':plan},ensure_ascii=False));return
        if os.geteuid()!=0:raise PermissionError('root required')
        from nginx_rotation import configure
        configure()  # Upgrade only the two known legacy rules, if present.
        # replace_policy=False preserves the installed policy and rule settings.
        # Run the vendor's checked runtime upgrade even when policy exists;
        # skipping it leaves old handlers/UI behind after a repository update.
        result=module.install(plan)
    target=Path('/etc/dkbox2');target.mkdir(exist_ok=True)
    (target/'management.json').write_text(json.dumps(settings,indent=2)+'\n')
    subprocess.run([sys.executable,str(ROOT/'scripts/install-link-monitor.py')],check=True)
    launcher=Path('/usr/local/bin/dkbox2')
    if launcher.exists() and not launcher.with_suffix('.before-management').exists():shutil.copy2(launcher,launcher.with_suffix('.before-management'))
    launcher.write_text('#!/bin/sh\nexec python3 /opt/dkbox2/scripts/dkbox2-menu.py "$@"\n');launcher.chmod(0o755)
    quick='dkbox2-warp-quick.service'
    shutil.copyfile(ROOT/'templates'/quick,Path('/etc/systemd/system')/quick)
    for suffix in ('.service','.timer'):
        for unit in ('dkbox2-warp-reserve-health','dkbox2-video-client'):
            name=unit+suffix
            shutil.copyfile(ROOT/'templates'/name,Path('/etc/systemd/system')/name)
    subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True)
    subprocess.run(['systemctl','enable','--now','dkbox2-warp-reserve-health.timer','dkbox2-video-client.timer'],check=True,capture_output=True)
    if settings['role']=='primary':
        for name in ('dkbox2-management-jobs.service','dkbox2-management-jobs.timer'):
            shutil.copyfile(ROOT/'templates'/name,Path('/etc/systemd/system')/name)
        subprocess.run(['systemctl','daemon-reload'],check=True)
        subprocess.run(['systemctl','enable','--now','dkbox2-management-jobs.timer'],check=True)
    for name in ('dkbox2-subscriber-dns-recovery.service','dkbox2-subscriber-dns-recovery.timer'):
        shutil.copyfile(ROOT/'templates'/name,Path('/etc/systemd/system')/name)
    subprocess.run(['systemctl','daemon-reload'],check=True)
    subprocess.run(['systemctl','enable','--now','dkbox2-subscriber-dns-recovery.timer'],check=True)
    for name in ('dkbox2-connections-recovery.service','dkbox2-connections-recovery.timer'):
        shutil.copyfile(ROOT/'templates'/name,Path('/etc/systemd/system')/name)
    subprocess.run(['systemctl','daemon-reload'],check=True)
    subprocess.run(['systemctl','enable','--now','dkbox2-connections-recovery.timer'],check=True)
    for name in ('dkbox2-config-recovery.service','dkbox2-config-recovery.timer'):
        shutil.copyfile(ROOT/'templates'/name,Path('/etc/systemd/system')/name)
    subprocess.run(['systemctl','daemon-reload'],check=True)
    subprocess.run(['systemctl','enable','--now','dkbox2-config-recovery.timer'],check=True)
    relay_recovery=['dkbox2-relay-exit-recovery','dkbox2-chain-entry-recovery','dkbox2-core-recovery','dkbox2-dns-enrollment-node-recovery']
    if settings['role']=='primary':relay_recovery.extend(['dkbox2-relay-recovery','dkbox2-chain-recovery','dkbox2-dns-enrollment-recovery'])
    for base in relay_recovery:
        for suffix in ('.service','.timer'):
            shutil.copyfile(ROOT/'templates'/(base+suffix),Path('/etc/systemd/system')/(base+suffix))
    subprocess.run(['systemctl','daemon-reload'],check=True)
    for base in relay_recovery:subprocess.run(['systemctl','enable','--now',base+'.timer'],check=True)
    if Path('/etc/dkbox2-mtproto/registry.json').is_file():
        for name in ('dkbox2-mtproto-recovery.service','dkbox2-mtproto-recovery.timer'):
            shutil.copyfile(ROOT/'templates'/name,Path('/etc/systemd/system')/name)
        subprocess.run(['systemctl','daemon-reload'],check=True)
        subprocess.run(['systemctl','enable','--now','dkbox2-mtproto-recovery.timer'],check=True)
    if Path('/etc/dkbox2-torrserver/registry.json').is_file():
        for name in ('dkbox2-torrserver-recovery.service','dkbox2-torrserver-recovery.timer'):
            shutil.copyfile(ROOT/'templates'/name,Path('/etc/systemd/system')/name)
        subprocess.run(['systemctl','daemon-reload'],check=True)
        subprocess.run(['systemctl','enable','--now','dkbox2-torrserver-recovery.timer'],check=True)
    for unit in ('dkbox2-account-sync','dkbox2-ingress-sample','dkbox2-ingress-warp','dkbox2-ingress-aux'):
        for ext in ('.service','.timer'):
            shutil.copyfile(ROOT/'templates'/(unit+ext),Path('/etc/systemd/system')/(unit+ext))
    subprocess.run(['systemctl','daemon-reload'],check=True)
    subprocess.run(['systemctl','enable','--now','dkbox2-account-sync.timer'],check=True)
    if (observation/'approved.json').is_file():
        subprocess.run(['systemctl','enable','--now','dkbox2-ingress-sample.timer'],check=True)
        if Path('/var/lib/dkbox2-ingress-observation/warp-tests.json').is_file():
            subprocess.run(['systemctl','enable','--now','dkbox2-ingress-warp.timer'],check=True)
        if Path('/var/lib/dkbox2-ingress-observation/auxiliary.json').is_file():
            subprocess.run(['systemctl','enable','--now','dkbox2-ingress-aux.timer'],check=True)
    # Workers stay idle until a verified subscription policy and cluster exist.
    for unit in ('dkbox2-ip-seats.service','dkbox2-ip-seats-expire.service','dkbox2-ip-seats-expire.timer'):
        shutil.copyfile(ROOT/'templates'/unit,Path('/etc/systemd/system')/unit)
    roster=target/'ip-seats.json'
    if not roster.exists():
        from device_limits import replace
        replace(roster,'cluster')
    subprocess.run(['systemctl','daemon-reload'],check=True)
    subprocess.run(['systemctl','enable','--now','dkbox2-ip-seats-expire.timer','dkbox2-ip-seats.service'],check=True)
    subprocess.run(['/usr/bin/python3',str(ROOT/'scripts/install-background-budget.py'),'--apply'],check=True)
    subprocess.run(['/usr/bin/python3',str(ROOT/'scripts/install-runtime-updater.py')],check=True)
    print(json.dumps({'management':settings,'guardInstalled':result['installed'],'guardPolicy':'preserved; query dkbox-guard enforcement for actual state'}))

if __name__=='__main__':main()
