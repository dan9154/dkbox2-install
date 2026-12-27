#!/usr/bin/env python3
"""Initialize an empty publisher only inside the coordinated fresh installation."""
import argparse
import grp
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
import urllib.request
import install_safety as safety
from native_transaction import atomic
from node_config import load_node
from fresh_subscriptions import build,unit_dropin,require_empty_registry
from client_dns_settings import extend_subscription

ROOT=Path('/opt/dkbox2')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client-dns',choices=['keep','public','own'],required=True)
    parser.add_argument('--providers',nargs='+',required=True);a=parser.parse_args()
    if os.geteuid()!=0 or Path(__file__).resolve().parents[1]!=ROOT or not safety.active():raise ValueError('Active fresh installer required')
    os.umask(0o077);node=load_node(required=True);users=Path('/var/lib/dkbox2/users')
    source=ROOT/'scripts/subscription.py';mode=Path('/etc/dkbox2/client-dns-base.json')
    drop=Path('/etc/systemd/system/dkbox2-subscription.service.d/data-group.conf')
    require_empty_registry(users)
    if mode.exists() or drop.exists():raise ValueError('Existing subscription management state; initialization refused')
    owner_key=json.loads(Path('/etc/dkbox2/dns-keys.json').read_text())['owner'] if a.client_dns=='own' else None
    policy,keys=build(node,a.client_dns,a.providers,owner_key)
    candidate=extend_subscription(source.read_text())
    backup=Path('/var/lib/dkbox2/install/fresh-subscriptions');backup.mkdir(mode=0o700)
    atomic(backup/'subscription.before',source.read_bytes());st=source.stat()
    created=[users/'registry.json',users/'dns-keys.json',users/'client-dns.json',mode,drop]
    recovery=backup/'restore.py'
    recovery.write_text('from pathlib import Path\nimport subprocess,sys\nsys.path.insert(0,"/opt/dkbox2/scripts")\nfrom native_transaction import atomic\nimport fresh_meter\nfresh_meter.rollback(Path('+repr(str(backup))+'))\np=Path('+repr(str(source))+')\natomic(p,Path('+repr(str(backup/'subscription.before'))+').read_bytes(),p.stat())\nfor path in '+repr([str(p) for p in created])+':Path(path).unlink(missing_ok=True)\ntry:Path('+repr(str(users))+').rmdir()\nexcept OSError:pass\nsubprocess.run(["systemctl","daemon-reload"],check=True)\nsubprocess.run(["systemctl","restart","dkbox2-subscription"],check=True)\n')
    unit='dkbox2-fresh-subscriptions';window=safety.rollback_window(unit)
    subprocess.run(['systemd-run','--unit='+unit,'--on-active='+window,'--timer-property=AccuracySec=1s',*safety.timer_command(unit,['/usr/bin/python3',str(recovery)])],check=True,capture_output=True)
    try:
        try:group=grp.getgrnam('dkbox2-subscription-data').gr_gid
        except KeyError:
            subprocess.run(['groupadd','--system','dkbox2-subscription-data'],check=True,capture_output=True)
            group=grp.getgrnam('dkbox2-subscription-data').gr_gid
        users.mkdir(mode=0o750,exist_ok=True);users.chmod(0o750);os.chown(users,0,group)
        metadata=SimpleNamespace(st_mode=0o640,st_uid=0,st_gid=group)
        for path,value in [(users/'registry.json',{'version':1,'users':[]}),(users/'dns-keys.json',keys),(users/'client-dns.json',policy)]:atomic(path,json.dumps(value).encode(),metadata)
        atomic(mode,b'{"mode":"native"}',SimpleNamespace(st_mode=0o644,st_uid=0,st_gid=0))
        drop.parent.mkdir(parents=True,exist_ok=True);atomic(drop,unit_dropin().encode(),SimpleNamespace(st_mode=0o644,st_uid=0,st_gid=0))
        atomic(source,candidate.encode(),st)
        subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True)
        subprocess.run(['systemctl','restart','dkbox2-subscription'],check=True,capture_output=True)
        subprocess.run(['systemctl','is-active','--quiet','dkbox2-subscription'],check=True,capture_output=True)
        path=json.loads(Path('/etc/dkbox-xray/subscription.json').read_text())['path']
        request=urllib.request.Request('http://127.0.0.1:2097'+path+'?format=json',headers={'User-Agent':'Incy'})
        for attempt in range(20):
            try:
                with urllib.request.urlopen(request,timeout=10) as response:configs=json.load(response)
                break
            except Exception:
                if attempt==19:raise RuntimeError('Fresh publisher HTTP check failed; private URL suppressed') from None
                time.sleep(.2)
        if len(configs)!=6:raise ValueError('Fresh publisher must expose six owner transports')
        from urllib.parse import urlsplit
        from xray_dns_policy import PROVIDERS
        expected_hosts={node['address'],node['site']}|{urlsplit(PROVIDERS[p][0]).hostname for p in a.providers}
        for config in configs:
            hosts=config.get('dns',{}).get('hosts',{})
            if not set(hosts)<=expected_hosts:raise ValueError('Unexpected DNS bootstrap host in fresh subscription')
            test=backup/'candidate.json';atomic(test,json.dumps(config).encode())
            subprocess.run(['/usr/local/lib/dkbox-xray/xray','run','-test','-c',str(test)],check=True,capture_output=True,env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))
        (backup/'candidate.json').unlink(missing_ok=True)
        import fresh_meter
        fresh_meter.bootstrap(node['node'], configs, backup, ROOT)
    except BaseException:
        subprocess.run(['/usr/bin/python3',str(recovery)],check=True,capture_output=True)
        raise
    print(json.dumps({'owner_profiles':6,'empty_user_registry':True,'client_dns':a.client_dns,
        'future_users_dns':'public reserves; personal own-DNS key required before selecting own mode' if a.client_dns=='own' else a.client_dns,
        'private_owner_key_shared_with_users':False,'external_acceptance_required':True}))


if __name__=='__main__':main()
