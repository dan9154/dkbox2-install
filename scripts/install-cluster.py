#!/usr/bin/env python3
"""Install the local cluster runtime from a reviewed private enrollment plan.

Does not generate peer trust, change DNS, touch VPN, or claim public HTTPS
readiness. Those prerequisites are checked separately before role transfer.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import urllib.request
from cluster_native import atomic

ROOT=Path(__file__).resolve().parents[1]
DISTRIBUTION=Path('/var/lib/dkbox2/setup/distribution')


def load_plan(path):
    p=json.loads(Path(path).read_text())
    if p.get('binary')=='@release':
        import platform
        if 'binary_sha256' in p or platform.system()!='Linux' or platform.machine()!='x86_64':
            raise ValueError('Для модуля из выпуска нужен Linux amd64 без ручной контрольной суммы')
        asset=json.loads((ROOT/'config/cluster-release.defaults.json').read_bytes())
        if asset['asset']!='dkbox-cluster-linux-amd64':
            raise ValueError('Unexpected cluster asset')
        p['binary']=str(DISTRIBUTION/asset['asset'])
        p['binary_sha256']=asset['sha256']
    if set(p)!={'version','node','binary','binary_sha256','snapshot','ssh_config','health_key','max_age_seconds','offline_policy'} or p['version']!=1:raise ValueError('Invalid cluster installation plan')
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}',p['node']):raise ValueError('Invalid node')
    if not re.fullmatch('[a-f0-9]{64}',p['binary_sha256']):raise ValueError('Binary checksum required')
    if type(p['max_age_seconds']) is not int or not 60<=p['max_age_seconds']<=86400:raise ValueError('Explicit freshness limit required')
    if p['offline_policy'] not in ('bounded','last-accepted'):raise ValueError('Explicit offline policy required')
    for key in ('binary','snapshot','ssh_config','health_key'):
        value=Path(p[key])
        if not value.is_absolute() or value.is_symlink() or not value.is_file():raise ValueError('Prepared private input missing: '+key)
    if hashlib.sha256(Path(p['binary']).read_bytes()).hexdigest()!=p['binary_sha256']:raise ValueError('Cluster binary checksum mismatch')
    snapshot=json.loads(Path(p['snapshot']).read_text());state=snapshot['state']
    bundle=snapshot.get('bundle',{})
    if bundle.get('version')!=1 or not isinstance(bundle.get('entries'),dict) or not bundle['entries']:
        raise ValueError('Prepared nonempty subscription bundle required before installation')
    if p['node'] not in state['members'] or state['primary'] not in state['members']:raise ValueError('Node absent from cluster snapshot')
    if len(set(state['members']))!=len(state['members']) or any(not re.fullmatch('[a-z][a-z0-9-]{0,20}',n) for n in state['members']):raise ValueError('Invalid members')
    key=Path(p['health_key']).read_text().strip()
    if not 32<=len(key)<=128 or any(c.isspace() for c in key):raise ValueError('Invalid observer credential')
    # Never accept ProxyCommand/LocalCommand/Include from an enrollment file.
    allowed={'host','hostname','user','port','identityfile','userknownhostsfile','stricthostkeychecking','identitiesonly','batchmode','connecttimeout','requesttty'}
    aliases={};current=None
    for line in Path(p['ssh_config']).read_text().splitlines():
        fields=line.split('#',1)[0].split()
        if not fields:continue
        if fields[0].lower() not in allowed or len(fields)!=2:raise ValueError('Unsupported SSH directive')
        if fields[0].lower()=='host':
            if fields[1] in aliases:raise ValueError('Duplicate SSH alias')
            current={};aliases[fields[1]]=current
        else:
            if current is None or fields[0].lower() in current:raise ValueError('Explicit per-peer SSH options required')
            current[fields[0].lower()]=fields[1]
        if fields[0].lower()=='stricthostkeychecking' and fields[1]!='yes':raise ValueError('Pinned host verification required')
    required={'dkbox2-'+purpose+'-'+n for n in state['members'] if n!=p['node'] for purpose in ('replica','console','handover')}
    if not required<=set(aliases):raise ValueError('Peer channels are not prepared')
    for alias in required:
        options=aliases[alias]
        if not {'hostname','user','port','identityfile','userknownhostsfile','stricthostkeychecking','identitiesonly','batchmode'}<=set(options):raise ValueError('Incomplete bounded peer channel')
        if options['user']!='root' or any(options[k]!='yes' for k in ('stricthostkeychecking','identitiesonly','batchmode')):raise ValueError('Unsafe peer authentication options')
        if not re.fullmatch(r'[a-zA-Z0-9:.\-]+',options['hostname']) or not 1<=int(options['port'])<=65535:raise ValueError('Invalid peer endpoint')
        for key in ('identityfile','userknownhostsfile'):
            value=Path(options[key])
            if not value.is_absolute() or value.is_symlink() or not value.is_file():raise ValueError('Missing prepared peer key or host pin')
    return p,snapshot


def files(plan):
    executable=Path(plan['binary']).read_bytes()
    if hashlib.sha256(executable).hexdigest()!=plan['binary_sha256']:
        raise ValueError('Cluster binary changed after verification')
    node=plan['node'];binary='/opt/dkbox2/bin/dkbox-cluster';db='/var/lib/dkbox2/cluster/state.db'
    config={'node':node,'binary':binary,'database':db,'ssh_config':'/etc/dkbox2/cluster/ssh_config'}
    unit='''[Unit]
Description=DKBOX personal subscription replica
After=network-online.target
[Service]
User=root
UMask=0077
ExecStart={binary} -db {db} -node {node} -max-age {age}s -offline-policy {offline} -health-key-file /etc/dkbox2/cluster-health.key -device-group serve
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/dkbox2/cluster
[Install]
WantedBy=multi-user.target
'''.format(binary=binary,db=db,node=node,age=plan['max_age_seconds'],offline=plan['offline_policy'])
    return {'etc/dkbox2/cluster-console.json':json.dumps(config).encode(),'etc/systemd/system/dkbox2-subscription-replica.service':unit.encode(),
            'etc/dkbox2/cluster/ssh_config':Path(plan['ssh_config']).read_bytes(),
            'etc/dkbox2/cluster-health.key':Path(plan['health_key']).read_bytes(),
            'opt/dkbox2/bin/dkbox-cluster':executable}


def init_journal(database, expected):
    # The account and IP workers require a durable journal even if automatic
    # elections are disabled. Creation must not enable voting or thaw a node.
    from cluster_election import tx
    with tx({'database':str(database)}) as (_,state,log,frozen,_):
        if frozen or state != expected or log.get('vote') or log.get('holds'):
            raise ValueError('Cluster changed during installation')


def install(plan,snapshot,root=Path('/'),run=subprocess.run,health=None):
    root=Path(root);node=json.loads((root/'opt/dkbox2/config/node.json').read_text());role=json.loads((root/'etc/dkbox2/management.json').read_text())
    if node['node']!=plan['node'] or role['primary']!=snapshot['state']['primary'] or role['role']!=('primary' if plan['node']==role['primary'] else 'secondary'):raise ValueError('Installation role differs from cluster plan')
    db=root/'var/lib/dkbox2/cluster/state.db'
    receipt=root/'var/lib/dkbox2/cluster/install.json'
    if (root/'etc/dkbox2/cluster-console.json').exists():raise ValueError('Cluster already installed; preserve its database and use management')
    resume=db.exists()
    if resume:
        if not receipt.is_file() or receipt.is_symlink() or json.loads(receipt.read_text())!={'state':'preparing','node':plan['node']}:
            raise ValueError('Existing database is not an unfinished installation')
        observed=run([str(root/'opt/dkbox2/bin/dkbox-cluster'),'-db',str(db),'-node',plan['node'],'export'],text=True,capture_output=True,check=True,timeout=30)
        saved=json.loads(observed.stdout)
        expected_state=dict(snapshot['state'])
        if not expected_state.get('snapshot'):expected_state['snapshot']=saved['state']['snapshot']
        if saved!={'state':expected_state,'bundle':snapshot['bundle']}:
            raise ValueError('Unfinished database differs from prepared snapshot; preserve and inspect')
    payload=files(plan)
    voters=sorted(snapshot['state']['members'])
    if len(voters)>7:raise ValueError('Device group supports up to seven voters')
    policy=dict(new_cluster=True,registrar='@cluster',ssh_config='/etc/dkbox2/cluster/ssh_config',
                voters=voters,baseline={},links={})
    payload['etc/dkbox2/device-group.json']=json.dumps(policy,sort_keys=True).encode()
    payload['opt/dkbox2/bin/dkbox-device-adapter']=payload['opt/dkbox2/bin/dkbox-cluster']
    if node.get('subscription_website') is not None:
        from cover_website import render
        payload['var/www/dkbox2-subscription/index.html']=render(node['subscription_website'])
    from cluster_participant import Participant
    for base in Participant.TIMERS:
        for suffix in ('.service','.timer'):
            name=base+suffix;payload['etc/systemd/system/'+name]=(ROOT/'templates'/name).read_bytes()
    for name in payload:
        path=root/name
        if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):raise ValueError('Symlink installation path')
        if path.exists() and path.read_bytes()!=payload[name]:raise ValueError('Existing runtime differs; do not overwrite: '+name)
    atomic(receipt,json.dumps({'state':'preparing','node':plan['node']}).encode())
    # Keep console hidden until the local adapter answers with the exact state.
    console=payload.pop('etc/dkbox2/cluster-console.json')
    for name,data in payload.items():
        if not (root/name).exists():atomic(root/name,data)
        if name=='var/www/dkbox2-subscription/index.html':
            # The adapter's private keys stay 0600; only site content is public.
            (root/name).parent.chmod(0o755)
            (root/name).chmod(0o644)
    binary=root/'opt/dkbox2/bin/dkbox-cluster';binary.chmod(0o755)
    (root/'opt/dkbox2/bin/dkbox-device-adapter').chmod(0o755)
    (root/'etc/dkbox2/device-group.json').chmod(0o600)
    if not resume:run([str(binary),'-db',str(db),'-node',plan['node'],'init'],input=json.dumps(snapshot),text=True,capture_output=True,check=True,timeout=60)
    expected=run([str(binary),'-db',str(db),'-node',plan['node'],'status'],text=True,capture_output=True,check=True,timeout=30)
    expected=json.loads(expected.stdout)['state']
    if root==Path('/'):init_journal(db,expected)
    run(['systemctl','daemon-reload'],check=True,capture_output=True,timeout=30)
    run(['systemctl','enable','--now','dkbox2-subscription-replica.service'],check=True,capture_output=True,timeout=30)
    if health is None:
        import time
        from cloudflare_dns import NoRedirect
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        def health():
            request=urllib.request.Request('http://127.0.0.1:2098/_dkbox/replica-health',headers={'Authorization':'Bearer '+Path(plan['health_key']).read_text().strip()})
            with opener.open(request,timeout=3) as response:return json.load(response)
        for attempt in range(10):
            try:observed=health();break
            except Exception:
                if attempt==9:raise ValueError('Local adapter not ready; console was not enabled') from None
                time.sleep(.5)
    else:observed=health()
    if observed['node']!=plan['node'] or observed['state']!=expected:raise ValueError('Adapter state mismatch; console was not enabled')
    atomic(root/'etc/dkbox2/cluster-console.json',console)
    if plan['node']==snapshot['state']['primary']:run(['systemctl','enable','--now','dkbox2-cluster-sync.timer'],check=True,capture_output=True,timeout=30)
    atomic(receipt,json.dumps({'state':'local_ready','node':plan['node'],'public_https_verified':False,'peer_acceptance_required':True}).encode())
    return {'state':'local_ready','menu':True,'public_https_verified':False,'peer_acceptance_required':True}


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--plan',type=Path,required=True);parser.add_argument('--apply',action='store_true');args=parser.parse_args()
    plan,snapshot=load_plan(args.plan)
    if not args.apply:
        print(json.dumps({'node':plan['node'],'primary':snapshot['state']['primary'],'members':snapshot['state']['members'],'files':sorted(files(plan)),'vpn_restarts':False,'public_https_verified':False}));return
    if os.geteuid()!=0 or ROOT!=Path('/opt/dkbox2'):raise ValueError('Use installed runtime as root')
    print(json.dumps(install(plan,snapshot)))


if __name__=='__main__':main()
