"""Authoritative subscription DNS. Membership is read from the signed-in cluster,
not inferred from availability. Only the enrollment host needs provider access.
"""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

import cluster_menu as cm
from subscription_zone import fqdn

ROOT=Path('/opt/dkbox-orbit')
CONF=Path('/etc/dkbox2/orbit-zone')
STATE=Path('/var/lib/dkbox-orbit')
UNIT='dkbox2-orbit'
CONFIG=CONF/'settings.json'
PUBLIC=CONF/'zone.json'
SECRET=CONF/'keys'
PEER='handover-orbit-info'
HEALTH=Path('/etc/dkbox2/cluster-health.key')

def write(path,value,mode=0o600):
    data=value if isinstance(value,bytes) else value.encode()
    fd,temp=tempfile.mkstemp(dir=path.parent)
    with os.fdopen(fd,'wb') as out:
        out.write(data)
        os.fchmod(fd,mode)
        out.flush()
        os.fsync(fd)
    os.replace(temp,path)

def read(p):
    return json.loads(p.read_bytes())

def address(value,version):
    ip=ipaddress.ip_address(value)
    if ip.version!=version or not ip.is_global or '%' in value or ip.is_multicast:
        raise ValueError('Public unicast address required')
    return str(ip)

def offer(local):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    cfg=read(CONFIG)
    key=Ed25519PrivateKey.from_private_bytes((SECRET/'sign').read_bytes())
    return dict(zone=cfg['zone'],node=local,addresses=cfg['addresses'],provider=(CONF/'provider.json').is_file(),
                public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex(),
                health=HEALTH.read_text().strip())

def descriptor(node,zone,meta):
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}',node) or meta['node']!=node or meta['zone']!=zone:
        raise ValueError('Invalid member identity')
    if not re.fullmatch('[0-9a-f]{64}',meta['public']) or not re.fullmatch('[!-~]{32,128}',meta['health']):
        raise ValueError('Invalid health or signing material')
    ips=meta['addresses']
    result={'A':address(ips['A'],4)}
    if 'AAAA' in ips:result['AAAA']=address(ips['AAAA'],6)
    return dict(node=node,addresses=result,public=meta['public'],health=meta['health'])

def ns_name(zone,node):
    return 'n'+hashlib.sha256((zone+'.'+node).encode()).hexdigest()[:12]+'.'+zone.split('.',1)[1]

def topology(cfg,members,items):
    zone=cfg['zone']
    fqdn(zone)
    if len(zone.split('.'))<3 or len(set(members))!=len(members) or not 2<=len(members)<=7:
        raise ValueError('Delegated zone requires 2–7 distinct authorities')
    order=[n for n in cfg['order'] if n in members]
    order+=sorted(set(members)-set(order))
    if len(order)!=len(members):raise ValueError('Duplicate priority')
    peers=[descriptor(n,zone,items[n]) for n in order]
    ips=[ip for p in peers for ip in p['addresses'].values()]
    if len(set(ips))!=len(ips):raise ValueError('Duplicate address')
    return dict(zone=zone,hostname=zone,interval=20,max_age=3600,offline_policy='last-accepted',
                ns=[ns_name(zone,n) for n in order],
                endpoints=[dict(node=p['node'],addresses=p['addresses']) for p in peers],
                issuers=[dict(node=p['node'],ip=p['addresses']['A'],public=p['public']) for p in peers])

def discover(c,member):
    if member==c['node']:return offer(member)
    args=cm.remote_args(c,member,'handover')
    args[-1]=PEER
    p=sp.run(args,stdin=sp.DEVNULL,capture_output=True,timeout=18,check=True)
    if len(p.stdout)>2048:raise ValueError('Unexpected peer reply')
    return json.loads(p.stdout)

def render_nsd(zone,ips,port):
    fqdn(zone)
    if port not in (53,10553):raise ValueError('Unexpected port')
    bind=''.join('  ip-address: '+address(ip,4 if k=='A' else 6)+'@'+str(port)+'\n' for k,ip in ips.items())
    return f'''server:
{bind}  zonesdir: "/run/{UNIT}"
  username: ""
  chroot: ""
  database: ""
  pidfile: "/run/{UNIT}/nsd.pid"
  xfrdfile: "/run/{UNIT}/xfrd.state"
  xfrdir: "/run/{UNIT}"
  hide-version: yes
  hide-identity: yes
  refuse-any: yes
  minimal-responses: yes
  tcp-count: 20
  tcp-timeout: 5
  rrl-size: 10000
  rrl-ratelimit: 10
  rrl-slip: 2
  ipv4-edns-size: 1232
  ipv6-edns-size: 1232
remote-control:
  control-enable: no
zone:
  name: "{zone}"
  zonefile: "{STATE}/answers.zone"
'''

def unit(members):
    libs=ROOT/'runtime/usr/lib'/os.uname().machine
    libs=str(libs)+'-linux-gnu'
    creds=''.join(f'LoadCredential={node}:{SECRET}/{node}.health\n' for node in sorted(members))
    return f'''[Unit]
Description=DKBOX delegated subscription DNS
After=network-online.target dkbox2-subscription-replica.service
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
DynamicUser=yes
StateDirectory=dkbox-orbit
RuntimeDirectory={UNIT}
Environment=PATH={ROOT}/runtime/usr/bin:/usr/bin:/bin
Environment=LD_LIBRARY_PATH={libs}
Environment=PYTHONPATH=/opt/dkbox2/scripts
{creds}ExecStart=/usr/bin/python3 -u {ROOT}/lib/subscription_zone_agent.py {PUBLIC} {STATE} {ROOT}/runtime/usr/sbin {CONF}/nsd.conf
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
MemoryMax=160M
CPUQuota=20%
TimeoutStopSec=8
Restart=always
RestartSec=8
[Install]
WantedBy=multi-user.target
'''
def ctl(*args):
    sp.run(['systemctl',*args],check=True,timeout=45)

def configure(zone,order,ipv4,ipv6=None):
    fqdn(zone)
    if len(zone.split('.'))<3:raise ValueError('Dedicated subdomain required')
    if not any(zone.endswith('.'+z) for z in read(Path('/opt/dkbox2/config/node.json'))['own_zones']):
        raise ValueError('Unmanaged zone')
    ips={'A':address(ipv4,4)}
    if ipv6:ips['AAAA']=address(ipv6,6)
    if CONFIG.exists() and read(CONFIG)['zone']!=zone:raise ValueError('Explicit migration required')
    CONF.mkdir(exist_ok=True,mode=0o755)
    SECRET.mkdir(mode=0o700,exist_ok=True)
    (CONF/'proof').mkdir(mode=0o755,exist_ok=True)
    if not (SECRET/'sign').exists():write(SECRET/'sign',os.urandom(32))
    write(CONFIG,json.dumps(dict(zone=zone,addresses=ips,order=order)))

def reconcile(port=53,activate=True,members=None):
    cfg=read(CONFIG)
    c=cm.settings()
    status=cm.local(c,'status')
    state=status['state']
    members=members if members is not None else state['members']
    if status['frozen'] or c['node'] not in members:raise ValueError('Membership not confirmed')
    with ThreadPoolExecutor(max_workers=6) as pool:
        items=dict(zip(members,pool.map(lambda n:discover(c,n),members)))
    z=topology(cfg,members,items)
    local=c['node']
    z.update(local=local,check_ip=cfg['addresses']['A'],check_port=port,
             seed=[state['epoch'],state['revision'],state['snapshot']],
             signing_key=str(SECRET/'sign'),challenge=str(CONF/'proof/challenge'))
    current=read(PUBLIC) if PUBLIC.exists() else {}
    if current and current.get('seed',[])[:2]>z['seed'][:2]:raise ValueError('Snapshot regressed')
    path=Path('/etc/systemd/system')/(UNIT+'.service')
    files={path:unit(members),CONF/'nsd.conf':render_nsd(cfg['zone'],cfg['addresses'],port)}
    for n in members:files[SECRET/(n+'.health')]=items[n]['health']
    changed=any(not p.exists() or p.read_text()!=data for p,data in files.items())
    if not changed and dict(current,seed=z['seed'])==z:return
    if cm.local(c,'status')['state']['members']!=state['members']:raise ValueError('Membership changed')
    files[PUBLIC]=json.dumps(z,sort_keys=True)
    apply_files(files,z,activate)

def dependencies(dest):
    if (dest/'usr/sbin/nsd').is_file() and (shutil.which('dig') or (dest/'usr/bin/dig').is_file()):
        return
    dest.mkdir(parents=True,exist_ok=True)
    names=['nsd']
    if not shutil.which('dig'):names.append('bind9-dnsutils')
    out=sp.check_output(['apt-get','-s','install','--no-install-recommends',*names],text=True)
    packages=sorted(set(names+[l.split()[1] for l in out.splitlines() if l.startswith('Inst ')]))
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        sp.run(['apt-get','download',*packages],cwd=tmp,check=True,capture_output=True,timeout=140)
        for deb in Path(tmp).glob('*.deb'):
            sp.run(['dpkg-deb','-x',str(deb),str(dest)],check=True)
    for file in ['nsd','nsd-checkzone','nsd-checkconf']:
        if not (dest/'usr/sbin'/file).is_file():raise RuntimeError('Missing NSD')

def runtime():
    dependencies(ROOT/'runtime')
    lib=ROOT/'lib'
    lib.mkdir(exist_ok=True)
    for name in ['subscription_failover','subscription_zone','subscription_zone_agent','subscription_zone_acme']:
        write(lib/(name+'.py'),Path(__file__).with_name(name+'.py').read_bytes(),0o644)
def verify_authority(z):
    import time
    env=dict(os.environ,PATH=str(ROOT/'runtime/usr/bin')+':/usr/bin:/bin',
             LD_LIBRARY_PATH=str(ROOT/'runtime/usr/lib'/os.uname().machine)+'-linux-gnu')
    for _ in range(18):
        time.sleep(5)
        if not path_active():continue
        for kind in (('NS',) if (CONF/'join-pending').is_file() else ('NS','A','AAAA')):
            if kind!='NS' and not any(kind in p['addresses'] for p in z['endpoints']):continue
            r=sp.run(['dig','@'+z['check_ip'],z['zone'],kind,'+short','+tries=1','+time=1'],
                     capture_output=True,text=True,env=env,timeout=4)
            values={v.rstrip('.') for v in r.stdout.split()}
            if r.returncode:break
            if kind=='NS':
                if values!=set(z['ns']):break
            elif len(values)!=1 or not values<={e['addresses'].get(kind) for e in z['endpoints']}:break
        else:return
    raise RuntimeError('No verified Orbit answer')

def apply_files(files,z,activate):
    prior={p:p.read_bytes() if p.exists() else None for p in files}
    try:
        for p,data in files.items():write(p,data,0o600 if p.parent==SECRET else 0o644)
        if activate:
            ctl('daemon-reload')
            ctl('enable',UNIT)
            ctl('restart',UNIT)
            verify_authority(z)
    except Exception:
        for p,data in prior.items():
            if data is None:p.unlink(missing_ok=True)
            else:write(p,data,0o600 if p.parent==SECRET else 0o644)
        if activate:
            if prior[PUBLIC] is None:sp.run(['systemctl','disable','--now',UNIT],capture_output=True)
            ctl('daemon-reload')
            if prior[PUBLIC] is not None:ctl('restart',UNIT)
        raise

def prepare_join():
    """Fetch a certificate via signed DNS-01 only after membership has converged."""
    from node_config import load_node
    from subscription_https import install as publish_site
    node=load_node(required=True)
    zone=read(CONFIG)['zone']
    if not PUBLIC.exists():return
    if not (CONF/'join-pending').is_file():return
    env=dict(os.environ,PATH=str(ROOT/'runtime/usr/bin')+':/usr/bin:/bin',
             LD_LIBRARY_PATH=str(ROOT/'runtime/usr/lib'/os.uname().machine)+'-linux-gnu')
    z=read(PUBLIC)
    if (CONF/'manual-delegation').is_file():
        from orbit_manual import verify
        if not verify(z):return
    for issuer in z['issuers']:
        ips=sp.check_output(['dig','@'+issuer['ip'],zone,'NS','+short','+time=2','+tries=1'],env=env,timeout=4,text=True)
        if set(x.rstrip('.') for x in ips.split())!=set(z['ns']):return
    delegated=sp.check_output(['dig',zone,'NS','+short','+time=3','+tries=1'],env=env,timeout=6,text=True)
    if {n.rstrip('.') for n in delegated.split()} != set(z['ns']):return
    hook='/opt/dkbox2/scripts/subscription_acme_hook.py'
    if not Path('/etc/letsencrypt/live',zone,'fullchain.pem').exists():
        sp.run(['certbot','certonly','--manual','--preferred-challenges','dns',
                '--manual-auth-hook','/usr/bin/python3 '+hook+' auth','--manual-cleanup-hook','/usr/bin/python3 '+hook+' cleanup',
                '--cert-name',zone,'-d',zone,'--non-interactive','--agree-tos','--register-unsafely-without-email'],
               check=True,timeout=480,capture_output=True)
    publish_site(node,None,cm.local(cm.settings(),'status')['state'])
    (CONF/'join-pending').unlink()


def retirement_check(node):
    if not PUBLIC.is_file():return
    z=read(PUBLIC)
    members=[e['node'] for e in z['endpoints']]
    if node not in members:return
    if len(members)<3:
        raise ValueError('Сначала добавьте ещё один сервер DNS подписок, чтобы после вывода осталось два.')
    c=cm.settings()
    import orbit_parent as parent
    if parent.LIVE.exists():
        packet=read(parent.LIVE)
        if parent.header(packet)!=parent.roster(z):
            raise ValueError('Сначала завершите сверку родительской зоны')
        state=cm.local(c,'status')['state']
        left=[n for n in members if n!=node]
        req=dict(op='status',epoch=state['epoch'],plan=parent.roster(z))
        replies=parent.gather(c,left,lambda n:req)
        if sum(v==parent.generation(packet) for v in replies.values())<=len(members)//2:
            raise ValueError('Недостаточно подтверждённых частей для изменения делегации')
        return
    if discover(c,node).get('provider'):
        import orbit_provider
        if not orbit_provider.PROVIDER.is_file():
            # Only reuse a credential already entrusted to this coordinator.
            # Do not transfer or log the departing node's Cloudflare token.
            token=Path('/etc/dkbox2/secrets/retirement-cloudflare-token')
            if not token.is_file():
                raise ValueError('Перед выводом нужен доступ к родительской зоне на оставшейся ноде.')
            return orbit_provider.adopt(z,token)


def roster(state):
    """Only explicit completed retirements can shrink a still-published roster."""
    members=list(state['members'])
    registry=Path('/etc/dkbox2/peers/ssh_config')
    if registry.is_file():
        from node_retirement import aliases
        registered=aliases(registry.read_bytes())
        for p in Path('/var/lib/dkbox2/node-retirement-full').glob('*/state.json'):
            receipt=read(p)
            node=receipt.get('node')
            if (receipt.get('state')=='complete' and node in members
                and node!=state['primary'] and node not in registered):
                members.remove(node)
    return dict(members=members,epoch=state['epoch'],primary=state['primary'],order=read(CONFIG)['order'])

def confirmed_members(c,state):
    if state['primary']==c['node']:
        result=roster(state)
    else:
        args=cm.remote_args(c,state['primary'],'handover')
        args[-1]='handover-orbit-roster'
        proc=sp.run(args,stdin=sp.DEVNULL,capture_output=True,timeout=18,check=True)
        result=json.loads(proc.stdout)
    members=result['members']
    if (result['epoch']!=state['epoch'] or result['primary']!=state['primary']
        or not set(members)<=set(state['members']) or state['primary'] not in members
        or not 2<=len(members)<=7 or len(members)!=len(set(members))):
        raise ValueError('Unconfirmed Orbit membership')
    if 'order' in result:
        order=result['order']
        if not isinstance(order,list) or len(set(order))!=len(order) or not all(
                re.fullmatch('[a-z][a-z0-9-]{0,20}',n) for n in order):
            raise ValueError('Invalid priority')
        cfg=read(CONFIG)
        if cfg['order']!=order:write(CONFIG,json.dumps(dict(cfg,order=order)))
    return members

def arm():
    directory=Path('/etc/systemd/system')
    name=UNIT+'-membership'
    write(directory/(name+'.service'),f"""[Unit]
Description=Reconcile the approved DKBOX subscription authorities
After=network-online.target
[Service]
Type=oneshot
TimeoutStartSec=640
UMask=0077
ExecStart=/usr/bin/python3 /opt/dkbox2/scripts/orbit_authority.py sync
""",0o644)
    write(directory/(name+'.timer'),"""[Unit]
Description=Follow DKBOX subscription membership
[Timer]
OnBootSec=2min
OnUnitInactiveSec=150s
RandomizedDelaySec=45
[Install]
WantedBy=timers.target
""",0o644)
    ctl('daemon-reload')
    ctl('enable','--now',name+'.timer')

def sync():
    import fcntl
    with (CONF/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        c=cm.settings()
        status=cm.local(c,'status')
        if status['frozen']:return
        state=status['state']
        members=confirmed_members(c,state)
        if c['node'] not in members:
            raise ValueError('Host retired, cannot publish')
        current=read(PUBLIC) if PUBLIC.exists() else {}
        prev={p['node'] for p in current.get('endpoints',[])}
        if prev!=set(members):
            # One restart at a time, independently of timer jitter.
            # Hosts that are not enrolled yet may bootstrap in parallel.
            if prev:
                import time
                slots=sorted(members)
                if slots[(int(time.time())//120)%len(slots)]!=c['node']:
                    return
            reconcile(members=members)
            return
        if not path_active():
            ctl('start',UNIT)
            return
        if not (CONF/'manual-delegation').is_file() and c['node']==state['primary'] and ((CONF/'parent/current').exists() or (CONF/'provider.json').exists()):
            import orbit_parent
            os.environ['PATH']=str(ROOT/'runtime/usr/bin')+':/usr/bin:/bin'
            os.environ['LD_LIBRARY_PATH']=str(ROOT/'runtime/usr/lib'/os.uname().machine)+'-linux-gnu'
            orbit_parent.sync(c,state,current)
        prepare_join()

def path_active():
    return sp.run(['systemctl','is-active','--quiet',UNIT]).returncode==0

def install(join=False,parent=None,manual=False):
    marker=CONF/'manual-delegation'
    if manual and (join or parent or (CONF/'provider.json').exists() or (CONF/'parent/current').exists()):
        raise ValueError('Для смены действующего режима DNS нужна отдельная миграция')
    if not manual and marker.exists():raise ValueError('У этой зоны ручное делегирование')
    from node_config import load_node
    node=load_node(required=True)
    zone=node['subscription_address']
    status=cm.local(cm.settings(),'status')
    members=status['state']['members']
    if not 2<=len(members)<=7:raise ValueError('Orbit needs 2–7 members')
    addresses=json.loads(sp.check_output(['ip','-j','address','show','scope','global']))
    v6=[ip['local'] for interface in addresses for ip in interface.get('addr_info',[])
        if ip['family']=='inet6' and ipaddress.ip_address(ip['local']).is_global and not ip.get('temporary')]
    configure(zone,[status['state']['primary']],node['ipv4'],v6[0] if len(v6)==1 else None)
    runtime()
    if parent:
        if status['state']['primary']!=node['node']:raise ValueError('Parent setup on initial coordinator only')
        import orbit_provider
        orbit_provider.bootstrap(zone,parent)
    if manual:
        write(marker,zone)
        print('После подготовки нод откройте управление схемой, пункт 7, или выполните python3 /opt/dkbox2/scripts/orbit_manual.py')
    if manual or join or parent:write(CONF/'join-pending','1')
    arm()

if __name__=='__main__':
    if os.geteuid()!=0 or os.getenv('SSH_ORIGINAL_COMMAND'):raise SystemExit('Local administrator required')
    if len(sys.argv)==3 and sys.argv[1]=='install':install(parent=Path(sys.argv[2]))
    elif sys.argv[1:]==['manual']:install(manual=True)
    elif sys.argv[1:]==['join']:install(True)
    elif sys.argv[1:]==['sync']:sync()
    else:raise SystemExit('Expected install or sync')
