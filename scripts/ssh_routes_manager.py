"""Publish the local SSH destination list and update the main Xray without a restart."""
import copy
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import ssh_routes as routes
from native_transaction import atomic

ROOT = Path('/etc/dkbox2')
LOCAL = Path('/opt/dkbox2/config/node.json')
STATE = Path('/var/lib/dkbox2/ssh-routes')
ROUTED = Path('/run/dkbox-xray-routing/server.json')
PRIMARY_SOURCE = Path('/etc/dkbox-xray/server.json')


def trusted(path):
    st = path.lstat()
    if not path.is_file() or path.is_symlink() or st.st_uid or st.st_mode & 0o022:
        raise ValueError('Untrusted SSH inventory')
    return path.read_text()


def endpoint(row):
    name = row['node']
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}', name):
        raise ValueError('Invalid node')
    ipv4 = routes.address(row['ipv4'])
    ips = [str(ipv4)]
    if ipv4.version != 4:
        raise ValueError('Expected IPv4')
    if row.get('ipv6'):
        ipv6 = routes.address(row['ipv6'])
        if ipv6.version != 6:
            raise ValueError('Expected IPv6')
        ips.append(str(ipv6))
    return ips


def peer_ports(text):
    peers = {}
    name = None
    for line in text.splitlines():
        bits = line.split('#')[0].split()
        if not bits:
            continue
        key = bits[0].lower()
        if key == 'host':
            match = re.fullmatch(r'dkbox2-(?:handover-)?([a-z][a-z0-9-]{0,20})', bits[1])
            name = match[1] if match and len(bits)==2 else None
        elif name and key in ('hostname','port'):
            if len(bits)!=2:
                raise ValueError('Invalid peer')
            item = peers.setdefault(name,{})
            if key in item and item[key]!=bits[1]:
                raise ValueError('Conflicting peer data')
            item[key] = bits[1]
    return peers


def build(node, inventory, members, peers, local_ports, notices):
    own = node['node']
    rows = {r['node']: r for r in inventory}
    if len(rows)!=len(inventory) or own not in members:
        raise ValueError('Inconsistent node list')
    if own in rows and (rows[own]['ipv4']!=node['ipv4'] or rows[own]['site']!=node['site']):
        raise ValueError('Local identity mismatch')
    rows.setdefault(own,node)
    result = {}
    for name,row in rows.items():
        if name not in members:
            continue
        if not any(row['site']==z or row['site'].endswith('.'+z) for z in node['own_zones']):
            continue
        ips = endpoint(row)
        numbers = local_ports
        if name != own:
            peer = peers.get(name,{})
            if peer.get('hostname') not in ips+[row['site']]:
                continue
            notice = notices.get(name,{})
            numbers = (notice['ports'] if notice.get('ipv4')==ips[0] and notice.get('site')==row['site']
                       else [int(peer.get('port','22'))])
        for ip in ips:
            if ip in result:
                raise ValueError('Duplicate address')
            result[ip] = routes.ports(numbers)
    if node['ipv4'] not in result:
        raise ValueError('Local site outside configured zones')
    routes.rules(result)
    return result


def receive(sender, notice):
    # The authenticated sender may announce only its own SSH ports. Never
    # accept IPs from the network as route destinations.
    if not isinstance(notice,dict) or set(notice)!={'ipv4','site','ports'}:
        raise ValueError('Bad notice')
    inventory = json.loads(trusted(ROOT/'link-inventory.json'))['nodes']
    row, = [r for r in inventory if r['node']==sender]
    if (notice['ipv4']!=row['ipv4'] or notice['site']!=row['site'] or
            not re.fullmatch('[a-z][a-z0-9-]{0,20}',sender)):
        raise ValueError('Unexpected sender')
    routes.ports(notice['ports'])
    STATE.mkdir(parents=True,exist_ok=True,mode=0o700)
    atomic(STATE/(sender+'.json'),json.dumps(notice).encode())
    return True


def listeners():
    result=subprocess.check_output(['sshd','-T'],text=True,timeout=5)
    configured = {int(l.split()[1]) for l in result.splitlines() if l.startswith('port ')}
    active = subprocess.check_output(['ss','-H','-ltn'],text=True,timeout=5)
    listening = {int(l.split()[3].rsplit(':',1)[1]) for l in active.splitlines()}
    return routes.ports(sorted(configured & listening))


def inventory():
    node = json.loads(trusted(LOCAL))
    here = node['node']
    file = ROOT/'link-inventory.json'
    rows = json.loads(trusted(file))['nodes'] if file.exists() else []
    if not any(r['node']==here for r in rows):
        row = dict(node)
        info = subprocess.check_output(['ip','-j','-6','address','show','scope','global'],timeout=5)
        addresses = [a['local'] for link in json.loads(info) for a in link.get('addr_info',[])
                     if not a.get('temporary') and a.get('family')=='inet6']
        if len(addresses)==1:
            try:row['ipv6']=str(routes.address(addresses[0]))
            except ValueError:pass
        rows.append(row)
    peers = {}
    c = None
    if (ROOT/'cluster-console.json').is_file():
        import cluster_menu as menu
        c = menu.settings()
        if here!=c['node']:raise ValueError('Incorrect cluster identity')
        members = set(menu.local(c,'status')['state']['members'])
        peers = peer_ports(trusted(Path(c['ssh_config'])))
    else:
        f=ROOT/'peers/ssh_config'
        if f.exists():peers=peer_ports(trusted(f))
        members={here,*peers}
    notices = {}
    for name in members-{here}:
        if not re.fullmatch('[a-z][a-z0-9-]{0,20}',name):raise ValueError('Invalid member')
        f=STATE/(name+'.json')
        if f.exists():notices[name]=json.loads(trusted(f))
    numbers=listeners()
    table=build(node,rows,members,peers,numbers,notices)
    notice=dict(ipv4=node['ipv4'],site=node['site'],ports=numbers)
    return table,c,members-{here},notice


def announce(c, others, notice):
    if not c:return
    import cluster_menu as menu
    state=STATE/'notified'
    previous=json.loads(trusted(state)) if state.exists() else {}
    sent={}
    now=time.time()
    for name in sorted(others):
        old=previous.get(name,{})
        if old.get('notice')==notice and 0<=now-old.get('at',0)<21600:
            sent[name]=old
            continue
        req=dict(method='ssh_route_port',args=[notice],kwargs={})
        try:
            p=subprocess.run(menu.remote_args(c,name,'handover'),input=json.dumps(req),text=True,
                             capture_output=True,timeout=12)
            if p.returncode==0 and json.loads(p.stdout).get('result') is True:
                sent[name]=dict(at=now,notice=notice)
        except (ValueError,OSError,subprocess.SubprocessError):pass
    if previous!=sent:atomic(state,json.dumps(sent).encode())
    if set(sent)!=others:raise ValueError('Не все ноды подтвердили порт SSH')


def matches(routing,live):
    return [(r.get('ruleTag',''),r.get('outboundTag','')) for r in routing['rules']]==[
        (r.get('ruleTag',''),r.get('tag','')) for r in live]


def previous_projection(current, routed, approved, fingerprint):
    # Reconstruct the *entire* pinned JSON. Neither runtime file is trusted
    # to identify subscribers or to authorize additional routing changes.
    import dual_links
    try:
        prior = dual_links.unshared_probes(current, routed)
    except ValueError:
        prior = None
    if prior is not None and fingerprint(prior) == approved:
        return prior

    # rc.45 projects terminal AUTO video to the existing regional pool.
    # Older installs can also have the original unshared probe layout.
    import server_routing
    if not PRIMARY_SOURCE.is_file():
        raise ValueError('Не найдена исходная конфигурация Xray')
    source = json.loads(trusted(PRIMARY_SOURCE))
    if server_routing.compile_routes(source) != routed:
        raise ValueError('Не подтверждена проекция правил YouTube')
    legacy = server_routing.compile_routes(source, terminal_pool=False)
    before = legacy['routing']['rules']
    after = routed['routing']['rules']
    if len(before) != len(after):
        raise ValueError('Изменилось число правил YouTube')
    # Preserve IP accounting overlays, SSH exclusions and any inter-node
    # selectors verbatim. Each projected rule must have a unique match.
    for candidate in (current, prior):
        if candidate is None:
            continue
        result = copy.deepcopy(candidate)
        rows = result['routing']['rules']
        for old, new in zip(before, after):
            if old == new:
                continue
            if (old.get('outboundTag') != 'dkbox-warp-slot-auto'
                    or old.get('domain') != list(server_routing.YOUTUBE)
                    or new != dict({k:v for k,v in old.items() if k != 'outboundTag'},
                                   balancerTag=server_routing.VIDEO_GROUP)
                    or rows.count(new) != 1):
                raise ValueError('Неоднозначная замена выхода YouTube')
            rows[rows.index(new)] = old
        if fingerprint(result) == approved:
            return result
    raise ValueError('Не удалось подтвердить предыдущую конфигурацию учёта.')


def meter_update(path,base,cfg,manifest):
    """Require a complete replay of the approved startup and SSH rules."""
    import hashlib
    import ingress_meter
    def fingerprint(c):
        return hashlib.sha256(json.dumps(c,sort_keys=True).encode()).hexdigest()
    if manifest.is_symlink():raise ValueError('Unsafe meter path')
    if not manifest.exists():return None
    stat=manifest.stat()
    if not manifest.is_file() or stat.st_uid!=os.geteuid() or stat.st_mode & 0o022:
        raise ValueError('Unsafe meter file')
    raw=manifest.read_bytes()
    data=json.loads(raw)
    if data['config']==fingerprint(cfg):return None
    old=routes.apply(copy.deepcopy(base),[])
    expected=routes.apply(copy.deepcopy(old),routes.read())
    approved = data['config']
    if expected == cfg and approved not in (fingerprint(base), fingerprint(old)) and path == routes.RUNTIME and ROUTED.is_file() and not ROUTED.is_symlink():
        prior = previous_projection(base, json.loads(ROUTED.read_bytes()), approved, fingerprint)
        ingress_meter.inventory(prior)
        if ingress_meter.bind(prior, data['plan']) != ingress_meter.bind(cfg, data['plan']):
            raise ValueError('Изменились привязки учёта.')
        old = prior
    if expected!=cfg or approved not in (fingerprint(base),fingerprint(old)):
        raise ValueError('Помимо SSH изменились настройки Xray. Требуется отдельная проверка.')
    ingress_meter.bind(cfg,data['plan'])
    data['config']=fingerprint(cfg)
    def commit():
        if (path.is_symlink() or json.loads(path.read_bytes())!=cfg or manifest.is_symlink()
            or manifest.read_bytes()!=raw):
            raise ValueError('Настройки учёта изменились во время проверки SSH')
        atomic(manifest,json.dumps(data).encode(),stat)
    return commit


def refresh(extra, path=routes.RUNTIME, engine=None):
    if not path.is_file() or path.is_symlink():return 'no-pair-runtime'
    raw=path.read_bytes()
    base=json.loads(raw)
    cfg=routes.apply(copy.deepcopy(base),extra)
    commit=None
    if path==routes.RUNTIME:
        from ingress_seats import APPROVED
        commit=meter_update(path,base,cfg,APPROVED)
    if cfg==base and not commit:return 'current'
    if 'RoutingService' not in base.get('api',{}).get('services',[]):return 'no-api'
    if base['api'].get('listen')!='127.0.0.1:10095':raise ValueError('Unknown API')
    if engine is None:
        import ingress_seats as engine
        engine.HEARTBEAT.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    def current():return engine.api('lsrules')['rules']
    live=current()
    if engine.own(live):return 'deferred-limits'
    if not matches(base['routing'],live):raise ValueError('Unexpected active rules')
    if path.read_bytes()!=raw:raise ValueError('Concurrent configuration update')
    if cfg==base:
        commit()
        return 'meter-synced'
    stat=path.stat()
    data=json.dumps(cfg,ensure_ascii=False).encode()
    try:
        engine.reload_rules(cfg['routing'],live)
        if not matches(cfg['routing'],current()) or path.read_bytes()!=raw:
            raise ValueError('Rules not confirmed')
        atomic(path,data,stat)
        if commit:commit()
    except BaseException:
        observed=current()
        if matches(cfg['routing'],observed) and path.read_bytes() in (raw,data):
            engine.reload_rules(base['routing'],observed)
            if not matches(base['routing'],current()):raise RuntimeError('Rollback not verified')
            if path.read_bytes()==data:atomic(path,raw,stat)
        raise
    return 'updated'


def private_cluster(node):
    def private(value):
        return any(ipaddress.IPv4Address(value) in ipaddress.IPv4Network(prefix)
                   for prefix in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
    if node.get('ipv6') or not private(node['ipv4']):
        return False
    if not os.path.lexists(ROOT/'cluster-console.json'):
        return True
    import cluster_menu as menu
    c=menu.settings()
    if c['node']!=node['node']:raise ValueError('Incorrect cluster identity')
    members=set(menu.local(c,'status')['state']['members'])
    peers=peer_ports(trusted(Path(c['ssh_config'])))
    return c['node'] in members and all(n in peers and private(peers[n]['hostname'])
                                        for n in members-{c['node']})


def sync(publish=True):
    STATE.mkdir(exist_ok=True,parents=True,mode=0o700)
    with (STATE/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        # Private-only guests have no address to advertise. Existing rules or
        # an explicit link inventory must always pass through normal review.
        node=json.loads(trusted(LOCAL))
        if (not any(os.path.lexists(p) for p in (routes.FILE, ROOT/'link-inventory.json'))
                and private_cluster(node)):
            print('SSH: нет публичного адреса для исключений, частный адрес не опубликован',flush=True)
            return 'private-only'
        table,c,others,notice=inventory()
        encoded=json.dumps(table,sort_keys=True).encode()
        if not routes.FILE.exists() or trusted(routes.FILE).encode()!=encoded:
            atomic(routes.FILE,encoded)
            routes.FILE.chmod(0o644)
        result=refresh(routes.rules(table))
        print('SSH:',len(table),'addresses, Xray:',result,flush=True)
        if publish:announce(c,others,notice)
        return result


SERVICE="""[Unit]
Description=DKBOX SSH destination refresh
After=dkbox-xray.service network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -B /opt/dkbox2/scripts/ssh_routes_manager.py sync
TimeoutStartSec=270
Nice=10
"""
TIMER="""[Unit]
Description=Watch registered DKBOX SSH destinations
[Timer]
OnBootSec=45s
OnUnitInactiveSec=90s
RandomizedDelaySec=8s
[Install]
WantedBy=timers.target
"""
DROPIN="""[Service]
ExecStartPre=-/usr/bin/python3 -I /opt/dkbox2/scripts/ssh_routes.py
"""


def install():
    folder=Path('/etc/systemd/system')
    drop=folder/'dkbox-xray.service.d/zzzz-ssh-routes.conf'
    drop.parent.mkdir(exist_ok=True)
    for path,text in ((drop,DROPIN),(folder/'dkbox2-ssh-routes.service',SERVICE),
                      (folder/'dkbox2-ssh-routes.timer',TIMER)):
        if path.is_symlink() or (path.exists() and path.read_text()!=text):
            raise ValueError('Unexpected systemd unit')
        if not path.exists():
            atomic(path,text.encode())
            path.chmod(0o644)
    subprocess.run(['systemctl','daemon-reload'],check=True)
    subprocess.run(['systemctl','enable','--now','dkbox2-ssh-routes.timer'],check=True)


if __name__=='__main__':
    if sys.argv[1:]==['install']:install()
    elif sys.argv[1:]==['sync']:sync()
    else:raise SystemExit('install | sync')
