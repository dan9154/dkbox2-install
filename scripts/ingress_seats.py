"""IP seats for audited personal entry points. Disabled without a local roster.

Only the coordinator collects complete rounds. Only a local entry can enforce
an excess it saw itself. Rules target the subscription and listener. A local
watchdog removes our tags on expired or interrupted rounds. No firewall bans.
"""
from concurrent.futures import ThreadPoolExecutor,wait
from contextlib import closing
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time

import account_sync
import ingress_ip
import usage_view
import network_budget
from cluster_menu import settings,remote_args
from cluster_election import probe

ROSTER=Path('/etc/dkbox2/ip-seats.json')
CONFIG=Path('/run/dkbox-xray-pairs/config.json')
APPROVED=Path('/var/lib/dkbox2-ingress-observation/approved.json')
SITE=Path('/etc/nginx/conf.d/dkbox-local-cover.conf')
XRAY='/usr/local/lib/dkbox-xray/xray'
API='--server=127.0.0.1:10095'
HEARTBEAT=Path('/run/dkbox2-ip-seats/last')
REPORT=HEARTBEAT.with_name('summary.json')
ERRORS=(ValueError,TypeError,KeyError,OSError,sqlite3.Error,subprocess.SubprocessError)
PACKET_LIMIT=256*1024


def members(c):
    if ROSTER.is_symlink() or ROSTER.stat().st_mode&0o077:raise ValueError('Unsafe roster')
    roster=json.loads(ROSTER.read_bytes())
    if roster!='cluster':return roster
    from cluster_rejoin import entries
    return sorted(entries(c,probe(c)[0]))


def setup(c,nodes):
    from device_limits import ip_limit
    from ingress_meter import digest
    state,journal,frozen=probe(c)
    cfg=account_sync.policy()
    if (cfg['registrar']!='@cluster' or frozen or journal.get('vote')
            or not nodes or sorted(set(nodes))!=nodes or not set(nodes)<=set(state['members'])):
        raise ValueError('Entry roster changed')
    primary=account_sync.authority(cfg,state)
    profiles={}
    limits={}
    meters={}
    budgets={}
    accounts={}
    dual=set()
    invalid=set()
    with closing(sqlite3.connect(Path(c['database']).as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        for link,rule in cfg['links'].items():
            limit=ip_limit(rule)
            if not limit and not rule.get('budget'):continue
            uid=rule['subject']
            limits[uid]=limit
            if rule.get('ip_dual') is True and limit:dual.add(uid)
            meters[uid]=rule.get('meter')
            if rule.get('budget'):
                account=rule.get('billing_subject',uid)
                if not account_sync.HEX.fullmatch(account) or accounts.setdefault(uid,account)!=account:
                    raise ValueError('Inconsistent billing account')
                budgets[uid]=rule['budget']
            try:
                response=db.execute('SELECT response FROM subscription_responses WHERE path_hash=?',(link,)).fetchone()
                if not response:raise ValueError('Missing subscription')
                variants=json.loads(response[0])['variants']
                paths=json.loads(variants['incy-json']['body'])
                found=[digest(u['id']) for profile in paths
                       for o in profile['outbounds'] if o.get('protocol')=='vless'
                       for peer in o['settings']['vnext'] for u in peer['users']]
                if not paths or len(found)!=len(paths):raise ValueError('Unverified profile')
                profiles.setdefault(uid,set()).update(found)
            except (TypeError,KeyError,AttributeError,ValueError):
                invalid.add(uid)
    owners={}
    for uid,ids in profiles.items():
        for ident in ids:
            prior=owners.setdefault(ident,uid)
            if prior!=uid:invalid.update((prior,uid))
    for uid in invalid:profiles.pop(uid,None)
    policy_id=account_sync.fingerprint(cfg)
    signature=[state['epoch'],primary,nodes,policy_id]
    scope=digest(json.dumps(signature))
    return dict(scope=scope,policy_id=policy_id,primary=primary,epoch=state['epoch'],profiles=profiles,limits=limits,
                meters=meters,budgets=budgets,accounts=accounts,dual=dual,invalid=invalid)


def api(op,*args,assets='/var/lib/dkbox2/geo/current'):
    env=dict(os.environ,XRAY_LOCATION_ASSET=str(assets))
    # A busy core can continue building its matcher after the client exits.
    # Allow for compilation, still below the 75 s watchdog. Never renew a
    # decision before reading back the exact live rule order.
    limit=48 if op=='adrules' else 3
    process=subprocess.run([XRAY,'api',op,API,f'-timeout={limit}',*args],capture_output=True,
                           timeout=limit+2 if op=='adrules' else 4,env=env)
    if process.returncode and op=='statsonlineiplist' and len(args)==2 and args[0]=='-email':
        # Only for an already verified local client on an online-enabled
        # listener. Xray allocates this counter on the first connection.
        name='user>>>'+args[1]+'>>>online'
        msg=(process.stdout+process.stderr).strip()
        if msg==('failed to get stats: rpc error: code = NotFound desc = '+name+' not found.').encode():
            return dict(name=name,ips={})
    process.check_returncode()
    raw=process.stdout
    if op=='bi':return raw.decode()
    return json.loads(raw) if op in ('lsrules','statsonlineiplist') else None


def local_inputs(context,config):
    """Match issued credentials and the personal Xray label, never transit."""
    import ingress_meter as meter
    import re
    from collections import Counter
    plan=json.loads(APPROVED.read_bytes())['plan'] if APPROVED.is_file() else {}
    clients=list(meter.clients(config))
    names=Counter(u.get('email','').lower() for _,u in clients)
    identities=Counter(meter.digest(u['id']) for _,u in clients)
    transit=meter.transit(config)
    mapping={i:uid for uid,ids in context['profiles'].items() for i in ids}
    labels={}
    found=set()
    for inbound,u in clients:
        ident=meter.digest(u['id'])
        uid=mapping.get(ident)
        if not uid:continue
        label=u.get('email','')
        expected=context['meters'].get(uid) or plan.get(ident)
        if (not expected or plan.get(ident,expected)!=expected or names[label.lower()]!=1
                or identities[ident]!=1 or ident in transit or not inbound or u.get('level',0)!=0
                or not re.fullmatch('user-'+expected[:24]+'-[a-f0-9]{16}@dkbox',label)):
            continue
        labels[label]=(uid,inbound)
        found.add(ident)
    return labels,found


def online_window(labels,active,failed):
    """Observe short-lived flows without extending sightings across rounds.

    Xray can drop a source as soon as one of its concurrent streams closes.
    Recheck active accounts over a bounded window. Do not mix in failed
    counters or make more SSH trips. Idle entries need only the initial pass.
    """
    if not labels:return
    start=time.monotonic()
    for offset in (0,.55,1.15,1.8,2.55,3.2):
        check=[(name,uid) for name,uid in labels.items()
               if uid not in failed and (offset<=.55 or active.get(uid))]
        if not check:return
        remaining=start+offset-time.monotonic()
        if remaining>0:time.sleep(remaining)
        for label,uid in check:
            try:
                reply=api('statsonlineiplist','-email',label)
                ips=ingress_ip.active_ips({label:uid},{label:reply})[uid]
                active.setdefault(uid,set()).update(map(str,ips))
            except ERRORS:
                failed.add(uid)
        if time.monotonic()-start>=4:break


def sample(ctx,config):
    labels,found=local_inputs(ctx,config)
    active={}
    failed=set()
    checked={}
    counters={}
    for label,(uid,inbound) in labels.items():
        if not ctx['limits'][uid]:continue
        try:
            if inbound not in checked:
                listener,=[i for i in config['inbounds'] if i.get('tag')==inbound]
                stream=listener.get('streamSettings',{})
                if stream.get('network') in ('tcp','raw'):
                    checked[inbound]=(listener.get('listen') in ('0.0.0.0','::') and
                        stream.get('security')=='reality' and not stream.get('sockopt',{}).get('acceptProxyProtocol')
                        and not stream.get('tcpSettings',{}).get('acceptProxyProtocol')
                        and config['policy']['levels']['0']['statsUserOnline'] is True)
                else:
                    candidate,edges=ingress_ip.candidate(config,{label})
                    site=SITE.read_text()
                    checked[inbound]=candidate==config and ingress_ip.edge_preview(site,edges)==site
            if not checked[inbound]:raise ValueError('Source not verified')
            counters[label]=uid
        except ERRORS:
            failed.add(uid)
    online_window(counters,active,failed)
    day=usage_view.today_utc().isoformat()
    meter=None
    try:
        totals=network_budget.sample(ctx['budgets'],labels,config,ctx.get('accounts'))
        # A query spanning midnight cannot certify which UTC day it sampled.
        if usage_view.today_utc().isoformat()!=day:totals={}
        elif totals:meter=network_budget.receipts(ctx,day)
    except ERRORS:totals={}
    return dict(scope=ctx['scope'],found=sorted(found),totals=totals,day=day,meter=meter,
                active={uid:sorted(ips) for uid,ips in active.items() if uid not in failed})


def combine(ctx,nodes,packets):
    if set(packets)!=set(nodes):raise ValueError('Missing entry')
    expected=set().union(*ctx['profiles'].values())
    seen=set()
    entries={}
    reads={}
    for node,row in packets.items():
        if row['scope']!=ctx['scope'] or seen.intersection(row['found']):
            raise ValueError('Different policy or duplicate entry')
        seen.update(row['found'])
        uids={u for u,ids in ctx['profiles'].items() if ids.intersection(row['found'])}
        if uids!=set(row['active']):raise ValueError('Missing user')
        entries[node]={u:u for u in uids}
        reads[node]={u:dict(name='user>>>'+u+'>>>online',ips={ip:1 for ip in ips})
                     for u,ips in row['active'].items()}
    if expected!=seen:raise ValueError('Incomplete coverage')
    return entries,reads


def own(rows):
    return [r['ruleTag'] for r in rows if r.get('ruleTag','').startswith('ip-seat-')]


def remove():
    for tag in own(api('lsrules')['rules']):
        api('rmrules',tag)


def route_assets(routing,folder):
    """Pass unchanged protobuf entries to the adrules client, never change the
    running core's asset directory. Large geosite files are read per reference.
    Stop before the RPC on unsupported references or incomplete categories.
    """
    import mmap
    import route_geo
    from collections import Counter
    wanted={'geosite':Counter(),'geoip':Counter()}
    for rule in routing['rules']:
        for field in ('domain','domains','ip','source','sourceIP','sourceIp'):
            for value in rule.get(field,[]):
                prefix,sep,tag=value.lower().partition(':')
                if not sep:continue
                if prefix.startswith('ext'):raise ValueError('External routing asset')
                if prefix in wanted:
                    _,code=route_geo.selector(prefix+':'+tag.split('@',1)[0].removeprefix('!'))
                    wanted[prefix][code]+=1
    # Resolve the current link once so both files refer to the same edition.
    root=route_geo.ROOT.resolve()
    for kind,names in wanted.items():
        if not names:continue
        name=kind+'.dat'
        records={}
        with (root/name).open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as data:
            for code,a,b in route_geo.index(data):
                if code not in names:continue
                if code in records:raise ValueError('Duplicate routing category')
                records[code]=(a,b)
            if set(records)!=set(names):raise ValueError('Missing routing category')
            with (folder/name).open('xb') as out:
                for code,_ in names.most_common():
                    a,b=records[code]
                    out.write(route_geo.WIRE['length_field'](1,data[a:b]))


def shared_ip_matcher(routing,folder):
    """Deduplicate only the exact dual-stack destination catch-all.

    Keep an IP condition even on IPOnDemand. A user-only rule would also
    match unresolved domains. Xray reads ext: assets in the core process,
    not just the CLI, so publish one immutable, content-addressed file.
    """
    import route_geo
    pair=['0.0.0.0/0','::/0']
    if sum(r.get('ip')==pair for r in routing['rules'])<2:return routing
    field=route_geo.WIRE['length_field']
    entry=field(1,b'ALL')+b''.join(field(2,field(1,ipaddress.ip_network(cidr).network_address.packed)) for cidr in pair)
    data=field(1,entry)
    name='dkbox-dual-'+hashlib.sha256(data).hexdigest()[:16]+'.dat'
    root=route_geo.ROOT.resolve(strict=True)
    asset=root/name
    if not asset.exists():
        with tempfile.NamedTemporaryFile(dir=root) as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(),0o644)
            try:os.link(f.name,asset)
            except FileExistsError:pass
    if (asset.is_symlink() or not asset.is_file() or asset.stat().st_mode&0o022
            or asset.stat().st_size!=len(data) or asset.read_bytes()!=data):
        raise ValueError('Unverified dual-stack matcher')
    if folder.resolve()!=root:(folder/name).write_bytes(data)
    ref='ext:'+name+':ALL'
    return dict(routing,rules=[dict(row,ip=[ref]) if row.get('ip')==pair else row
                               for row in routing['rules']])


def selection(tag):
    response=api('bi',tag)
    _,start,tail=response.partition('- Selecting Override:')
    choice,end,_=tail.partition('- Selects:')
    parts=choice.strip().split()
    if not start or not end or len(parts) not in (1,2) or parts[0]!='1':
        raise ValueError('Unverified balancer')
    return parts[1] if len(parts)==2 else None


def reload_rules(routing,current,*,existing=None):
    # Replacing a table resets Xray's manual balancer selections. Read them
    # before the change, then restore only cleared overrides, never newer ones.
    balancers=[b['tag'] for b in (routing.get('balancers',[]) if existing is None else existing)]
    with tempfile.TemporaryDirectory(dir=HEARTBEAT.parent) as tmp:
        folder=Path(tmp)
        route_assets(routing,folder)
        routing=shared_ip_matcher(routing,folder)
        path=folder/'pending.json'
        path.write_text(json.dumps(dict(routing=routing)))
        with ThreadPoolExecutor(max_workers=2) as pool:
            selected={b:v for b,v in zip(balancers,pool.map(selection,balancers)) if v}
        if api('lsrules')['rules']!=current:
            raise ValueError('Concurrent routing change')
        try:
            api('adrules',str(path),assets=folder)
        finally:
            failed=False
            for tag,target in selected.items():
                try:
                    if not selection(tag):
                        api('bo','-b',tag,target)
                        if selection(tag)!=target:failed=True
                except ERRORS:
                    failed=True
            if failed:raise ValueError('Balancer restoration incomplete')


def confirm():
    with tempfile.NamedTemporaryFile(dir=HEARTBEAT.parent,delete=False) as f:
        f.write(str(time.monotonic()).encode())
    os.replace(f.name,HEARTBEAT)


def update(ctx,config,denied,paused=()):
    labels,_=local_inputs(ctx,config)
    if set(denied)-set(ctx['limits']):raise ValueError('Unexpected account')
    targets={u:{ipaddress.ip_address(a) for a in addrs} for u,addrs in denied.items()}
    for uid,addrs in targets.items():
        if any(a.version==6 for a in addrs) and uid not in ctx.get('dual',()):
            raise ValueError('IPv6 enforcement is disabled')
    if any(not ctx['budgets'].get(u,{}).get('stop') for u in paused):raise ValueError('No budget')
    routing=ingress_ip.protected_routing(config,labels,targets,paused)
    current=api('lsrules')['rules']
    tags=own(routing['rules'])
    before=[row for row in current if not own([row])]
    expected=[(r.get('ruleTag',''),r.get('outboundTag','')) for r in config['routing']['rules']]
    if [(r.get('ruleTag',''),r.get('tag','')) for r in before]!=expected:
        raise ValueError('Active routing changed')
    existing=own(current)
    if existing!=tags:
        if [tag for tag in existing if tag in tags]==tags:
            # Lifting one limit must not rebuild routing or clear other limits.
            for tag in existing:
                if tag not in tags:api('rmrules',tag)
        else:
            # A rejected connection may no longer be in Xray's online list.
            # Only retain an existing exact rule; every NEW source requires
            # fresh local evidence for this account, even on a retry.
            fresh=None
            for uid,addrs in targets.items():
                if uid in paused:continue
                for addr in addrs:
                    requested=own(ingress_ip.protected_routing(config,labels,{uid:{addr}})['rules'])
                    if not requested:raise ValueError('Unknown local account')
                    if set(requested)<=set(existing):continue
                    if fresh is None:fresh=sample(ctx,config)['active']
                    if str(addr) not in fresh.get(uid,[]):raise ValueError('Address gone')
            reload_rules(routing,current)
        current=api('lsrules')['rules']
    if (own(current)!=tags or current[len(tags):]!=before
            or any(row.get('tag')!='block' for row in current[:len(tags)])):
        remove()
        raise ValueError('Unexpected routing order')
    confirm()


def local(c,sender,q):
    if ROSTER.is_symlink() or ROSTER.stat().st_mode&0o077:raise ValueError('Unsafe roster')
    nodes=members(c)
    ctx=setup(c,nodes)
    if sender!=ctx['primary'] or c['node'] not in nodes or ctx['scope']!=q['scope']:
        raise ValueError('Unverified authority')
    config=json.loads(CONFIG.read_bytes())
    if q['action']=='read':return sample(ctx,config)
    if q['action']!='set':raise ValueError('Bad action')
    if q.get('paused') and q.get('day')!=usage_view.today_utc().isoformat():
        return {'ok':False}
    if q.get('receipts'):
        network_budget.remember(ctx,q['day'],q['receipts'])
    update(ctx,config,q['denied'],q.get('paused',()))
    return {'ok':True}


def serve(sender):
    raw=sys.stdin.buffer.read(PACKET_LIMIT+1)
    if len(raw)>PACKET_LIMIT or sys.stdin.isatty() or sys.stdout.isatty():raise ValueError('Invalid request')
    print(json.dumps(local(settings(),sender,json.loads(raw))))


def call(c,node,q):
    if c['node']==node:return local(c,c['node'],q)
    args=remote_args(c,node,'handover')
    args[-1]='handover-ip-seats'
    data=subprocess.run(args,input=json.dumps(q).encode(),timeout=65 if q['action']=='set' else 8,check=True,capture_output=True).stdout
    if len(data)>PACKET_LIMIT:raise ValueError('Oversize')
    return json.loads(data)


def report(ctx,packets,excess):
    summary={}
    for uid,limit in ctx['limits'].items():
        addresses=set().union(*(set(row['active'].get(uid,())) for row in packets.values()))
        v6={int(ipaddress.IPv6Address(a))>>64 for a in addresses if ':' in a}
        summary[uid]=dict(limit=limit,active=len(addresses),dual=bool(v6),
            ip_dual=uid in ctx.get('dual',()),independent_ipv4=True,
            networks6=len(v6),addresses4=sum(':' not in a for a in addresses),
            excess=len(excess.get(uid,())),covered=uid in ctx['covered'],paused=uid in ctx['paused'],
            used=ctx['used'].get(uid),budget=ctx.get('budgets',{}).get(uid))
        if uid in ctx.get('checking',{}):
            summary[uid]['checking']=ctx['checking'][uid]
    data=dict(time=int(time.time()),epoch=ctx['epoch'],subjects=summary)
    with tempfile.NamedTemporaryFile(dir=REPORT.parent,delete=False) as f:
        f.write(json.dumps(data).encode())
    os.replace(f.name,REPORT)


def eligible(ctx,packets):
    """Retain a complete set per subscription, not per fleet."""
    from collections import Counter
    seen=Counter(i for row in packets.values() for i in row['found'])
    covered=set()
    used={}
    paused=set()
    day=usage_view.today_utc().isoformat()
    # Do not mix yesterday's packet with today's allowance. IP seats are
    # independent and can still be checked in a split round.
    same_day=all(row.get('day')==day for row in packets.values())
    ctx['day']=day
    ctx['receipts']={}
    for uid,ids in ctx['profiles'].items():
        if not ids or any(seen[i]>1 for i in ids):continue
        mapped=all(seen[i]==1 for i in ids)
        if mapped and ctx['limits'][uid] and all(uid in row['active'] for row in packets.values()
                                       if ids.intersection(row['found'])):
            covered.add(uid)
        budget=ctx.get('budgets',{}).get(uid)
        if budget and same_day and packets:
            complete=mapped and len(packets)==ctx['member_count']
            totals=[row.get('totals',{}).get(uid) for row in packets.values()]
            if all(type(n) is int and n>=0 for n in totals):
                if all(row.get('meter') for row in packets.values()):
                    try:counts=network_budget.merge(uid,packets)
                    except (KeyError,ValueError,TypeError,AttributeError):continue
                    # Preserve verified high-water marks between survivors even
                    # during an outage. Only a full round can enforce the quota.
                    ctx['receipts'][uid]=counts
                    if not complete:continue
                    used[uid]=sum(counts.values())
                elif not complete or any('meter' in row for row in packets.values()):
                    # Do not silently drop history during a rolling upgrade.
                    continue
                else:used[uid]=sum(totals)
                if budget['stop'] and used[uid]>=budget['bytes']:paused.add(uid)
    ctx.update(covered=covered,used=used,paused=paused)
    profiles={uid:ctx['profiles'][uid] for uid in covered}
    ids=set().union(*profiles.values())
    subset={n:dict(scope=row['scope'],found=list(ids.intersection(row['found'])),
                   active={u:a for u,a in row['active'].items() if u in covered})
            for n,row in packets.items() if ids.intersection(row['found'])}
    return dict(ctx,profiles=profiles,limits={u:ctx['limits'][u] for u in covered}),subset


class EntryWrites:
    """One outstanding update per node. Never enqueue stale decisions."""
    def __init__(self,pool):
        self.pool=pool
        self.pending={}

    def apply(self,nodes,send):
        complete=True
        for node,job in list(self.pending.items()):
            if job.done():
                del self.pending[node]
                try:job.result()
                except ERRORS as exc:
                    print('Incomplete address update',type(exc).__name__,flush=True)
        for node in nodes:
            if node in self.pending:
                # The last write is still being verified. Do not count it as
                # acknowledgement of a newer decision, even if it finishes now.
                complete=False
            else:self.pending[node]=self.pool.submit(send,node)
        if not complete:return False
        jobs=[self.pending[node] for node in nodes]
        _,unfinished=wait(jobs,timeout=3)
        if unfinished:return False
        for node in nodes:del self.pending[node]
        return all(job.result() for job in jobs)


def retained_sources(observer,packets,excess):
    """Preserve already denied sources only while the same original seats
    remain occupied. A rejected request alone cannot prove a seat is free.
    Never infer a new denial from cached facts or transfer it to another node.
    """
    prior=getattr(observer,'denied_on',{})
    current={}
    for uid,addresses in excess.items():
        for node,row in packets.items():
            present=set(row['active'].get(uid,()))
            for addr in addresses:
                if str(addr) in present:
                    key=uid if addr.version==4 else (uid,6)
                    current[node,uid,addr]=observer.full[key].copy()
    for (node,uid,addr),original in prior.items():
        key=uid if addr.version==4 else (uid,6)
        if (observer.full.get(key)==original and node in packets
                and uid in packets[node]['active']):
            current[node,uid,addr]=original
            excess.setdefault(uid,set()).add(addr)
    observer.denied_on=current
    return current


def step(c,nodes,last,writes=None):
    ctx=setup(c,nodes)
    if c['node']!=ctx['primary']:return None
    ctx['member_count']=len(nodes)
    # When all current credentials have been matched, recheck idle peers
    # periodically instead of opening SSH connections to them every cycle.
    now=time.monotonic()
    key=(ctx['scope'],sorted((k,sorted(v)) for k,v in ctx['profiles'].items()))
    cached=last and last[0]==key and now-last[2]<120 and not ctx.get('budgets')
    targets=last[3] if cached else nodes
    if not targets:targets=nodes
    def read(n):
        try:
            row=call(c,n,dict(scope=ctx['scope'],action='read'))
            if row['scope']==ctx['scope']:return row
        except ERRORS:pass
        return None
    with ThreadPoolExecutor(max_workers=len(nodes)) as pool:
        packets={n:r for n,r in zip(targets,pool.map(read,targets)) if r}
        if time.monotonic()-now>8:raise ValueError('Slow round')
        if not packets:raise ValueError('No entry data')
        # A policy commit may finish while the entries sample. Never send
        # the previous policy's decisions or publish a stale confirmation.
        if 'policy_id' in ctx and account_sync.fingerprint(account_sync.policy())!=ctx['policy_id']:
            return last
        usable,filtered=eligible(ctx,packets)
        observer=None
        excess={}
        if filtered:
            entries,reads=combine(usable,list(filtered),filtered)
            observer=last[1] if (last and last[0]==key and last[1] and last[1].entries==entries) else ingress_ip.ConcurrentAddresses(entries,usable['limits'],max_gap=30,
                dual=set(ctx.get('dual',()))&set(usable['limits']))
            stamp=int(time.monotonic())
            if (observer.scope!=ctx['epoch'] or observer.last is None
                    or not 0<stamp-observer.last<=observer.max_gap):
                observer.denied_on={}
            excess=observer.observe(ctx['epoch'],stamp,reads)
            sources=retained_sources(observer,packets,excess)
        else:sources={}
        def send(node):
            row=packets[node]
            denied={uid:sorted(str(ip) for n,u,ip in sources if n==node and u==uid)
                    for uid in row['active']}
            paused=[u for u in ctx['paused'] if ctx['profiles'][u].intersection(row['found'])]
            known=(row.get('meter') or {}).get('known',{})
            delta={u:v for u,v in ctx['receipts'].items() if v and known.get(u)!=v}
            return call(c,node,dict(action='set',scope=ctx['scope'],day=ctx['day'],
                                    receipts=delta,denied=denied,paused=paused))['ok']
        # A failed write is not a gap in the observations. Retain the
        # complete sample and retry from new data next round. Do not claim
        # success in the report or renew an unconfirmed node's watchdog.
        try:
            complete=writes.apply(packets,send) if writes is not None else all(pool.map(send,packets))
        except ERRORS as exc:
            print('Incomplete address update',type(exc).__name__,flush=True)
            complete=False
        if not complete:
            return key,observer,now,nodes
    ctx['checking']={}
    if observer:
        for uid in usable['limits']:
            elapsed=observer.progress(uid)
            if elapsed:ctx['checking'][uid]=dict(elapsed,grace=observer.grace)
    report(ctx,packets,excess)
    active=[n for n,row in packets.items() if row['found']]
    if len(packets)!=len(targets) or set(ctx['profiles'])-ctx['covered']:active=nodes
    return key,observer,last[2] if cached else now,active


def expire(now):
    try:last=float(HEARTBEAT.read_text())
    except (OSError,ValueError):last=-1
    if last<0 or not 0<=now-last<=75:
        remove()


def run():
    """Run on each entry and the elected writer. A failed round never bans."""
    with ThreadPoolExecutor(max_workers=7) as pool:
        observe(EntryWrites(pool))


def poll_delay(last, started, now, writing=False):
    """Keep the idle cadence. Count time spent sampling a busy roster."""
    if not last or last[1] is None:
        return 12
    observer=last[1]
    if writing:
        # A ruleset can take longer than the bounded wait in EntryWrites.
        # Re-read all entries before confirming the result.
        return 1
    if not observer.full:
        return 12
    interval=12
    for pending in observer.pending.values():
        for since in pending.values():
            remaining=since+observer.grace-observer.last
            if remaining>0:
                interval=min(interval,10,remaining)
    return max(1,interval-(now-started))


def observe(writes):
    observer=None
    while True:
        try:
            if not account_sync.POLICY.is_file() or not account_sync.policy().get('links'):
                time.sleep(30)
                continue
            started=time.monotonic()
            c=settings()
            nodes=members(c)
            observer=step(c,nodes,observer,writes)
            delay=poll_delay(observer,started,time.monotonic(),bool(writes.pending))
        except ERRORS as exc:
            print('Incomplete address round',type(exc).__name__,flush=True)
            observer=None
            delay=12
        time.sleep(delay)


if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit('Missing operation')
    if sys.argv[1]=='run' and (not ROSTER.is_file() or ROSTER.is_symlink() or ROSTER.stat().st_mode&0o077):
        raise SystemExit('Missing protected entry roster')
    if sys.argv[1]=='run':run()
    elif sys.argv[1]=='expire':
        if HEARTBEAT.exists() or account_sync.POLICY.exists():expire(time.monotonic())
    elif sys.argv[1]=='clear':remove()
    else:raise SystemExit('Unknown operation')
