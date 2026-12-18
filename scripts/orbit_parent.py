"""Quorum custody for Orbit parent delegation. No general DNS RPC.

A share may only go to the agreed cluster coordinator after a real change
to the independently installed Orbit roster. A failed probe isn't a change.
"""
import json
import os
import sys
import subprocess as sp
from concurrent.futures import ThreadPoolExecutor
from itertools import combinations
import cluster_menu as cm
import cluster_standby as vault
import orbit_authority as oa
import orbit_provider as provider

ROOT=oa.CONF/'parent'
LIVE=ROOT/'current'
NEXT=ROOT/'pending'
OLD=ROOT/'previous'
CMD='handover-orbit-parent'


def roster(z):
    members=sorted(e['node'] for e in z['endpoints'])
    if len(set(members))!=len(members) or not 2<=len(members)<=7:
        raise ValueError('Invalid custody roster')
    records=sorted(provider.identity(r) for r in provider.records(z))
    return dict(purpose='orbit-parent-v1',zone=z['zone'],members=members,
                desired=vault.sha(vault.canonical(records)))


def header(packet):
    return packet['archive']['header']['state']


def generation(packet):
    return vault.sha(vault.canonical(packet['archive']))


def rpc(c,node,request):
    if node==c['node']:return handle(c,node,request)
    args=cm.remote_args(c,node,'handover')
    args[-1]=CMD
    p=sp.run(args,input=json.dumps(request),text=True,capture_output=True,timeout=30,check=True)
    response=json.loads(p.stdout)
    if response['node']!=node:raise ValueError('Unexpected participant')
    return response['result']


def gather(c,members,request):
    def ask(node):
        try:return node,rpc(c,node,request(node))
        except Exception:return node,None
    with ThreadPoolExecutor(max_workers=7) as pool:
        return {k:v for k,v in pool.map(ask,members) if v is not None}


def handle(c,sender,req):
    s=cm.local(c,'status')
    state=s['state']
    if (oa.CONF/'manual-delegation').exists():raise ValueError('Manual delegation')
    if s['frozen'] or sender!=state['primary']:raise ValueError('Not active coordinator')
    z=oa.read(oa.PUBLIC)
    plan=roster(z)
    if (req['plan']!=plan or req['epoch']!=state['epoch']
            or sender not in plan['members'] or c['node'] not in plan['members']
            or set(oa.confirmed_members(c,state))!=set(plan['members'])):
        raise ValueError('Unconfirmed change')
    cmd=req['op']
    current=oa.read(LIVE) if LIVE.exists() else None
    if cmd=='status':
        return generation(current) if current else '-'
    if cmd=='share':
        # No RPC for retrieving the token during normal operation.
        if current and header(current)==plan:raise ValueError('Already committed')
        if not current or header(current)['zone']!=plan['zone'] or generation(current)!=req['previous']:
            raise ValueError('Different generation')
        if sender not in header(current)['members']:raise ValueError('Untrusted successor')
        return current
    if current and generation(current)==req['id']:return True
    if current and (header(current)==plan or generation(current)!=req['previous']):
        raise ValueError('Unexpected parent state')
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    if cmd=='stage':
        packet=req['packet']
        if (packet['node']!=c['node'] or header(packet)!=plan or generation(packet)!=req['id']
                or len(vault.canonical(packet))>32000):raise ValueError('Wrong packet')
        oa.write(NEXT,vault.canonical(packet))
        return True
    if cmd=='commit':
        packet=oa.read(NEXT)
        if generation(packet)!=req['id'] or header(packet)!=plan or packet['node']!=c['node']:
            raise ValueError('Wrong pending generation')
        if current:oa.write(OLD,vault.canonical(current))
        os.replace(NEXT,LIVE)
        return True
    raise ValueError('Unknown request')


def serve(c,sender):
    if sys.stdin.isatty() or sys.stdout.isatty():raise ValueError('No terminal')
    msg=sys.stdin.buffer.read(40001)
    if len(msg)>40000:raise ValueError('Message limit')
    print(json.dumps(dict(node=c['node'],result=handle(c,sender,json.loads(msg)))))


def unpack(packets,plan):
    size=len(plan['members'])//2+1
    for group in combinations(packets,size):
        try:
            raw=vault.restore(group,plan)
            value=json.loads(raw)
            if value['hostname']==plan['zone']:return value
        except Exception:continue
    raise ValueError('No matching majority')


def original(z):
    cfg=oa.read(provider.PROVIDER)
    if cfg['hostname']!=z['zone']:raise ValueError('Wrong parent')
    if 'ini' in cfg:
        from subscription_https import credentials
        lines=credentials(oa.Path(cfg['ini'])).read_text().splitlines()
        token=next(l.split('=',1)[1].strip() for l in lines if l.strip().startswith('dns_cloudflare_api_token'))
    else:token=provider.private_text(cfg['token_file'])
    return dict(token=token,hostname=z['zone'],zone=cfg['zone'])


def inspect(z,value):
    if value['hostname']!=z['zone']:raise ValueError('Wrong hostname')
    client=provider.Client(value['token'])
    base='/zones/'+value['zone']+'/dns_records'
    diff=provider.changes(provider.records(z),provider.rows(client,base),z['zone'])
    return client,base,diff


def sync(c,state,z):
    if c['node']!=state['primary']:return
    plan=roster(z)
    current=oa.read(LIVE) if LIVE.exists() else None
    previous=generation(current) if current else '-'
    pending=oa.read(NEXT) if NEXT.exists() else None
    members=plan['members']
    request=dict(plan=plan,epoch=state['epoch'],previous=previous)
    others=[n for n in members if n!=c['node']]
    if current and header(current)==plan:return
    if pending and header(pending)==plan:
        # Only the coordinator writes a local commit marker after the API
        # and all staged copies have been checked. Resume without re-issuing.
        marker=ROOT/'decision'
        if marker.is_file() and marker.read_text()==generation(pending):
            return finish(c,others,dict(request,id=generation(pending)))
    if current:
        old=header(current)
        if old['zone']!=z['zone']:raise ValueError('New zone needs enrollment')
        replies=gather(c,sorted(set(members)&set(old['members'])),lambda n:dict(request,op='share'))
        value=unpack(list(replies.values()),old)
    else:
        if not provider.PROVIDER.is_file():raise ValueError('Missing parent enrollment')
        value=original(z)
    client,base,delta=inspect(z,value)
    provider.check(z,new=not current)
    packets=vault.seal(vault.canonical(value),plan)
    if unpack(list(packets.values()),plan)!=value:raise ValueError('Recovery check failed')
    req=dict(request,id=generation(packets[c['node']]))
    replies=gather(c,members,lambda n:dict(req,op='stage',packet=packets[n]))
    if set(replies)!=set(members) or not all(v is True for v in replies.values()):
        raise ValueError('Not all new shares staged')
    if (cm.local(c,'status')['frozen'] or cm.local(c,'status')['state']['primary']!=c['node']
            or roster(oa.read(oa.PUBLIC))!=plan or set(oa.confirmed_members(c,state))!=set(members)):
        raise ValueError('Membership changed during preparation')
    if any(delta.values()):
        if not current and not oa.read(provider.PROVIDER).get('bootstrap'):
            raise ValueError('Unverified initial zone')
        if inspect(z,value)[2]!=delta:raise ValueError('Concurrent parent change')
        provider.request(client,base,delta)
        if any(inspect(z,value)[2].values()):raise ValueError('Parent update not verified')
    oa.write(ROOT/'decision',req['id'])
    finish(c,others,req)


def finish(c,others,req):
    message=dict(req,op='commit')
    done=gather(c,others,lambda n:message)
    if set(done)!=set(others) or not all(v is True for v in done.values()):
        raise ValueError('Commit incomplete')
    handle(c,c['node'],message)
