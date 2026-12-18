"""Only membership changes go through the parent zone provider."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time
from cloudflare_dns import Client
from subscription_failover import private_text
from orbit_authority import CONF,PUBLIC,read,write,ns_name,ctl
PROVIDER=CONF/'provider.json'
BACKUP=CONF/'pre-delegation.json'
OLD=Path('/etc/dkbox2/subscription-failover.json')
TIMERS=['dkbox2-subscription-failover.timer','dkbox2-subscription-acme.timer']

def identity(r):
    return r['type'],r['name'],r['content']

def records(z):
    result=[]
    label='DKBOX delegated '+z['zone']
    for e in z['endpoints']:
        name=ns_name(z['zone'],e['node'])
        for kind,ip in e['addresses'].items():
            result.append(dict(name=name,type=kind,content=ip,ttl=60,proxied=False,comment=label))
        result.append(dict(name=z['zone'],type='NS',content=name,ttl=60,comment=label))
    return result

def rows(client,base):
    result=client.call('GET',base+'?per_page=500')
    if len(result)>=500:raise ValueError('Provider pagination required')
    return result

def changes(desired,current,zone):
    label='DKBOX delegated '+zone
    owned=[r for r in current if r.get('comment')==label]
    want={identity(r):r for r in desired}
    import re
    host=r'n[0-9a-f]{12}\.'+re.escape(zone.split('.',1)[1])
    for r in owned:
        if r['type']=='NS' and r['name']==zone and re.fullmatch(host,r['content']):continue
        if r['type'] in ('A','AAAA') and re.fullmatch(host,r['name']) and not r.get('proxied'):continue
        raise ValueError('Unexpected managed record')
    for r in current:
        if r['name'] in {x['name'] for x in desired} and r not in owned:
            raise ValueError('Foreign DNS record, refusing to overwrite')
    actual={identity(r) for r in owned}
    return dict(deletes=[{'id':r['id']} for r in owned if identity(r) not in want],
                posts=[v for k,v in want.items() if k not in actual])

def request(client,base,delta):
    if any(delta.values()):client.call('POST',base+'/batch',delta)

def adopt(z,token):
    client=Client(private_text(token))
    parent=z['zone'].split('.',1)[1]
    matches=client.call('GET','/zones?name='+parent)
    if len(matches)!=1 or matches[0]['name']!=parent:raise ValueError('Unverified parent')
    zone_id=matches[0]['id']
    actual=rows(client,'/zones/'+zone_id+'/dns_records')
    if any(changes(records(z),actual,z['zone']).values()):
        raise ValueError('DNS inventory differs')
    return dict(hostname=z['zone'],zone=zone_id,token_file=str(token))

def activate_handoff(data):
    if PROVIDER.exists():
        if json.loads(PROVIDER.read_text())!=data:raise ValueError('Конфликт управления родительской зоной')
        return
    write(PROVIDER,json.dumps(data))

def bootstrap(zone,ini):
    from subscription_https import credentials
    text=credentials(ini).read_text().splitlines()
    token=next(l.split('=',1)[1].strip() for l in text if l.strip().startswith('dns_cloudflare_api_token'))
    client=Client(token)
    parent=zone.split('.',1)[1]
    matches=client.call('GET','/zones?name='+parent)
    if len(matches)!=1 or matches[0]['name']!=parent:raise ValueError('Unverified parent')
    zone_id=matches[0]['id']
    current=rows(client,'/zones/'+zone_id+'/dns_records')
    if any(r['name']==zone or r['name'].endswith('.'+zone) for r in current):
        raise ValueError('Use join for a delegated zone. Existing records are preserved.')
    if PROVIDER.exists():raise ValueError('Provider already configured')
    write(PROVIDER,json.dumps(dict(hostname=zone,zone=zone_id,ini=str(ini),bootstrap=True)))

def check(z,new=False):
    for e in z['endpoints']:
        for ip in e['addresses'].values():
            for kind in (['NS'] if new else ['NS','A','AAAA']):
                result=sp.check_output(['dig','@'+ip,z['zone'],kind,'+short','+time=3','+tries=1'],timeout=5,text=True)
                values={x.strip('.') for x in result.split()}
                if kind=='NS':
                    if values!=set(z['ns']):raise ValueError('NS mismatch')
                elif any(kind in p['addresses'] for p in z['endpoints']):
                    if len(values)!=1 or not values<={p['addresses'].get(kind) for p in z['endpoints']}:
                        raise ValueError('No verified answer')

def main(action):
    z=read(PUBLIC)
    c=read(PROVIDER)
    if c['hostname']!=z['zone']:raise ValueError('Different zone')
    if 'ini' in c:
        from subscription_https import credentials
        client=Client(next(l.split('=',1)[1].strip() for l in credentials(Path(c['ini'])).read_text().splitlines()
                           if l.strip().startswith('dns_cloudflare_api_token')))
    else:client=Client(private_text(c['token_file']))
    base='/zones/'+c['zone']+'/dns_records'
    current=rows(client,base)
    wanted=records(z)
    at=[r for r in current if r['name']==z['zone']]
    if action=='rollback':
        prior=read(BACKUP)
        if not prior:raise ValueError('No prior address')
        if any(r.get('comment')!=wanted[0]['comment'] or r['type']!='NS' for r in at):
            if {r['id'] for r in at}!={r['id'] for r in prior}:raise ValueError('Foreign record on rollback')
        else:
            request(client,base,dict(deletes=[{'id':r['id']} for r in at],
                        posts=[{k:r[k] for k in ('type','name','content','ttl','proxied','comment')} for r in prior]))
        actual=[r for r in rows(client,base) if r['name']==z['zone']]
        if {identity(r) for r in actual}!={identity(r) for r in prior}:raise RuntimeError('Rollback not verified')
        old=read(OLD)
        old['records']={r['type']:r['id'] for r in actual}
        write(OLD,json.dumps(old))
        ctl('enable','--now',*TIMERS)
        return
    if action in ('stage','migrate'):
        if not at or {r['id'] for r in at}!=set(c['records'].values()) or any(
          r['type'] not in ['A','AAAA'] or r['comment']!='DKBOX subscription failover '+z['zone'] for r in at):
            raise ValueError('Legacy DNS mismatch')
        if action=='stage':
            check(z)
            write(BACKUP,json.dumps(at))
            request(client,base,changes([r for r in wanted if r['type']!='NS'],current,z['zone']))
            return
        if {identity(r) for r in read(BACKUP)}!={identity(r) for r in at}:raise ValueError('DNS changed')
        delta=changes(wanted,[r for r in current if r not in at],z['zone'])
        if delta['deletes'] or any(r['type']!='NS' for r in delta['posts']):raise ValueError('Prepare addresses first')
        delta['deletes']=[{'id':r['id']} for r in at]
        check(z)
        ctl('disable','--now',*TIMERS)
        try:
            if any(not sp.run(['systemctl','is-active','--quiet',t.replace('.timer','.service')]).returncode for t in TIMERS):
                raise ValueError('Legacy job still running')
            request(client,base,delta)
            if any(changes(wanted,rows(client,base),z['zone']).values()):raise ValueError('Incomplete delegation')
        except Exception:
            main('rollback')
            raise
        return
    if action!='sync':raise ValueError('Unknown mode')
    delta=changes(wanted,current,z['zone'])
    if any(delta.values()):
        check(z,new=c.get('bootstrap',False) and not at)
        request(client,base,delta)
        if any(changes(wanted,rows(client,base),z['zone']).values()):raise ValueError('Provider mismatch')

if __name__=='__main__':
    os.environ['PATH']='/opt/dkbox-orbit/runtime/usr/bin:/usr/bin:/bin'
    os.environ['LD_LIBRARY_PATH']='/opt/dkbox-orbit/runtime/usr/lib/'+os.uname().machine+'-linux-gnu'
    main(sys.argv[1])
