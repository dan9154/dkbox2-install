#!/usr/bin/env python3
"""Primary-only subscriber remote DNS settings; Direct policy is preserved."""
import argparse
import copy
import fcntl
import grp
import json
import os
from pathlib import Path
import subprocess
import tempfile
import urllib.request
import client_dns_settings as policy
import native_client_dns as native
from node_config import load_node
from dns_policy import key_for
import subscription

USERS = Path('/var/lib/dkbox2/users')
REGISTRY = USERS/'registry.json'


def identities():
    from management_ui import peer_nodes
    local=load_node(required=True)
    rows=[{'id':local['node'],'host':local.get('dns_host',local['address']),'ipv4':local['ipv4']}]
    for node in peer_nodes():
        try:
            p=subprocess.run(['ssh','-o','BatchMode=yes','-F','/etc/dkbox2/peers/ssh_config','dkbox2-'+node,'control'],
                             input=json.dumps({'action':'node-identity','params':{}}),text=True,capture_output=True,check=True,timeout=15)
            result=json.loads(p.stdout);value=json.loads(result['output'])
            if not result.get('ok') or value['node']!=node:raise ValueError('Peer identity mismatch')
            rows.append({'id':node,'host':value.get('dns_host',value['address']),'ipv4':value['ipv4']})
        except (OSError,ValueError,KeyError,subprocess.SubprocessError):
            rows.append({'id':node,'unavailable':True})
    return rows


def records():
    state=json.loads(Path('/etc/dkbox-xray/subscription.json').read_text())
    users=json.loads(REGISTRY.read_text())['users'] if REGISTRY.exists() else []
    return [{'id':'owner','path':state['path'],'enabled':True,'assignments':None}]+users


def fetch(user,fmt):
    request=urllib.request.Request('http://127.0.0.1:2097'+user['path']+'?format='+fmt,headers={'User-Agent':'v2rayNG'})
    try:
        with urllib.request.urlopen(request,timeout=15) as result:return result.read()
    except Exception:raise RuntimeError('Local subscription verification failed; private URL suppressed') from None


def clients(user):
    catalog=subscription.load_catalog(Path('/etc/dkbox-xray'))
    if user['id']=='owner':return list(catalog.values())
    selected=[]
    for name,ident in user['assignments'].items():
        item=copy.deepcopy(catalog[name]);item['uuid']=ident;selected.append(item)
    return selected


def check(user,value):
    key=key_for(user['id']);items=clients(user)
    if value and value['mode']=='own':
        if not key:raise ValueError('Issue this user a key on the selected DNS nodes before choosing own mode')
        wire=bytes.fromhex('aabb01000001000000000000')+b'\x07example\x03com\x00'+bytes.fromhex('00010001')
        for node in value['nodes']:
            request=urllib.request.Request('https://'+node['host']+'/resolve/'+key,data=wire,headers={'Content-Type':'application/dns-message'})
            try:
                with urllib.request.urlopen(request,timeout=15) as response:data=response.read()
                if len(data)<12 or data[:2]!=wire[:2] or not data[2]&128 or data[3]&15 or int.from_bytes(data[6:8],'big')<1:raise ValueError('DNS query failed')
            except Exception:raise ValueError('Personal DoH key or DNS unavailable on selected node '+node['id']) from None
    if not items:raise ValueError('Assign at least one profile before validating client DNS')
    for item in items:
        value_config=policy.render(subscription.full_config(item),key,value)
        with tempfile.TemporaryDirectory(prefix='dkbox-client-dns-') as tmp:
            path=Path(tmp)/'client.json';path.write_text(json.dumps(value_config));path.chmod(0o600)
            p=subprocess.run(['/usr/local/lib/dkbox-xray/xray','run','-test','-c',str(path)],capture_output=True,timeout=30,
                             env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))
            if p.returncode:raise ValueError('Installed Xray rejected client DNS candidate; private output suppressed')
    return len(items)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['status','nodes','plan','set','reset','accept','rollback'])
    p.add_argument('--user');p.add_argument('--mode',choices=['public','own']);p.add_argument('--providers',nargs='+')
    p.add_argument('--nodes',nargs='*',default=[]);p.add_argument('--timeout-ms',type=int,default=2000)
    p.add_argument('--transaction');p.add_argument('--external-tested',action='store_true');a=p.parse_args()
    if os.geteuid()!=0:raise PermissionError('root required')
    role=json.loads(Path('/etc/dkbox2/management.json').read_text())
    if role['role']!='primary':raise ValueError('Client DNS belongs to the subscription primary')
    if a.action=='nodes':print(json.dumps({'nodes':identities()}));return
    if a.action in ('accept','rollback'):
        print(json.dumps(native.accept(a.transaction,a.external_tested) if a.action=='accept' else native.rollback(a.transaction)));return
    if a.action=='status':
        print(json.dumps({'overrides':policy.load()['users'],'default':policy.load().get('default'),'base':'native' if policy.native_base() else 'legacy preserved','pending':native.pending(),'scope':'remote DNS; existing Direct and app bypass preserved',
                          'runtime_extension_installed':'# dkbox-client-dns-settings-v1' in native.SUBSCRIPTION.read_text()}));return
    if not USERS.is_dir():raise ValueError('Initialize native user management before client DNS settings')
    with (USERS/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        current=records();user=next((u for u in current if u['id']==a.user),None)
        if user is None:raise ValueError('Unknown subscription user')
        before=native.snapshot();document=copy.deepcopy(policy.load())
        if a.action=='reset':
            if a.user not in document['users']:
                print(json.dumps({'changed':False,'user':a.user,'reason':'No override configured'}));return
            document['users'].pop(a.user,None);value=document.get('default')
        else:
            available={n['id']:n for n in identities()} if a.mode=='own' else {}
            if len(set(a.nodes))!=len(a.nodes) or any(n not in available or available[n].get('unavailable') for n in a.nodes):raise ValueError('Selected DNS nodes unavailable')
            value=policy.validate({'mode':a.mode,'providers':a.providers,'nodes':[available[n] for n in a.nodes],'timeout_ms':a.timeout_ms})
            document['users'][a.user]=value
        # Refuse unknown server source before any publication.
        policy.extend_subscription(native.SUBSCRIPTION.read_text());count=check(user,value)
        if a.action=='plan':print(json.dumps({'user':a.user,'policy':value,'profiles_checked':count,'scope':'remote DNS','direct_and_credentials_preserved':True,'requires_external_acceptance':True}));return
        live=[u for u in current if u['enabled']]
        baseline={(u['id'],fmt):fetch(u,fmt) for u in live for fmt in ('text','base64','json')}
        registry_before=REGISTRY.read_bytes() if REGISTRY.exists() else None
        def verify():
            if (REGISTRY.read_bytes() if REGISTRY.exists() else None)!=registry_before:raise RuntimeError('User registry changed outside operation')
            for other in live:
                for fmt in ('text','base64','json'):
                    result=fetch(other,fmt)
                    if other['id']!=a.user or fmt!='json':
                        if result!=baseline[(other['id'],fmt)]:raise RuntimeError('Unrelated subscription response changed')
                    else:
                        expected=[policy.render(subscription.full_config(item),key_for(a.user),value) for item in clients(user)]
                        if json.loads(result)!=expected:raise RuntimeError('Selected subscription did not apply exact DNS policy')
            return {'unrelated_users_preserved':True,'text_base64_preserved':True,'profiles_checked':count,'target_enabled':user['enabled']}
        from subscription_identity import data_group
        result=native.apply(document,a.user,before,data_group(),verify)
        print(json.dumps(result))


if __name__=='__main__':main()
