#!/usr/bin/env python3
"""Root-only user administration; personal URLs are explicit.

Standalone mode manages local entries. Opt-in cluster mode coordinates the
actual entry nodes. Expiry, quotas and device limits are not claimed here.
Apply replaces personal credentials, preserving template users.
"""
import argparse
from user_registry import assignable
import copy
import fcntl
import grp
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid
from user_registry import candidate, new_user, validate, edit

BASE = Path('/var/lib/dkbox2/users')
REGISTRY = BASE/'registry.json'
SERVER = Path('/etc/dkbox-xray/server.json')


def share_url(node,path,machine=False):
    url='https://'+node.get('subscription_address',node['address'])+path
    return url+'?format=text' if machine else url


def atomic(path, data, group=None):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.user-write-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, ensure_ascii=False); f.flush(); os.fsync(f.fileno())
        os.chmod(name, 0o640 if group is not None else 0o600)
        if group is not None: os.chown(name, 0, group)
        os.replace(name, path)
    finally:
        if os.path.exists(name): os.unlink(name)


def run(*args):
    subprocess.run(args, check=True, capture_output=True)


def apply(old, new, user_id, catalog, address, group):
    validate(new)
    import cluster_users
    if cluster_users.enabled():return cluster_users.publish(old,new,catalog,group)
    previous = json.loads(SERVER.read_text())
    target = next((u for u in new['users'] if u['id'] == user_id),None)
    if target is None:
        target=copy.deepcopy(next(u for u in old['users'] if u['id']==user_id))
        if target['enabled']:raise ValueError('Disable before deletion')
        target['assignments']={}
    configured = candidate(previous, target, catalog, address)
    # Disabled assignments must also be local and available, not silently ignored.
    for profile_id in target['assignments']:
        if profile_id not in catalog or catalog[profile_id]['address'] != address or not assignable(profile_id,catalog[profile_id]):
            raise ValueError('Only existing local client profiles can be assigned')
    from user_transaction import publish
    import live_enrollment
    prior=next((u for u in old['users'] if u['id']==user_id),None)
    change=live_enrollment.operation(prior,target,catalog)
    return publish(old,new,configured,user_id,group,previous,enrollment=change)



def main():
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['catalog','list','create','assign','enable','disable','url','rename','rotate-link','delete','check-subscriptions'])
    p.add_argument('--id');p.add_argument('--name');p.add_argument('--profiles',nargs='*')
    p.add_argument('--machine',action='store_true',help='For url: print the subscription URL for app import')
    a=p.parse_args()
    if a.action in ('assign','enable','disable','rename','rotate-link','delete'):
        from user_access import assert_editable
        assert_editable(a.id, a.action)
    if a.machine and a.action!='url':raise ValueError('--machine is only valid for url')
    if os.geteuid()!=0: raise PermissionError('Run locally as root')
    os.umask(0o077)
    from subscription_identity import data_group
    group=data_group()
    BASE.mkdir(parents=True,exist_ok=True);BASE.chmod(0o750);os.chown(BASE,0,group)
    node=json.loads(Path('/opt/dkbox2/config/node.json').read_text())
    from subscription import load_catalog, profile_title
    catalog=load_catalog(Path('/etc/dkbox-xray'))
    # The original owner subscription is a separate, existing credential set.
    # Expose it in management without copying UUIDs or changing its URL.
    if a.id==node['owner']:
        if a.action=='url':
            from cluster_users import owner_state
            state=owner_state(Path('/etc/dkbox-xray'))
            print(share_url(node,state['path'],a.machine));return
        if a.action not in ('list','catalog'):
            raise ValueError('Owner credentials are preserved; this operation only manages personal users')
    if a.action=='catalog':
        from assignment_menu import metadata
        from cluster_users import enabled as clustered
        local=[(key,value) for key,value in catalog.items() if (clustered() or value['address']==node['address']) and assignable(key,value)]
        print(json.dumps({'local_profiles':[key for key,_ in local],
                          'profiles':[{'id':key,'title':profile_title(value),'menu':metadata(value)} for key,value in local],
                          'display_profiles':[{'id':key,'title':profile_title(value)} for key,value in catalog.items()]},ensure_ascii=False));return
    with (BASE/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        old=validate(json.loads(REGISTRY.read_text())) if REGISTRY.exists() else {'version':1,'users':[]}
        if a.action=='check-subscriptions':
            from subscription_check import run as check_subscriptions
            from app_bypass import load as load_bypass
            packages=load_bypass('/opt/dkbox2')
            print(json.dumps(check_subscriptions(Path('/etc/dkbox-xray'),old,node,catalog,packages),ensure_ascii=False));return
        if a.action=='list':
            owner={'id':node['owner'],'name':node['owner']+' • владелец','enabled':True,'profiles':list(catalog),'role':'owner','existing_subscription':True}
            print(json.dumps([owner]+[{'id':u['id'],'name':u['name'],'enabled':u['enabled'],'profiles':list(u['assignments'])} for u in old['users']],ensure_ascii=False));return
        new=copy.deepcopy(old)
        if a.action=='create':
            if not a.id or not a.name:raise ValueError('ID and name required')
            if any(u['id']==a.id for u in old['users']):raise ValueError('User exists')
            new['users'].append(new_user(a.id,a.name))
        user=next((u for u in new['users'] if u['id']==a.id),None)
        if user is None:raise ValueError('Unknown user')
        if a.action=='delete':
            from management_control import connect
            with connect() as db:
                exists=db.execute("select 1 from sqlite_master where type='table' and name='user_service_links'").fetchone()
                if exists and db.execute('select 1 from user_service_links where user_id=? limit 1',(a.id,)).fetchone():
                    raise ValueError('Сначала отзовите доступы сервисов и уберите их связи из карточки. Пользователь сохранён.')
        if a.action in ('delete','enable'):
            from subscriber_dns import BASE as dns_receipts
            for receipt in dns_receipts.glob('*/state.json'):
                item=json.loads(receipt.read_text())
                if item['user']==a.id and item['state'] not in ('rolled_back','revoked'):
                    if a.action=='delete':raise ValueError('Revoke the managed personal DNS key before deleting this user')
                    if item['state']!='committed':raise ValueError('Finish recovery of this user DNS key before enabling access')
            if a.action=='enable':
                from client_dns_settings import policy_for
                from dns_policy import key_for
                policy_for(a.id,key_for(a.id))
        if a.action=='url':
            print(share_url(node,user['path'],a.machine));return
        if a.action=='assign':
            if a.profiles is None:raise ValueError('Explicit profile list required')
            user['assignments']={key:user['assignments'].get(key,str(uuid.uuid4())) for key in a.profiles}
        if a.action=='enable':
            if not user['assignments']:raise ValueError('Assign profiles first')
            user['enabled']=True
        if a.action=='disable':user['enabled']=False
        if a.action in ('rename','rotate-link','delete'):new=edit(old,a.action,a.id,a.name)
        apply(old,new,a.id,catalog,node['address'],group)
        updated=next((u for u in new['users'] if u['id']==a.id),None)
        print(json.dumps({'id':user['id'],'action':a.action,'enabled':updated['enabled'] if updated else False,'assignments':len(updated['assignments']) if updated else 0,'applied':True,'link_changed':a.action=='rotate-link','deleted':a.action=='delete'}))


if __name__=='__main__':
    main()
