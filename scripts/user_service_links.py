"""Explicit ownership of existing service access, separate from VPN credentials.

No guessing by display name and no generation/rotation of existing secrets.
Linking changes the administrative directory only; the service access itself is
managed by its owning node. Safe metadata edits are audited transactionally.
"""
import hashlib
from contextlib import contextmanager
import json
import re
import subprocess
import time
from pathlib import Path

KINDS={'lampac':'Lampac','torrserver':'TorrServer','mtproto':'Telegram MTProto'}
USER_LOCK=Path('/var/lib/dkbox2/users/.lock')

@contextmanager
def user_lock():
    # Same lock and ordering as manage-users: registry first, SQLite second.
    # Hold it through existence validation and commit to prevent orphan links.
    import fcntl
    with USER_LOCK.open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        yield

def identifier(value,pattern):
    if not isinstance(value,str) or not re.fullmatch(pattern,value):raise ValueError('Invalid service link identifier')
    return value

def validate(user,node,kind,account=None):
    identifier(user,r'[a-z0-9][a-z0-9_-]{0,47}')
    identifier(node,r'[a-z][a-z0-9-]{0,20}')
    if kind not in KINDS:raise ValueError('Unknown service kind')
    if account is not None:identifier(account,r'[a-f0-9]{24}' if kind=='lampac' else r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}')

def schema(db):
    db.execute('''create table if not exists user_service_links (
      user_id text not null, node text not null, kind text not null, account text not null,
      updated real not null, primary key(user_id,node,kind), unique(node,kind,account))''')
    db.execute('''create table if not exists user_service_link_events (
      id integer primary key, created real not null, user_id text not null,
      node text not null, kind text not null, previous_account text, new_account text)''')

def listing(db,user):
    return [{'node':r[0],'kind':r[1],'account':r[2],'updated':r[3]} for r in
            db.execute('select node,kind,account,updated from user_service_links where user_id=? order by node,kind',(user,))]

def revision(rows):return hashlib.sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest()

def change(db,user,node,kind,account,expected):
    """The caller verifies identity existence. This transaction only links it."""
    from user_access import assert_editable
    assert_editable(user)
    validate(user,node,kind,account)
    identifier(expected,r'[a-f0-9]{64}')
    db.execute('begin immediate')
    try:
        from management_jobs import assert_not_retiring
        assert_not_retiring(db,node)
        rows=listing(db,user)
        if revision(rows)!=expected:raise ValueError('Карточка уже изменилась. Откройте её заново.')
        old=next((r['account'] for r in rows if r['node']==node and r['kind']==kind),None)
        if account is None:
            db.execute('delete from user_service_links where user_id=? and node=? and kind=?',(user,node,kind))
        else:
            owner=db.execute('select user_id from user_service_links where node=? and kind=? and account=?',(node,kind,account)).fetchone()
            if owner and owner[0]!=user:raise ValueError('Этот доступ уже связан с другим пользователем')
            db.execute('insert into user_service_links values (?,?,?,?,?) on conflict(user_id,node,kind) do update set account=excluded.account,updated=excluded.updated',
                       (user,node,kind,account,time.time()))
        db.execute('insert into user_service_link_events(created,user_id,node,kind,previous_account,new_account) values (?,?,?,?,?,?)',
                   (time.time(),user,node,kind,old,account))
        db.commit()
        return {'applied':True,'user':user,'node':node,'service':KINDS[kind],
                'linked':account is not None,'service_configuration_changed':False}
    except Exception:
        db.rollback();raise

def primary_user(user):
    from user_registry import validate as validate_users
    role=json.loads(Path('/etc/dkbox2/management.json').read_text())
    if role.get('role')!='primary':raise ValueError('Open users on the primary node')
    node=json.loads(Path('/opt/dkbox2/config/node.json').read_text())
    users=validate_users(json.loads(Path('/var/lib/dkbox2/users/registry.json').read_text()))['users']
    if user!=node['owner'] and not any(u['id']==user for u in users):raise ValueError('Unknown user')
    return role

def fetch(node,kind):
    from management_control import execute
    role=json.loads(Path('/etc/dkbox2/management.json').read_text())
    request={'action':{'lampac':'lampac-accounts','torrserver':'standalone-ts-status','mtproto':'mtproto-status'}[kind],'params':{}}
    if node==role['node']:result=execute(request)
    else:
        from management_ui import peer_nodes
        if node not in peer_nodes():raise ValueError('Unknown managed node')
        child=subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=10','-F','/etc/dkbox2/peers/ssh_config','dkbox2-'+node,'control'],
                             input=json.dumps(request),text=True,capture_output=True,timeout=30)
        if child.returncode:raise RuntimeError('Service node is unavailable')
        result=json.loads(child.stdout)
    if not result.get('ok'):raise RuntimeError('Service state unavailable')
    data=json.loads(result['output'])
    if kind=='lampac':
        return [{'id':r['id'],'label':r['label'],'enabled':r['active'],'expires':r['expires'],
                 'access_control':data['closed']} for r in data['lampac_accounts']]
    if not data.get('installed',True):return []
    return [{'id':r['id'],'label':r['id'],'enabled':r.get('enabled',True),'owner':r.get('owner',False)} for r in data['accounts']]

def main():
    import argparse
    from management_control import connect
    p=argparse.ArgumentParser();p.add_argument('action',choices=['list','catalog','link','unlink'])
    p.add_argument('--user',required=True);p.add_argument('--node');p.add_argument('--kind');p.add_argument('--account');p.add_argument('--revision')
    a=p.parse_args()
    with user_lock():
        result=dispatch(a,connect)
    print(json.dumps(result,ensure_ascii=False))

def dispatch(a,connect):
    primary_user(a.user)
    if a.action!='list':validate(a.user,a.node,a.kind,a.account)
    with connect() as db:
        schema(db);db.commit()
        if a.action=='list':
            rows=listing(db,a.user)
            result={'links':rows,'revision':revision(rows),'configuration_changed':False}
        elif a.action=='catalog':
            result={'accounts':fetch(a.node,a.kind),'node':a.node,'kind':a.kind}
        else:
            if a.action=='link':
                accounts=fetch(a.node,a.kind)
                if not any(r['id']==a.account for r in accounts):raise ValueError('Service account no longer exists')
            result=change(db,a.user,a.node,a.kind,a.account if a.action=='link' else None,a.revision)
    return result

if __name__=='__main__':main()
