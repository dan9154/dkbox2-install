#!/usr/bin/env python3
"""Bounded local connection wizard using existing entry transports and relays."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import tempfile
import connection_policy as policy
import native_connections as native
from node_config import load_node
from connection_policy import load_catalog


def inventory(config,catalog,node,published=None):
    import connection_view
    from user_registry import validate
    registry=Path('/var/lib/dkbox2/users/registry.json')
    users=validate(json.loads(registry.read_text()))['users'] if registry.exists() else []
    try:policy.extend_subscription(native.SUBSCRIPTION.read_text());supported=True
    except ValueError:supported=False
    return {'profiles':connection_view.inventory(config,catalog if published is None else published,node,users,local=catalog),
            'sources':[{**row,'label':policy.source_label(catalog[row['id']],node)} for row in policy.sources(config,catalog,node)],
            'destinations':policy.destinations(config),
            'managed':[{'id':c['managed_route']['id'],'label':policy.managed_title(c),'kind':c['managed_route']['kind']} for c in catalog.values() if c.get('managed_route')],
            'pending':native.pending(),'publication_supported':supported,'scope':'existing transports and relays only; no node enrollment or new listener ports'}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['list','check','plan','create','remove','accept','rollback'])
    p.add_argument('--profile')
    p.add_argument('--id');p.add_argument('--source');p.add_argument('--destination');p.add_argument('--transaction');p.add_argument('--external-tested',action='store_true');a=p.parse_args()
    if os.geteuid()!=0:raise ValueError('Root management channel required')
    if a.action in ('accept','rollback'):
        state=native.read(a.transaction)
        saved=native.BASE/a.transaction/('profile.after' if state['action']=='create' else 'profile.before')
        if saved.exists() and json.loads(saved.read_bytes()).get('managed_route',{}).get('relay'):raise ValueError('Use the inter-node cascade menu to coordinate both nodes')
        result=native.accept(a.transaction,a.external_tested) if a.action=='accept' else native.rollback(a.transaction)
        print(json.dumps(result));return
    node=load_node(required=True)
    if a.action in ('list','check'):
        from connection_view import display_catalog
        data=inventory(json.loads((native.CONFIG/'server.json').read_text()),load_catalog(native.CONFIG),node,display_catalog(native.CONFIG))
        if a.action=='check':
            import connection_view
            row=next((r for r in data['profiles'] if r['id']==a.profile),None)
            if row is None:raise ValueError('Select an existing local connection')
            data=connection_view.check(row)
        print(json.dumps(data,ensure_ascii=False));return
    # Same lock order as user publication: users, then shared configuration.
    users=Path('/var/lib/dkbox2/users');users.mkdir(parents=True,exist_ok=True,mode=0o750)
    with (users/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        policy.identifier(a.id);expected=native.snapshot(a.id)
        config=json.loads((native.CONFIG/'server.json').read_text());catalog=load_catalog(native.CONFIG)
        if a.action in ('plan','create'):
            updated,profile=policy.create(config,catalog,node,a.id,a.source,a.destination)
        else:
            registry=json.loads((users/'registry.json').read_text()) if (users/'registry.json').exists() else {'users':[]}
            updated=policy.remove(config,catalog,registry,a.id);profile=None
        if a.action=='plan':
            with tempfile.TemporaryDirectory(prefix='dkbox-connection-plan-') as tmp:
                path=Path(tmp)/'server.json';native.tx.atomic(path,json.dumps(updated).encode());native.tx.validate('xray',path)
            policy.extend_subscription(native.SUBSCRIPTION.read_text())
            print(json.dumps({'id':a.id,'label':policy.managed_title(profile),'valid':True,'existing_credentials_preserved':True,'shared_ports_and_relays':True,'apply_restarts':['dkbox-xray','dkbox2-subscription'],'acceptance_seconds':300,'not_applied':True},ensure_ascii=False));return
        print(json.dumps(native.apply(a.id,updated,profile,expected)))


if __name__=='__main__':main()
