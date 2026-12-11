#!/usr/bin/env python3
"""Bounded additive assignment from an existing cascade's card."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import chain_assignments
import connection_policy
import user_transaction as tx
from node_config import load_node


def load(profile, users):
    chain_assignments.selection(users)
    if not users:raise ValueError('Выберите хотя бы одного пользователя')
    catalog=connection_policy.load_catalog(Path('/etc/dkbox-xray'))
    node=load_node(required=True)
    registry=json.loads(tx.REGISTRY.read_text())
    config=json.loads(tx.SERVER.read_text())
    new,configured,changed=chain_assignments.candidate(registry,config,catalog,node['address'],profile,users)
    from user_access import assert_editable
    for user in users:assert_editable(user,'assign')
    expected=hashlib.sha256(json.dumps({'registry':registry,'config':config,'profile':catalog[profile]},sort_keys=True).encode()).hexdigest()
    return registry,config,new,configured,changed,expected


def plan(profile, users):
    registry,_,_,_,changed,expected=load(profile,users)
    return {'expected':expected,'changed':bool(changed),'count':len(changed),
            'users':[{'id':u['id'],'name':u['name'],'enabled':u['enabled']} for u in registry['users'] if u['id'] in changed],
            'scope':'Добавить выбранный каскад. Прежние назначения, ключи и состояние доступа сохраняются.',
            'interruption':'Для активных пользователей применение перезапустит Xray входной ноды.'}


def apply(profile, users, expected):
    import fcntl
    from subscription_identity import data_group
    with (tx.REGISTRY.parent/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        old,before,new,configured,changed,current=load(profile,users)
        if expected!=current:raise ValueError('Данные изменились. Повторите предпросмотр; назначения сохранены.')
        if not changed:return {'state':'assigned','changed':False,'count':0}
        result=tx.publish(old,new,configured,changed,data_group(),before)
        return {'state':'assigned','changed':True,'count':len(changed),**result}


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['plan','apply']);p.add_argument('--profile',required=True)
    p.add_argument('--users',nargs='+',required=True);p.add_argument('--expected')
    a=p.parse_args()
    if os.geteuid()!=0:raise PermissionError('Root management channel required')
    print(json.dumps(plan(a.profile,a.users) if a.action=='plan' else apply(a.profile,a.users,a.expected),ensure_ascii=False))
