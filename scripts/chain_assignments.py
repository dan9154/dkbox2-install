"""Assign a verified cascade, using the cluster coordinator when enabled."""
import copy
import json
import hashlib
import os
import re
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
import user_registry


_held = threading.local()


@contextmanager
def users_lock(directory):
    """Local chain acceptance can enter the same users transaction twice."""
    import fcntl
    with (directory/'.lock').open('a') as lock:
        info = os.fstat(lock.fileno())
        key = (os.getpid(), info.st_dev, info.st_ino)
        held = getattr(_held, 'keys', ())
        if key in held:
            yield
            return
        fcntl.flock(lock, fcntl.LOCK_EX)
        _held.keys = (*held, key)
        try:
            yield
        finally:
            _held.keys = held


def selection(users):
    if not isinstance(users,list) or len(users)>256 or any(not isinstance(u,str) or not re.fullmatch('[a-z0-9][a-z0-9_-]{0,47}',u) for u in users) or len(set(users))!=len(users):
        raise ValueError('Некорректный список пользователей')
    return list(users)


def candidate(registry, config, catalog, address, profile, users):
    selection(users);user_registry.validate(registry)
    if profile not in catalog or catalog[profile].get('address')!=address or not catalog[profile].get('cascade'):
        raise ValueError('Нужен существующий каскад с этой входной нодой')
    known={u['id'] for u in registry['users']}
    if not set(users)<=known:raise ValueError('Пользователь отсутствует на входной ноде; назначения сохранены')
    updated=copy.deepcopy(registry);configured=copy.deepcopy(config);changed=[]
    for user in updated['users']:
        if user['id'] not in users or profile in user['assignments']:continue
        user['assignments'][profile]=str(uuid.uuid4())
        configured=user_registry.candidate(configured,user,catalog,address)
        changed.append(user['id'])
    user_registry.validate(updated)
    return updated,configured,changed


def publish(profile, users, expected_operation):
    import user_transaction as tx
    import connection_policy
    from node_config import load_node
    from subscription_identity import data_group
    from user_access import assert_editable
    selection(users)
    if not users:return {'state':'not_requested','count':0}
    node=load_node(required=True)
    with users_lock(tx.REGISTRY.parent):
        transaction_id=hashlib.sha256(('chain-users:'+expected_operation).encode()).hexdigest()[:32]
        receipt=tx.BASE/transaction_id/'state.json'
        if receipt.exists():
            state=json.loads(receipt.read_text())
            if state['state']=='committed':return {'state':'assigned','count':len(users),'changed':False,'transaction':transaction_id}
            raise ValueError('Назначение не завершилось: проверьте восстановление пользовательской операции '+transaction_id)
        for user in users:assert_editable(user,'assign')
        catalog=connection_policy.load_catalog(Path('/etc/dkbox-xray'))
        if catalog.get(profile,{}).get('managed_route',{}).get('chain',{}).get('operation')!=expected_operation:
            raise ValueError('Каскад больше не принадлежит этой операции')
        old=json.loads(tx.REGISTRY.read_text());before=json.loads(tx.SERVER.read_text())
        import cluster_users
        if cluster_users.enabled():
            from subscription import load_catalog
            catalog=load_catalog(Path('/etc/dkbox-xray'))
            if catalog.get(profile,{}).get('managed_route',{}).get('chain',{}).get('operation')!=expected_operation:raise ValueError('Центральный профиль конфликтует с новым каскадом')
            new=copy.deepcopy(old);known={u['id'] for u in new['users']}
            if not set(users)<=known:raise ValueError('Пользователь отсутствует в центральном реестре')
            for user in new['users']:
                if user['id'] in users:user['assignments'].setdefault(profile,str(uuid.uuid4()))
            if new==old:return {'state':'assigned','count':len(users),'changed':False}
            result=cluster_users.publish(old,new,catalog,data_group(),transaction_id=transaction_id)
            return {'state':'assigned','count':len(users),'changed':True,'transaction':result['transaction']}
        new,configured,changed=candidate(old,before,catalog,node['address'],profile,users)
        if not changed:return {'state':'assigned','count':len(users),'changed':False}
        result=tx.publish(old,new,configured,changed,data_group(),before,transaction_id=transaction_id)
        return {'state':'assigned','count':len(users),'changed':True,'transaction':result['transaction']}
