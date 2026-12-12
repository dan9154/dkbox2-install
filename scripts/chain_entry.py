"""Restricted entry-node operation for a managed multi-node chain.

The primary supplies only validated relay offers. Native connection transactions
perform Xray validation, backup, timed rollback, and subscription publication.
"""
import json
import os
from pathlib import Path
import time
from contextlib import contextmanager

import chain_model
import connection_policy as policy
import native_connections as native
import native_transaction as tx
import relay_model
from node_config import load_node

BASE = Path('/var/lib/dkbox2/chain-entry')
USERS = Path('/var/lib/dkbox2/users')


def folder(token):
    return BASE / relay_model.operation(token)


def read(token):
    return json.loads((folder(token) / 'state.json').read_text())


def save(token, state):
    tx.atomic(folder(token) / 'state.json', json.dumps(state).encode())


def public(state):
    return {'ok': True, **{key: state[key] for key in
            ('operation', 'intent', 'name', 'entry', 'state', 'deadline', 'transaction') if key in state}}


@contextmanager
def locked():
    import fcntl
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    BASE.chmod(0o700)
    with (BASE / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def local_transaction(state):
    if state.get('transaction'):
        return state['transaction']
    # A terminated SSH session may lose the apply receipt. Identify the exact
    # profile by its unique operation, never by a reusable visible name alone.
    if state['intent'] == 'remove':
        matches = []
        for path in native.BASE.glob('*/state.json'):
            receipt = json.loads(path.read_bytes())
            if (receipt.get('name') == state['name'] and receipt.get('action') == 'remove'
                    and receipt.get('before', {}).get('profile') == state['profile_hash']
                    and path.stat().st_mtime >= state['created']):
                matches.append(path.parent.name)
        if len(matches) > 1:
            raise ValueError('Ambiguous chain removal transaction')
        return matches[0] if matches else None
    matches = []
    for path in native.BASE.glob('*/profile.after'):
        profile = json.loads(path.read_bytes())
        if (profile.get('managed_route', {}).get('chain', {}).get('operation') == state['operation']
                and (path.parent / 'state.json').is_file()):
            matches.append(path.parent.name)
    if len(matches) > 1:
        raise ValueError('Ambiguous chain entry transaction')
    return matches[0] if matches else None


def inventory():
    node = load_node(required=True)
    config = json.loads((native.CONFIG / 'server.json').read_bytes())
    catalog = policy.load_catalog(native.CONFIG)
    return {'ok': True, 'node': node['node'],
            'users': [{'id':u['id'],'label':u['name'],'enabled':u['enabled']} for u in (json.loads((USERS/'registry.json').read_text()).get('users',[]) if (USERS/'registry.json').exists() else [])],
            'sources': [{**source, 'label': policy.source_label(catalog[source['id']], node)}
                        for source in policy.sources(config, catalog, node)],
            'managed': [{'id': profile['managed_route']['id'],
                         'label': policy.managed_title(profile)}
                        for profile in catalog.values() if profile.get('managed_route', {}).get('chain')]}


def create(request):
    token = relay_model.operation(request['operation'])
    node = load_node(required=True)
    if request['entry'] != node['node']:
        raise ValueError('Wrong entry node')
    name = policy.identifier(request['name'])
    from chain_assignments import selection
    selected_users=selection(request.get('users',[]))
    if not set(selected_users)<={u['id'] for u in inventory()['users']}:raise ValueError('Пользователь отсутствует на входной ноде')
    source = request['source']
    hops = request['hops']
    request_hash = tx.digest(json.dumps(request, sort_keys=True).encode())
    if folder(token).exists():
        state = read(token)
        if state.get('request_hash') != request_hash:
            raise ValueError('Chain operation parameters changed')
        return public(state)
    if native.pending():
        raise ValueError('Finish the existing connection change first')
    config = json.loads((native.CONFIG / 'server.json').read_bytes())
    catalog = policy.load_catalog(native.CONFIG)
    expected = native.snapshot(name)
    if 'warp' in request:
        import warp_chain_model
        warp_chain_model.require_healthy(request['warp'][node['node']])
        candidate,profile=warp_chain_model.compose(config,catalog,node,name,source,hops,request['warp'])
        warp_chain_model.require_link(hops[0])
    else:
        candidate, profile = chain_model.compose(config, catalog, node, name, source, hops)
    profile['managed_route']['chain']['operation'] = token
    folder(token).mkdir(mode=0o700)
    state = {'operation': token, 'intent': 'create', 'name': name, 'entry': node['node'],
             'state': 'preparing', 'request_hash': request_hash, 'deadline': time.time() + 300, 'users':selected_users}
    save(token, state)
    try:
        receipt = native.apply(name, candidate, profile, expected)
        state.update(state='awaiting_acceptance', transaction=receipt['id'], deadline=receipt['deadline'])
        save(token, state)
    except BaseException:
        try:
            recover(token)
        except Exception:
            pass
        raise
    return public(state)


def remove(request):
    token = relay_model.operation(request['operation'])
    node = load_node(required=True)
    if request['entry'] != node['node']:
        raise ValueError('Wrong entry node')
    name = policy.identifier(request['name'])
    if folder(token).exists():
        state = read(token)
        if state.get('intent') != 'remove' or state.get('name') != name:
            raise ValueError('Chain operation parameters changed')
        return public(state)
    if native.pending():
        raise ValueError('Finish the existing connection change first')
    catalog = policy.load_catalog(native.CONFIG)
    profile = catalog.get(policy.profile_id(name), {})
    meta = profile.get('managed_route', {})
    if not meta.get('chain'):
        raise ValueError('Only a managed chain may be removed')
    registry_path = USERS / 'registry.json'
    registry = json.loads(registry_path.read_bytes()) if registry_path.exists() else {'users': []}
    config = json.loads((native.CONFIG / 'server.json').read_bytes())
    expected = native.snapshot(name)
    if meta['chain'].get('mode')=='server-forward':
        import warp_profiles
        config=warp_profiles.candidate(config,catalog,policy.profile_id(name),'off')
    candidate = policy.remove(config, catalog, registry, name, allow_relay=True)
    candidate = chain_model.detach(candidate, meta)
    folder(token).mkdir(mode=0o700)
    state = {'operation': token, 'intent': 'remove', 'name': name, 'entry': node['node'],
             'state': 'preparing', 'deadline': time.time() + 300,
             'chain_operation': meta['chain']['operation'],
             'profile_hash': expected['profile'], 'created': time.time()}
    save(token, state)
    try:
        receipt = native.apply(name, candidate, None, expected)
        state.update(state='awaiting_acceptance', transaction=receipt['id'], deadline=receipt['deadline'])
        save(token, state)
    except BaseException:
        try:
            recover(token)
        except Exception:
            pass
        raise
    return public(state)


def accept(token):
    state = read(token)
    if state['state'] != 'awaiting_acceptance' or state['deadline'] <= time.time():
        raise ValueError('Chain acceptance window closed')
    transaction = local_transaction(state)
    if not transaction:
        raise ValueError('Entry transaction unavailable')
    native.accept(transaction, True)
    state['state'] = 'committed'
    save(token, state)
    return public(state)


def recover(token):
    state = read(token)
    if state['state'] in ('committed', 'rolled_back'):
        return public(state)
    transaction = local_transaction(state)
    if transaction:
        receipt = native.read(transaction)
        if receipt['state'] == 'committed':
            state['state'] = 'committed'
            save(token, state)
            return public(state)
        native.rollback(transaction)
    state['state'] = 'rolled_back'
    save(token, state)
    return public(state)


def warp_action(request):
    import importlib.util
    import warp_profiles
    import warp_chain_model
    state=read(relay_model.operation(request['operation']))
    if state['state']!='committed' or state['intent']!='create':raise ValueError('Каскад ещё не принят')
    profile=policy.profile_id(state['name'])
    config=json.loads((native.CONFIG/'server.json').read_bytes());catalog=policy.load_catalog(native.CONFIG)
    if profile not in catalog:raise ValueError('Каскад удалён')
    if catalog[profile].get('managed_route',{}).get('chain',{}).get('operation')!=request['operation']:
        raise ValueError('Запись относится к другому созданию каскада; обновите список')
    if request['action']=='warp-status':
        emails=warp_profiles.identities(config,catalog,profile)
        return {'ok':True,'reserve':__import__('warp_reserve').enabled(config,profile),'choice':{'traffic':warp_profiles.owned(config,profile,emails) or 'off','family':warp_profiles.family(config,profile)}}
    selected=warp_chain_model.choice(request['choice'])
    warp_chain_model.require_healthy(selected)
    path=Path(__file__).with_name('manage-warp-profiles.py')
    spec=importlib.util.spec_from_file_location('stage_profile_manager',path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    raw,before,candidate,catalog=module.prepare(profile,selected['traffic'],request.get('expected'),selected['family'])
    if request['action']=='warp-plan':return {'ok':True,'choice':selected,'expected':module.revision(raw,catalog),'changed':before!=candidate}
    if candidate==before:return {'ok':True,'applied':True,'changed':False}
    result=tx.apply('xray',candidate,tx.digest(raw))
    try:
        warp_chain_model.require_healthy(selected)
    except BaseException:
        current=(native.CONFIG/'server.json').read_bytes()
        if json.loads(current)!=candidate:
            raise ValueError('Проверка WARP не пройдена; конфигурация изменилась, автоматический откат остановлен')
        tx.apply('xray',before,tx.digest(current))
        raise
    return {'ok':True,'applied':True,'transaction':result}


def reserve_action(request):
    import warp_reserve
    # Reuse the existing ownership check before compiling any candidate.
    warp_action({'action':'warp-status','operation':request['operation']})
    state=read(request['operation']);profile=policy.profile_id(state['name'])
    raw=(native.CONFIG/'server.json').read_bytes();config=json.loads(raw);catalog=policy.load_catalog(native.CONFIG)
    if request['enabled']:tx.run(['systemctl','is-active','--quiet','dkbox2-warp-reserve-health.timer'])
    candidate=warp_reserve.build(config,catalog,profile,request['enabled'])
    expected=tx.digest(raw)
    if request['action']=='reserve-plan':return {'ok':True,'expected':expected,'changed':candidate!=config}
    if request['expected']!=expected:raise ValueError('Повторите предпросмотр')
    return {'ok':True,'transaction':tx.apply('xray',candidate,expected)}

def handle(request):
    if not isinstance(request, dict):
        raise ValueError('Object required')
    action = request.get('action')
    expected = {'inventory': {'action'},
                'create': {'action', 'operation', 'entry', 'name', 'source', 'hops'},
                'remove': {'action', 'operation', 'entry', 'name'},
                'status': {'action', 'operation'},
                'accept': {'action', 'operation'},
                'recover': {'action', 'operation'},
                'assign-users': {'action','operation'}}
    expected.update({'warp-label':{'action','operation','downstream'},'existing-warp-label':{'action','operation','downstream'}})
    expected.update({'warp-status':{'action','operation'},'warp-plan':{'action','operation','choice'},'warp-set':{'action','operation','choice','expected'}})
    expected.update({'existing-plan':{'action','profile'},'existing-prepare':{'action','operation','profile','offer','expected'}})
    for kind in ('status','activate','accept','recover','warp-status'):
        expected['existing-'+kind]={'action','operation'}
    expected['existing-warp-plan']={'action','operation','choice'}
    expected['existing-warp-set']={'action','operation','choice','expected'}
    expected['warp-check']={'action','operation'}
    expected['existing-warp-check']={'action','operation'}
    expected['reserve-plan']={'action','operation','enabled'}
    expected['reserve-set']={'action','operation','enabled','expected'}
    expected['existing-reserve-plan']={'action','operation','enabled'}
    expected['existing-reserve-set']={'action','operation','enabled','expected'}
    if action=='existing-prepare' and 'reserve' in request:expected[action]=expected[action]|{'reserve'}
    if action=='existing-prepare' and 'choice' in request:expected[action]=expected[action]|{'choice'}
    if action=='create' and 'users' in request:expected['create']=expected['create']|{'users'}
    if action=='create' and 'warp' in request:expected['create']=expected['create']|{'warp'}
    if action not in expected or set(request) != expected[action]:
        raise ValueError('Unsupported chain entry request')
    with locked():
        if action in ('warp-label','existing-warp-label'):
            return __import__('warp_labels').entry(request)
        if action=='warp-check':
            import warp_chain_model
            status=warp_action({'action':'warp-status','operation':request['operation']});warp_chain_model.require_healthy(status['choice']);return {'ok':True}
        if action.startswith('existing-'):
            import warp_existing_entry
            if action=='existing-warp-check':
                import warp_chain_model
                status=warp_existing_entry.handle({'action':'existing-warp-status','operation':request['operation']});warp_chain_model.require_healthy(status['choice']);return {'ok':True}
            if action in ('existing-reserve-plan','existing-reserve-set'):return warp_existing_entry.reserve_request(request,action.endswith('set'))
            return (warp_existing_entry.apply_choice if action=='existing-warp-set' else warp_existing_entry.handle)(request)
        if action == 'inventory':
            return inventory()
        if action in ('reserve-plan','reserve-set'):return reserve_action(request)
        if action in ('warp-status','warp-plan','warp-set'):return warp_action(request)
        token = relay_model.operation(request['operation'])
        if action == 'create':
            return create(request)
        if action == 'remove':
            return remove(request)
        if action == 'status':
            if not folder(token).exists():
                return {'ok': True, 'operation': token, 'state': 'absent'}
            return public(read(token))
        if action=='assign-users':
            state=read(token)
            if state['intent']!='create' or state['state']!='committed':raise ValueError('Сначала подтвердите проверку каскада')
            if state.get('assignment_result') is not None:
                return {'ok':True,'operation':token,**state['assignment_result']}
            from chain_assignments import publish
            state['assignment_applying']=True;save(token,state)
            result=publish(policy.profile_id(state['name']),state.get('users',[]),token)
            state['assignment_result']=result;state['assignment_applying']=False;save(token,state)
            return {'ok':True,'operation':token,**result}
        if action == 'accept':
            return accept(token)
        return recover(token)


def recover_due():
    result = []
    with locked():
        for path in sorted(BASE.glob('*/state.json')):
            state = json.loads(path.read_text())
            if state['state'] in ('committed', 'rolled_back') or state['deadline'] > time.time():
                continue
            try:
                result.append(recover(state['operation']))
            except Exception:
                result.append({'operation': state['operation'], 'state': 'recovery_needed'})
    return result


if __name__ == '__main__':
    import sys
    if os.geteuid() != 0:
        raise SystemExit('Root private channel required')
    try:
        if sys.argv[1:] == ['recover-due']:
            result = recover_due()
        elif sys.argv[1:]:
            raise ValueError('Unsupported arguments')
        else:
            raw = sys.stdin.buffer.read(65537)
            if len(raw) > 65536:
                raise ValueError('Chain request too large')
            result = handle(json.loads(raw))
        print(json.dumps(result))
    except Exception:
        print(json.dumps({'ok': False, 'error': 'Chain entry refused; inspect private receipt'}))
        raise SystemExit(1)
