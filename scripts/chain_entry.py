"""Restricted entry-node operation for a managed multi-node chain.

The primary supplies only validated relay offers. Native connection transactions
perform Xray validation, backup, timed rollback, and subscription publication.
"""
import json
import os
from pathlib import Path
import time
from contextlib import contextmanager, nullcontext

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


def usable_auto(slot):
    state=slot.get('selection') or {}
    family=state.get('selected')
    return bool(slot.get('healthy') and not slot.get('stale') and slot.get('transport')=='selector'
                and state.get('applied') and family in ('ipv4-only','ipv6-only')
                and state.get('sources_ok',{}).get(family) is True)


def warp_inventory(catalog,node):
    import warp_slots
    available=[];installed=[];active=[]
    for family in ('ipv4-only','ipv6-only','auto'):
        try:
            slot=warp_slots.status(family)
            if slot.get('installed'):
                installed.append(family)
                if slot.get('active') and family!='auto':active.append(family)
            if not slot.get('healthy'):continue
            if family=='auto' and not usable_auto(slot):continue
            available.append(family)
        except (OSError,ValueError,KeyError,TypeError,IndexError):
            continue
    tests=[]
    for profile in catalog.values():
        test=profile.get('warp_test') or {}
        if not test or profile.get('managed_route',{}).get('chain'):continue
        exit=test.get('exit')
        if not exit and profile.get('cascade')=='ru-de-ip4' and node['node']=='ru':exit='de'
        if exit:tests.append([exit,test.get('mode')])
    legacy=[key for key,p in catalog.items() if p.get('cascade') and not p.get('managed_route') and not p.get('warp_test')]
    import warp_reserve_health
    regional=warp_reserve_health.regional_inventory()
    # Do not advertise a YouTube-only spare as a generic healthy WARP.
    if regional.get('regional_extra_ready') and len(set(installed)-{'auto'})==1 and active:
        if active[0] in available or warp_slots.probe(active[0]):
            regional['regional_transport']=active[0]
    return {'matrix_version':3,'installed':installed,**regional,'warp_pairs':node.get('warp_pairs','pick'),'slots':available,'tests':tests,'legacy':legacy,'country':node.get('country_code')}


def inventory():
    node = load_node(required=True)
    config = json.loads((native.CONFIG / 'server.json').read_bytes())
    catalog = policy.load_catalog(native.CONFIG)
    return {'ok': True, 'node': node['node'],
            'cascade_pairs':node.get('cascade_pairs','base'),
            'cascade_ip':node.get('cascade_ip','available'),
            'routing_region':node.get('routing_region','ru' if node['node']=='ru' else 'foreign'),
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
    if 'warp_template' in request:
        from warp_test_templates import match
        if selected_users or len(hops)!=1:raise ValueError('Шаблон только для владельца')
        h=hops[0];offer=h['offer']
        spec={k:request[k] for k in ('entry','name','source','warp','warp_template')}
        spec['hops']=[{'node':offer['exit'],'family':h['family'],'source':request['warp_template']['source'],
                       'ipv6':offer.get('ipv6') if h['family']=='v6' else None,**({'via_warp':h['via_warp']} if 'via_warp' in h else {})}]
        metadata=match(spec)
        def signature(data):
            return 'mlkem' if data.get('encryption','none')!='none' else data.get('transport','raw')
        if request['warp_template'].get('pair',['xhttp','xhttp'])!=[signature(catalog[source]),signature(offer['profile'])]:
            raise ValueError('Транспорты WARP изменились, повторите предпросмотр')
        profile.update(warp_test=metadata,experimental=True)
        if 'defer_warp' in request:
            if request['defer_warp'] is not True:raise ValueError('Invalid WARP publication flag')
            profile['warp_pending']=token
        if h.get('via_warp')=='auto':
            import warp_slot_model
            relay=next(o for o in candidate['outbounds'] if o['tag']==profile['managed_route']['chain']['owned_outbounds'][0])
            dest=relay['settings']['vnext'][0]
            import warp_slots
            slot=warp_slots.status('auto')
            if not usable_auto(slot):raise ValueError('Нет проверенного выхода AUTO')
            for family,ok in slot['selection']['sources_ok'].items():
                if ok and family in ('ipv4-only','ipv6-only'):
                    warp_slot_model.check_link(family,dest['address'],dest['port'])
                    warp_slot_model.probe_relay(relay,family)
        elif h.get('via_warp')=='ipv6-only':
            import warp_slot_model
            relay=next(o for o in candidate['outbounds'] if o['tag']==profile['managed_route']['chain']['owned_outbounds'][0])
            warp_slot_model.probe_relay(relay,'ipv6-only')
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


def publish_warp(token):
    """Release a verified owner profile without restarting the shared Xray."""
    state=read(token)
    if state['intent']!='create' or state['state']!='committed':
        raise ValueError('Маршрут ещё не подтверждён')
    with native.lock():
        path=native.paths(state['name'])['profile']
        if path.is_symlink():raise ValueError('Unexpected profile link')
        raw=path.read_bytes()
        data=json.loads(raw)
        if not data.get('warp_test') or data.get('managed_route',{}).get('chain',{}).get('operation')!=token:
            raise ValueError('Профиль изменился')
        if state.get('warp_published') and 'warp_pending' not in data:
            return {'ok':True}
        if 'warp_pending' in data:
            if data.pop('warp_pending')!=token:raise ValueError('Чужая операция WARP')
            state['warp_releasing']=True
            save(token,state)
            tx.atomic(path,json.dumps(data,ensure_ascii=False).encode(),path.stat())
        elif not state.get('warp_releasing'):
            raise ValueError('Нет отложенной публикации WARP')
        # A retry after a crash between the atomic write and restart must
        # refresh the credential directory even if the marker is already gone.
        tx.run(['systemctl','restart','dkbox2-subscription'])
        tx.run(['systemctl','is-active','--quiet','dkbox2-subscription'])
        state.pop('warp_releasing',None)
        state['warp_published']=True
        save(token,state)
        return {'ok':True}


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
    if request['action'].startswith('youtube-'):
        return warp_chain_model.youtube_request(request,(native.CONFIG/'server.json').read_bytes(),catalog,profile)
    if request['action']=='warp-status':
        emails=warp_profiles.identities(config,catalog,profile)
        chain=catalog[profile]['managed_route']['chain']
        import warp_reserve
        link=chain['hops'][0].get('via_warp','off') if chain.get('mode')=='server-forward' else None
        choice={'traffic':warp_profiles.owned(config,profile,emails) or 'off','family':warp_profiles.family(config,profile)}
        from assignment_menu import metadata
        source=catalog[profile]
        fields=metadata(source)
        channel=warp_reserve.channel_status(config,profile,choice,link)
        if link=='auto':
            import warp_slot_model
            channel['tls_retry']=any(o.get('tag') in chain['owned_outbounds'] and o.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy')==warp_slot_model.BRIDGE_TAG for o in config['outbounds'])
        public={'transport':fields['transport'],'number':fields.get('test_number'),'port':source.get('port')}
        return {'ok':True,'display':public,'link':link,'youtube_path':warp_chain_model.entry_youtube_status(config,catalog,profile),
                'reserve':warp_reserve.enabled(config,profile),'choice':choice,
                'channel':channel}
    selected=warp_chain_model.choice(request['choice'])
    warp_chain_model.require_healthy(selected)
    path=Path(__file__).with_name('manage-warp-profiles.py')
    spec=importlib.util.spec_from_file_location('stage_profile_manager',path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    import warp_reserve
    reserved=warp_reserve.enabled(config,profile)
    if reserved:
        if selected['traffic']!='youtube':raise ValueError('Сначала отключите резерв YouTube')
        raw=(native.CONFIG/'server.json').read_bytes()
        before=json.loads(raw)
        if before!=config:raise ValueError('Настройки изменились, повторите просмотр')
        candidate=warp_reserve.entry_family(before,catalog,profile,selected['family'])
        revision=tx.digest(json.dumps([module.revision(raw,catalog),profile,selected],sort_keys=True).encode())
        if request['action']=='warp-set' and request.get('expected')!=revision:raise ValueError('Повторите предпросмотр WARP')
        import warp_health
        def verify_comments():
            if not warp_health.regional_probe(warp_profiles.slots.PORTS[selected['family']])['ok']:
                raise ValueError('Видео или комментарии YouTube не прошли проверку')
        verify_comments()
    else:
        raw,before,candidate,catalog=module.prepare(profile,selected['traffic'],request.get('expected'),selected['family'])
        revision=module.revision(raw,catalog)
    if request['action']=='warp-plan':return {'ok':True,'choice':selected,'expected':revision,'changed':before!=candidate}
    if candidate==before:return {'ok':True,'applied':True,'changed':False}
    result=tx.apply('xray',candidate,tx.digest(raw))
    try:
        warp_chain_model.require_healthy(selected)
        if reserved:verify_comments()
    except BaseException:
        current=(native.CONFIG/'server.json').read_bytes()
        if json.loads(current)!=candidate:
            raise ValueError('Проверка WARP не пройдена; конфигурация изменилась, автоматический откат остановлен')
        tx.apply('xray',before,tx.digest(current))
        raise
    return {'ok':True,'applied':True,'transaction':result}


def link_action(request):
    import warp_slot_model as slots
    op=relay_model.operation(request['operation'])
    state=read(op)
    if state['intent']!='create' or state['state']!='committed':raise ValueError('Нужен принятый каскад')
    name=state['name'];paths=native.paths(name)
    snapshot=native.snapshot(name)
    profile=json.loads(paths['profile'].read_bytes())
    if profile['managed_route']['chain']['operation']!=op:raise ValueError('Профиль заменён')
    if request['action']=='link-timing':
        import ipaddress,socket,chain_model
        meta=profile['managed_route']['chain']
        if meta.get('mode')!='server-forward':return {'ok':True}
        owned=[o for o in json.loads(paths['server'].read_bytes())['outbounds'] if o['tag'] in meta['owned_outbounds']]
        if not owned or chain_model._digest(owned)!=meta['outbounds_hash']:raise ValueError('Выход каскада изменён')
        hop=meta['hops'][0]
        relay=next(o for o in owned if o['tag']==hop['tag'])
        dest=relay['settings']['vnext'][0]
        addr=str(ipaddress.ip_address(dest['address']))
        via=hop.get('via_warp','off')
        start=time.monotonic()
        try:
            if via=='off':
                with socket.create_connection((addr,dest['port']),timeout=4):pass
            else:
                bridge=relay.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy')==slots.BRIDGE_TAG
                slots.check_link(via,addr,dest['port'],bridge=bridge)
            elapsed=round((time.monotonic()-start)*1000)
        except (ValueError,OSError):elapsed=None
        return {'ok':True,'tcp_ms':elapsed,'via':via}
    target=request['family']
    result,updated,dest=slots.switch_link(json.loads(paths['server'].read_bytes()),profile,target)
    expected=tx.digest(json.dumps([op,target,snapshot],sort_keys=True).encode())
    if request['action']=='link-set' and request['expected']!=expected:raise ValueError('Повторите предпросмотр')
    relay=next(o for o in result['outbounds'] if o['tag']==updated['managed_route']['chain']['owned_outbounds'][0])
    if target=='auto':
        slots.check_redundant_link(*dest)
        if relay['streamSettings']['sockopt']['dialerProxy']==slots.BRIDGE_TAG:
            slots.probe_relay(relay,'auto')
        else:
            for family in ('ipv4-only','ipv6-only'):slots.probe_relay(relay,family)
    else:slots.probe_relay(relay,target)
    if request['action']=='link-plan':return {'ok':True,'expected':expected}
    lease=native.apply(name,result,updated,snapshot,update_link=True)
    try:
        slots.probe_relay(relay,target)
        if native.accept(lease['id'],True)['state']!='committed':raise ValueError('Изменение не подтверждено')
    except BaseException:
        native.rollback(lease['id'])
        raise
    return {'ok':True,'applied':True,'transaction':lease['id']}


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
    if action=='relay-observation':
        import cascade_batch as batch
        if set(request)!={'action','lease'}:raise ValueError('Некорректная сверка')
        key=relay_model.operation(request['lease'])
        with batch.relay.locked():
            state=batch.relay.read(key)
            addr=load_node(required=True)['ipv4']
            if state['state'] not in ('offered','committed') or not batch.private(addr):
                raise ValueError('Нужен подготовленный внутренний выход')
            return dict(ok=True,internal=addr,address=batch.exit_address(addr),counts=batch.counters([key])[key])
    if action=='cascade-batch':
        import cascade_batch
        return cascade_batch.handle(request)
    # Profile route lists and managed chain reserves share the plan verb.
    if action in ('reserve-list','reserve-apply') or (action=='reserve-plan' and 'profile' in request and 'operation' not in request):
        import reserve_routes
        with locked():return reserve_routes.entry(request)
    if action in ('name-list','name-set'):
        import warp_names
        with locked():return warp_names.entry(request)
    if action in ('video-list','video-plan','video-apply'):
        import warp_priority
        with locked():return warp_priority.entry(request)
    expected = {'inventory': {'action'},'direct-profiles':{'action'},
                'create': {'action', 'operation', 'entry', 'name', 'source', 'hops'},
                'remove': {'action', 'operation', 'entry', 'name'},
                'status': {'action', 'operation'},
                'accept': {'action', 'operation'},
                'recover': {'action', 'operation'},
                'assign-users': {'action','operation'},
                'probe': {'action','operation','expected_ipv4'}}
    expected['link-timing']={'action','operation'}
    expected['link-plan']={'action','operation','family'}
    expected['link-set']={'action','operation','family','expected'}
    expected['warp-inventory']={'action'}
    expected['warp-publish']={'action','operation'}
    expected['warp-probe']={'action','operation','expected_ipv4','exit_warp'}
    expected['profile']={'action','operation'}
    expected.update({'warp-label':{'action','operation','downstream'},'existing-warp-label':{'action','operation','downstream'}})
    expected.update({'warp-status':{'action','operation'},'warp-plan':{'action','operation','choice'},'warp-set':{'action','operation','choice','expected'}})
    for prefix in ('','existing-'):
        expected[prefix+'youtube-plan']={'action','operation'}
        expected[prefix+'youtube-set']={'action','operation','expected'}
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
    if action=='create' and 'warp_template' in request:expected[action].add('warp_template')
    if action=='create' and 'warp_template' in request and 'defer_warp' in request:expected[action].add('defer_warp')
    if action not in expected or set(request) != expected[action]:
        raise ValueError('Unsupported chain entry request')
    from chain_assignments import users_lock
    # Match the coordinator's lock order on remote entries too.
    with (users_lock(USERS) if action=='assign-users' else nullcontext()), locked():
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
            if action in ('existing-youtube-plan','existing-youtube-set'):return warp_existing_entry.youtube_request(request)
            return (warp_existing_entry.apply_choice if action=='existing-warp-set' else warp_existing_entry.handle)(request)
        if action in ('link-plan','link-set','link-timing'):return link_action(request)
        if action=='warp-inventory':
            return {'ok':True,**warp_inventory(policy.load_catalog(native.CONFIG),load_node(required=True))}
        if action == 'inventory':
            return inventory()
        if action == 'direct-profiles':
            from direct_enrollment import export_local
            return export_local()
        if action in ('reserve-plan','reserve-set'):return reserve_action(request)
        if action in ('warp-status','warp-plan','warp-set','youtube-plan','youtube-set'):return warp_action(request)
        token = relay_model.operation(request['operation'])
        if action=='warp-publish':
            return publish_warp(token)
        if action == 'create':
            return create(request)
        if action == 'remove':
            return remove(request)
        if action == 'status':
            if not folder(token).exists():
                return {'ok': True, 'operation': token, 'state': 'absent'}
            return public(read(token))
        if action == 'profile':
            state=read(token)
            if state['intent']!='create' or state['state']!='committed':raise ValueError('Каскад не подтверждён')
            profile=json.loads((native.CONFIG/(policy.profile_id(state['name'])+'.json')).read_text())
            if profile.get('managed_route',{}).get('chain',{}).get('operation')!=token:raise ValueError('Профиль изменился')
            from node_config import explicit_profile_address
            return {'ok':True,'profile':explicit_profile_address(profile,load_node(required=True))}
        if action in ('probe','warp-probe'):
            state=read(token)
            if state['intent']!='create' or state['state'] not in ('awaiting_acceptance','committed'):
                raise ValueError('Каскад ещё не применён')
            path=native.paths(state['name'])['profile']
            if state['state']=='awaiting_acceptance' and not path.exists():
                path=native.BASE/local_transaction(state)/'profile.after'
            profile=json.loads(path.read_text())
            if profile.get('managed_route',{}).get('chain',{}).get('operation')!=token:
                raise ValueError('Профиль изменился')
            if action=='warp-probe':
                import ipaddress,warp_chain_probe,connection_codec
                # A manual, unpublished chain can use exactly this fixed
                # test too. Never accept arbitrary destinations or profiles.
                policies=profile.get('managed_route',{}).get('chain',{}).get('warp',{})
                manual=(state['state']=='awaiting_acceptance'
                        and any(r.get('traffic') in ('all','youtube') for r in policies.values())
                        and request['exit_warp'] is any(r.get('traffic')=='all' for r in policies.values()))
                if type(request['exit_warp']) is not bool or not (profile.get('warp_test') or manual):
                    raise ValueError('Требуется управляемый WARP-тест')
                expected=str(ipaddress.IPv4Address(request['expected_ipv4']))
                if state['state']=='awaiting_acceptance':
                    from cascade_batch import ready
                    ready(json.loads((native.CONFIG/'server.json').read_bytes()))
                return {'ok':True,**warp_chain_probe.probe_config(connection_codec.full_config(profile),expected,request['exit_warp'])}
            from chain_probe import probe
            return {'ok':True,**probe(profile,request['expected_ipv4'])}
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
