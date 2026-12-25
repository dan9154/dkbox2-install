"""Bounded private SSH protocol for dedicated relay leases.

No caller-selected paths, commands or owner credentials. An unaccepted lease
expires; withdrawal removes only its dedicated identity, never an old user.
"""
import json
import os
from pathlib import Path
import subprocess
import time
from contextlib import contextmanager
import native_transaction as tx
import relay_model as model
import connection_policy as connections
from node_config import load_node

BASE=Path('/var/lib/dkbox2/relay-exit')
CONFIG=Path('/etc/dkbox-xray/server.json')


def path(token):return BASE/model.operation(token)
def read(token):return json.loads((path(token)/'state.json').read_text())
def save(token,state):tx.atomic(path(token)/'state.json',json.dumps(state).encode())


@contextmanager
def locked():
    import fcntl
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700);BASE.chmod(0o700)
    with (BASE/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX);yield


def ipv6_addresses():
    import ipaddress
    result=subprocess.run(['ip','-j','-6','addr','show','scope','global'],check=True,capture_output=True,text=True,timeout=10)
    return sorted({str(ipaddress.IPv6Address(a['local'])) for link in json.loads(result.stdout) for a in link.get('addr_info',[]) if a.get('family')=='inet6' and ipaddress.IPv6Address(a['local']).is_global and not any(a.get(f) for f in ('tentative','dadfailed','deprecated','temporary'))})


def inventory():
    node=load_node(required=True);config=json.loads(CONFIG.read_text());catalog=connections.load_catalog(CONFIG.parent)
    return {'ok':True,'node':node['node'],'ipv4':node['ipv4'],'ipv6':ipv6_addresses(),'region_default':__import__('warp_region').default(),
            'sources':[{**s,'label':connections.source_label(catalog[s['id']],node)} for s in connections.sources(config,catalog,node)]}


def public(token,state):
    return {'ok':True,'operation':token,**{k:state[k] for k in ('state','entry','source','deadline') if k in state}}


def apply(candidate,original):return tx.apply('xray',candidate,tx.digest(original))


def domain_prepare(request):
    import tempfile
    token=model.operation(request['operation'])
    entry=connections.identifier(request['entry'])
    node=load_node(required=True)
    if entry==node['node'] or path(token).exists():raise ValueError('Некорректная нода или операция')
    original=CONFIG.read_bytes()
    config=json.loads(original)
    catalog=connections.load_catalog(CONFIG.parent)
    source=next((s['id'] for s in connections.sources(config,catalog,node)
                 if s['transport']=='xhttp' and not s.get('mlkem')),None)
    if not source:raise ValueError('Для отдельного канала требуется локальный XHTTP TLS')
    revision=tx.digest(original)
    if request['action']=='domain-prepare' and request['expected']!=revision:
        raise ValueError('Настройки выхода изменились')
    updated,offer=model.allocate(config,catalog,node,source,token)
    mode=request.get('mode','ru')
    if mode not in model.DOMAIN_MODES and mode!='video6':raise ValueError('Неизвестный режим канала')
    if request.get('youtube'):
        import warp_slots
        if mode!='warp' or request['youtube'] is not True:raise ValueError('Некорректная проверка')
        if not warp_slots.status('auto').get('healthy'):return dict(ok=True,unavailable=True)
    try:
        if request.get('standby'):model.attach_domain(updated,offer,mode,standby=True)
        else:model.attach_domain(updated,offer,mode)
    except ValueError as exc:
        if 'проверки WARP' in str(exc) or 'нужен WARP' in str(exc):return dict(ok=True,unavailable=True)
        raise
    with tempfile.TemporaryDirectory() as tmp:
        file=Path(tmp)/'candidate.json'
        file.write_text(json.dumps(updated))
        tx.validate('xray',file)
        if updated['routing'].get('domainStrategy')=='IPIfNonMatch' and updated.get('dns',{}).get('tag')=='server-dns':
            from server_routing import render
            runtime=Path(tmp)/'runtime.json'
            render(file,runtime)
            tx.validate('xray',runtime)
    if request['action']=='domain-plan':
        return dict(ok=True,offer=offer,revision=revision,mode=mode)
    state=dict(state='preparing',entry=entry,source=source,ipv6=None,domain_relay=True,domain_mode=mode,
               deadline=time.time()+600,offer=offer)
    if mode=='warp' and len(updated['outbounds'])>len(config['outbounds']):
        state['added_slot']=tx.digest(json.dumps(updated,sort_keys=True).encode())
    activate(token,state,updated,original)
    return dict(ok=True,offer=offer,mode=mode)


def prepare(request):
    token=model.operation(request['operation']);entry=connections.identifier(request['entry'])
    if path(token).exists():
        state=read(token)
        if any(state[k]!=request[k] for k in ('entry','source','ipv6')):raise ValueError('Relay operation parameters changed')
        if state['state'] not in ('offered','committed'):raise ValueError('Previous relay operation needs recovery')
        return public(token,state)
    node=load_node(required=True)
    if entry==node['node']:raise ValueError('Another entry node is required')
    ipv6=request['ipv6']
    if ipv6 is not None and ipv6 not in ipv6_addresses():raise ValueError('Selected IPv6 does not belong to this node')
    original=CONFIG.read_bytes();config=json.loads(original)
    updated,offer=model.allocate(config,connections.load_catalog(CONFIG.parent),node,request['source'],token)
    offer['ipv6']=ipv6
    state={'state':'preparing','entry':entry,'source':request['source'],'ipv6':ipv6,'deadline':time.time()+600,'offer':offer}
    return activate(token,state,updated,original)


def activate(token,state,updated,original):
    path(token).mkdir(mode=0o700)
    save(token,state)
    try:
        result=apply(updated,original)
        if time.time()>=state['deadline']:raise ValueError('Relay lease expired during activation')
        state.update(state='offered',transaction=result.get('transaction'));save(token,state)
    except BaseException:
        # A failed transaction can itself need recovery. Keep the durable lease
        # so the persistent dispatcher retries withdrawal after that recovery.
        try:withdraw(token)
        except Exception:pass
        raise
    return public(token,state)


def verify(state):
    offer=state['offer'];config=json.loads(CONFIG.read_bytes())
    matches=[(i['tag'],c) for i in config['inbounds'] for c in i.get('settings',{}).get('clients',[]) if c.get('id')==offer['client']['id'] or c.get('email')==offer['client']['email']]
    if matches!=[(offer['inbound'],offer['client'])]:raise ValueError('Dedicated relay identity is missing or changed')
    if state.get('domain_relay'):
        mode=state.get('domain_mode','ru')
        row=model.domain_rule(offer['operation'],mode)
        owned=[r for r in config['routing']['rules'] if offer['client']['email'] in r.get('user',[])]
        if owned!=([row] if row else []):raise ValueError('Маршрут канала изменился')
        if mode in model.REGION_GROUPS:model.region_group(config,key=model.REGION_GROUPS[mode])
    if state.get('forward'):
        from warp_chain_model import owned
        if owned(config,offer['operation'])!=state['forward']['owned']:raise ValueError('Политика ступени отсутствует или изменена')
    tx.run(['systemctl','is-active','--quiet','dkbox-xray'])


def clone_source(value):
    import uuid
    old=str(uuid.UUID(value))
    config=json.loads(CONFIG.read_bytes());catalog=connections.load_catalog(CONFIG.parent);node=load_node(required=True)
    matches=[(i,c) for i in config['inbounds'] if i.get('protocol')=='vless' for c in i.get('settings',{}).get('clients',[]) if c.get('id')==old]
    if len(matches)!=1:raise ValueError('Прежний межсерверный доступ не найден однозначно')
    inbound,client=matches[0]
    if client.get('email') and any(client['email'] in r.get('user',[]) for r in config['routing']['rules']):
        raise ValueError('Прежний выход имеет отдельные ограничения; автоматическое копирование запрещено')
    ids={c['id'] for c in inbound['settings']['clients'] if c.get('flow','')==client.get('flow','')}
    sources=[s['id'] for s in connections.sources(config,catalog,node) if catalog[s['id']]['uuid'] in ids]
    if len(sources)!=1:raise ValueError('Транспорт прежнего выхода не определён однозначно')
    return {'ok':True,'source':sources[0],'previous_client':client,'inbound':inbound['tag']}


def clone(request):
    import uuid
    old=str(uuid.UUID(request['uuid']));token=model.operation(request['operation'])
    if path(token).exists():
        state=read(token)
        if state.get('offer',{}).get('previous_uuid')!=old:raise ValueError('Параметры выделенного доступа изменились')
        verify(state);return public(token,state)
    match=clone_source(old);client=match['previous_client'];sources=[match['source']]
    result=prepare({'action':'prepare','operation':token,'entry':request['entry'],'source':sources[0],'ipv6':None})
    state=read(token);state['offer'].update(previous_uuid=old,previous_client=client);save(token,state)
    return result


def prune_created_slot(config, forward):
    # Only remove a new shared listener if that exactly recreates the pre-stage
    # configuration. Any concurrent edit keeps the shared listener intact.
    if not forward.get('baseline'):
        return config
    import warp_profiles
    slot=warp_profiles.outbound(forward['choice']['family'])
    if config['outbounds'].count(slot)!=1:
        return config
    candidate=dict(config,outbounds=[o for o in config['outbounds'] if o!=slot])
    if tx.digest(json.dumps(candidate,sort_keys=True).encode())==forward['baseline']:
        return candidate
    return config


def withdraw(token):
    if not path(token).exists():
        # A cancellation tombstone prevents delayed prepare from resurrecting
        # a lease whose delivery was originally uncertain.
        path(token).mkdir(mode=0o700);state={'state':'withdrawn'};save(token,state);return public(token,state)
    state=reconcile_forward(token,read(token))
    if state['state']=='withdrawn':return public(token,state)
    original=CONFIG.read_bytes();config=json.loads(original)
    if state.get('forward'):
        from warp_chain_model import owned,detach
        if state.get('youtube_region')=='RU':
            import warp_local_reserve
            family=warp_local_reserve.selected(config,token)
            if family:
                config=warp_local_reserve.build(config,token,state['offer']['client'],False,family,guarded=True)
        actual=owned(config,token)
        if actual!=state['forward']['owned']:
            if actual!={'rules':[],'outbounds':[]} or state['forward']['state']!='applying':raise ValueError('Политика ступени изменена вне управления')
        else:
            import warp_region
            config=warp_region.change(config,'stage-'+token,'auto',stage=True)
            config=detach(config,token,state['forward']['owned'])
            config=prune_created_slot(config,state['forward'])
    if state.get('domain_relay'):
        rules=config['routing']['rules']
        mode=state.get('domain_mode','ru')
        row=model.domain_rule(token,mode)
        if row and row in rules:
            if mode=='warp' and state.get('added_slot')==tx.digest(json.dumps(config,sort_keys=True).encode()):
                import warp_slot_model
                config['outbounds'].remove(warp_slot_model.outbound('auto'))
            rules.remove(row)
            if mode in model.REGION_GROUPS:model.region_group(config,key=model.REGION_GROUPS[mode])
        elif row and any(r.get('ruleTag')==row['ruleTag'] for r in rules):
            raise ValueError('Маршрут канала изменён')
    updated=model.withdraw(config,state['offer'])
    state['state']='withdrawing';save(token,state)
    apply(updated,original)
    if model.withdraw(json.loads(CONFIG.read_bytes()),state['offer'])!=json.loads(CONFIG.read_bytes()):raise RuntimeError('Relay withdrawal not confirmed')
    state['state']='withdrawn';save(token,state);return public(token,state)


def wait_video_start(cfg,group):
    import warp_reserve as reserve,warp_reserve_health as health
    until=time.monotonic()+60
    while time.monotonic()<until:
        tag=reserve.selected_tag(health.api(cfg),group)
        if tag and tag!=group+'-closed':
            return
        time.sleep(1)
    raise ValueError('Таймер ещё не подтвердил запасной WARP для YouTube')


def verify_video_stage(cfg,profile):
    # The checked YouTube route may be a live spare on an IPv4-only host.
    # Check the effective override, never just the configured native family.
    import warp_region,warp_region_pool as pool,warp_reserve as reserve,warp_reserve_health as health
    group=warp_region.prefix(profile)+'youtube-RU-reserve'
    selected=lambda:reserve.selected_tag(health.api(cfg),group)
    tag=selected()
    if not tag or tag==group+'-closed':
        raise ValueError('Выход YouTube ещё не подтверждён')
    if tag in (group+'-primary',group+'-fallback'):
        out,=[o for o in cfg['outbounds'] if o['tag']==tag]
        port=health.local_port(out)
        if port not in (19640,19660):raise ValueError('Неизвестный выход YouTube')
        result=pool.measured(port)
    else:
        info=json.loads(health.STATE.read_bytes())['groups'][group]
        ports=[p for p,o in pool.active_extras(cfg,group,info).items() if o['tag']==tag]
        if len(ports)!=1 or not pool.status(cfg,profile).get('extra') or ports[0] not in pool.discover():
            raise ValueError('Запасной выход YouTube не подтверждён')
        result=pool.probe(ports[0])
    if not result.get('ok') or not result.get('comments_api') or selected()!=tag:
        raise ValueError('Выход YouTube изменился или не прошёл проверку комментариев')


def configure(request):
    import warp_chain_model as forward
    import warp_stage_policy
    token=model.operation(request['operation']);state=read(token)
    if state['state']!='offered' or state['deadline']<=time.time():raise ValueError('Ступень уже принята или срок подготовки истёк')
    selected=forward.choice(request['choice'])
    fingerprint=tx.digest(json.dumps(request,sort_keys=True).encode())
    if state.get('forward'):
        if state['forward']['request_hash']!=fingerprint:raise ValueError('Параметры ступени изменились')
        verify(state);state['forward']['state']='ready';save(token,state);return public(token,state)
    # Scheme 7 must use a verified extra before the first end-to-end probe,
    # including when the ordinary exit is currently rejected by YouTube.
    regional=(request.get('youtube_region')=='RU' and request['next'] is None
              and selected['traffic']=='youtube' and selected['family'] in ('ipv4-only','ipv6-only'))
    early=False
    single=False
    if regional:
        import warp_reserve_health,warp_slots
        other='ipv6-only' if selected['family']=='ipv4-only' else 'ipv4-only'
        single=not warp_slots.status(other).get('installed')
        early=not single and warp_reserve_health.regional_inventory().get('regional_extra_ready')
    if not early and not single:
        forward.require_healthy(selected)
    original=CONFIG.read_bytes()
    via=request.get('via_warp','off')
    candidate,receipt=warp_stage_policy.prepare(json.loads(original),{},'',token,selected,request['next'],request['family'],state['offer'],via_warp=via)
    if early:
        import warp_local_reserve
        tx.run(['systemctl','is-active','--quiet','dkbox2-warp-reserve-health.timer'])
        candidate=warp_local_reserve.build(candidate,token,state['offer']['client'],True,other,guarded=True)
        group=next(r for r in warp_reserve_health.groups(candidate)
                   if r['tag']==warp_local_reserve.reserve.marker('stage-'+token))
        if not group.get('initial'):
            forward.require_healthy(selected)
    if single:
        # Keep scheme 7 regional on IPv4-only and IPv6-only VPSs. No
        # fictitious second transport, and no new registration in preview.
        status=warp_slots.status(selected['family'])
        if not status.get('installed') or not status.get('active') or not warp_slots.probe(selected['family']):
            raise ValueError('Выбранный туннель WARP недоступен')
        import warp_region
        candidate=warp_region.prepare(candidate,'stage-'+token,'youtube-RU',stage=True)
    if 'region' in request:
        import warp_region
        candidate=warp_region.prepare(candidate,'stage-'+token,request['region'],stage=True)
    if request['next'] is not None:forward.require_link({'offer':request['next'],'family':request['family'],'via_warp':via})
    state['forward']={'state':'applying','request_hash':fingerprint,'choice':selected,'via_warp':via,'owned':forward.owned(candidate,token)}
    if request.get('youtube_region')=='RU':
        state['youtube_region']='RU'
        state['forward']['baseline']=tx.digest(json.dumps(json.loads(original),sort_keys=True).encode())
    save(token,state)
    apply(candidate,original)
    verify(state)
    if single:
        # The reserved route starts closed. Do not test a different listener
        # while the observer is still attaching an approved spare.
        rows=warp_reserve_health.groups(candidate)
        key=warp_region.prefix('stage-'+token)+'youtube-RU-reserve'
        if any(r['tag']==key and r.get('closed_start') for r in rows):
            wait_video_start(candidate,key)
    state['forward']['state']='ready';save(token,state)
    return public(token,state)


def reconcile_forward(token,state):
    import warp_chain_model as forward
    pending=state.get('forward_pending')
    if not pending:return state
    if tx.pending():raise ValueError('Сначала завершите восстановление конфигурации ноды')
    actual=forward.owned(json.loads(CONFIG.read_bytes()),token)
    if actual==pending['after']['owned']:state['forward']=pending['after']
    elif actual!=pending['before']['owned']:raise ValueError('Политика ступени изменена во время операции')
    state.pop('forward_pending');save(token,state);return state


def warp_action(request):
    import tempfile
    import warp_chain_model as forward
    import warp_stage_policy
    token=model.operation(request['operation']);state=reconcile_forward(token,read(token))
    if state['state']!='committed' or not state.get('forward'):raise ValueError('Нужна принятая серверная ступень этого каскада')
    verify(state)
    if request['action']=='warp-status':
        import warp_reserve
        config=json.loads(CONFIG.read_bytes());profile='stage-'+token
        choice=state['forward']['choice']
        import warp_region
        import warp_region_pool
        return {'ok':True,'region_observed':warp_region_pool.status(config,profile),'region':warp_region.current(config,profile),'region_default':state.get('youtube_region'),'choice':choice,'reserve':warp_reserve.enabled(config,profile),
                'channel':warp_reserve.channel_status(config,profile,choice,state['forward'].get('via_warp'))}
    if __import__('warp_reserve').enabled(json.loads(CONFIG.read_bytes()),'stage-'+token):raise ValueError('Сначала отключите резерв ступени')
    selected=forward.choice(request['choice']);original=CONFIG.read_bytes();config=json.loads(original)
    expected=tx.digest(original)
    if request['action']=='warp-set' and request['expected']!=expected:raise ValueError('Конфигурация ступени изменилась; повторите предпросмотр')
    forward.require_healthy(selected)
    candidate=warp_stage_policy.update_choice(config,token,state['forward']['choice'],selected)
    with tempfile.TemporaryDirectory(prefix='dkbox-stage-plan-') as name:
        path=Path(name)/'candidate.json';tx.atomic(path,json.dumps(candidate).encode());tx.validate('xray',path)
    if request['action']=='warp-plan':return {'ok':True,'expected':expected,'choice':selected,'changed':candidate!=config}
    if candidate==config:return {'ok':True,'applied':True,'changed':False}
    updated={**state['forward'],'choice':selected,'owned':forward.owned(candidate,token)}
    state['forward_pending']={'before':state['forward'],'after':updated};save(token,state)
    try:
        result=apply(candidate,original)
        forward.require_healthy(selected)
    except BaseException:
        # A failed second health check restores only our exact candidate.
        now=CONFIG.read_bytes()
        if json.loads(now)==candidate:apply(config,now)
        reconcile_forward(token,read(token))
        raise
    reconcile_forward(token,read(token))
    return {'ok':True,'applied':True,'transaction':result}


def reserve_action(request):
    import warp_reserve
    token=model.operation(request['operation']);state=reconcile_forward(token,read(token))
    if state['state']!='committed' or not state.get('forward'):raise ValueError('Нужна принятая серверная ступень')
    verify(state);raw=CONFIG.read_bytes();config=json.loads(raw)
    if request['enabled']:tx.run(['systemctl','is-active','--quiet','dkbox2-warp-reserve-health.timer'])
    candidate=warp_reserve.stage_build(config,token,state['offer']['client'],request['enabled'])
    expected=tx.digest(raw)
    if request['action']=='reserve-plan':return {'ok':True,'expected':expected,'changed':candidate!=config}
    if request['expected']!=expected:raise ValueError('Повторите предпросмотр')
    return {'ok':True,'transaction':apply(candidate,raw)}


def local_reserve_action(request):
    import warp_local_reserve,warp_chain_model
    token=model.operation(request['operation']);state=reconcile_forward(token,read(token))
    if state['state']!='committed' or not state.get('forward'):raise ValueError('Нужна принятая ступень')
    verify(state);raw=CONFIG.read_bytes();config=json.loads(raw)
    guarded=(state.get('youtube_region')=='RU' and state['forward']['choice']['traffic']=='youtube'
             and {request['family'],state['forward']['choice']['family']}=={'ipv4-only','ipv6-only'})
    if request['enabled']:
        if 'api' not in config:
            import socket
            with socket.socket() as sock:sock.bind(('127.0.0.1',10095))
        tx.run(['systemctl','is-active','--quiet','dkbox2-warp-reserve-health.timer'])
        warp_chain_model.require_healthy(state['forward']['choice'])
        if guarded:
            import warp_slots
            if not warp_slots.status(request['family']).get('installed'):raise ValueError('Второй выход WARP не установлен')
        else:warp_chain_model.require_healthy({'traffic':'youtube','family':request['family']})
    candidate=warp_local_reserve.build(config,token,state['offer']['client'],request['enabled'],request['family'],guarded=guarded)
    expected=tx.digest(raw)
    if request['action']=='local-reserve-plan':
        import tempfile
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/'candidate.json';path.write_text(json.dumps(candidate));tx.validate('xray',path)
        return {'ok':True,'expected':expected,'changed':candidate!=config}
    if request['expected']!=expected:raise ValueError('Повторите предпросмотр резерва')
    return {'ok':True,'transaction':apply(candidate,raw)}

def reserved_warp_action(request):
    import tempfile, socket
    import warp_local_reserve, warp_chain_model as forward
    token=model.operation(request['operation']);state=reconcile_forward(token,read(token))
    if state['state']!='committed' or not state.get('forward'):raise ValueError('Нужна принятая серверная ступень')
    verify(state);raw=CONFIG.read_bytes();config=json.loads(raw);expected=tx.digest(raw)
    selected=forward.choice(request['choice']);family=request['family']
    if selected['traffic'] not in ('youtube','all') or family not in ('ipv4-only','ipv6-only','auto'):raise ValueError('Выберите WARP и отдельный резерв')
    if request['action']=='warp-reserved-set' and request['expected']!=expected:raise ValueError('Повторите предпросмотр')
    tx.run(['systemctl','is-active','--quiet','dkbox2-warp-reserve-health.timer'])
    if 'api' not in config:
        with socket.socket() as sock:sock.bind(('127.0.0.1',10095))
    backup={'traffic':selected['traffic'],'family':family}
    forward.require_healthy(selected);forward.require_healthy(backup)
    candidate=warp_local_reserve.transition(config,token,state['offer']['client'],state['forward']['choice'],selected,family)
    with tempfile.TemporaryDirectory(prefix='dkbox-reserved-plan-') as name:
        path=Path(name)/'candidate.json';tx.atomic(path,json.dumps(candidate).encode());tx.validate('xray',path)
    if request['action']=='warp-reserved-plan':return {'ok':True,'expected':expected,'changed':candidate!=config,'choice':selected,'family':family}
    if candidate==config:return {'ok':True,'applied':True,'changed':False}
    state['forward_pending']={'before':state['forward'],'after':{**state['forward'],'choice':selected,'owned':forward.owned(candidate,token)}};save(token,state)
    try:
        result=apply(candidate,raw)
        forward.require_healthy(selected);forward.require_healthy(backup)
    except BaseException:
        now=CONFIG.read_bytes()
        if json.loads(now)==candidate:apply(config,now)
        reconcile_forward(token,read(token))
        raise
    reconcile_forward(token,read(token))
    return {'ok':True,'applied':True,'transaction':result}

def handle(request):
    if not isinstance(request,dict):raise ValueError('Object required')
    action=request.get('action')
    expected={'inventory':{'action'},'prepare':{'action','operation','entry','source','ipv6'},'configure':{'action','operation','choice','next','family'},'offer':{'action','operation'},'accept':{'action','operation'},'status':{'action','operation'},'withdraw':{'action','operation'}}
    expected.update({'warp-status':{'action','operation'},'warp-plan':{'action','operation','choice'},'warp-set':{'action','operation','choice','expected'}})
    expected['region-plan']={'action','operation','region'}
    expected['region-set']={'action','operation','region','expected'}
    if action=='configure' and 'region' in request:
        import warp_region
        warp_region.validate(request['region'])
        if request['next'] is not None or 'youtube_region' in request:raise ValueError('Нужна конечная ступень')
        expected[action].add('region')
    expected['warp-check']={'action','operation'}
    expected['reserve-plan']={'action','operation','enabled'}
    expected['reserve-set']={'action','operation','enabled','expected'}
    expected['local-reserve-plan']={'action','operation','enabled','family'}
    expected['local-reserve-set']={'action','operation','enabled','family','expected'}
    expected['warp-reserved-plan']={'action','operation','choice','family'}
    expected['warp-reserved-set']={'action','operation','choice','family','expected'}
    expected['clone']={'action','operation','entry','uuid'}
    expected['domain-plan']={'action','entry','operation'}
    if 'standby' in request:
        if request['standby'] is not True or request.get('mode') not in ('ru','video6'):raise ValueError('Invalid standby')
        expected['domain-plan'].add('standby')
    if 'mode' in request:expected['domain-plan'].add('mode')
    if 'youtube' in request:expected['domain-plan'].add('youtube')
    expected['domain-prepare']=expected['domain-plan']|{'expected'}
    expected['clone-plan']={'action','uuid'}
    if action=='configure' and 'youtube_region' in request:
        if request['youtube_region']!='RU' or request['next'] is not None or request['choice'].get('traffic')!='youtube':
            raise ValueError('Регион доступен только на выходе YouTube')
        expected[action]=expected[action]|{'youtube_region'}
    if action=='configure' and 'via_warp' in request:expected[action]=expected[action]|{'via_warp'}
    if action not in expected or set(request)!=expected[action]:raise ValueError('Unsupported relay request')
    with locked():
        if action=='inventory':return inventory()
        if action=='clone-plan':return clone_source(request['uuid'])
        token=model.operation(request['operation'])
        if action in ('domain-plan','domain-prepare'):return domain_prepare(request)
        if action not in ('status','withdraw','accept','offer') and path(token).exists() and read(token).get('domain_relay'):
            raise ValueError('Этот канал выделен для доменных правил')
        if action=='prepare':return prepare(request)
        if action=='clone':return clone(request)
        if action=='configure':return configure(request)
        if action in ('region-plan','region-set'):
            import warp_region,tempfile
            state=reconcile_forward(token,read(token))
            if state['state']!='committed' or not state.get('forward'):raise ValueError('Нужна принятая ступень')
            verify(state)
            raw=CONFIG.read_bytes();config=json.loads(raw)
            value=warp_region.validate(request['region'])
            expected=tx.digest(raw+token.encode()+value.encode())
            if action=='region-set' and request['expected']!=expected:raise ValueError('Повторите предпросмотр региона')
            candidate=warp_region.prepare(config,'stage-'+token,value,stage=True)
            if action=='region-plan':
                with tempfile.TemporaryDirectory() as name:
                    candidate_file=Path(name)/'candidate.json';candidate_file.write_text(json.dumps(candidate));tx.validate('xray',candidate_file)
                return dict(ok=True,changed=config!=candidate,expected=expected)
            if config==candidate:return dict(ok=True,changed=False)
            return dict(ok=True,transaction=apply(candidate,raw))
        if action=='warp-check':
            import warp_chain_model
            status=warp_action({'action':'warp-status','operation':token})
            if status.get('region_default')=='RU' and status.get('region')=='youtube-RU':
                verify_video_stage(json.loads(CONFIG.read_bytes()),'stage-'+token)
                return {'ok':True}
            if status.get('region_default')=='RU' and status.get('reserve'):
                import warp_region_pool as pool,warp_reserve as reserve,warp_reserve_health as health
                cfg=json.loads(CONFIG.read_bytes())
                group=reserve.marker('stage-'+token)
                tag=reserve.selected_tag(health.api(cfg),group)
                if tag:
                    for port,out in pool.attached(cfg,group).items():
                        if out['tag']==tag:
                            if port not in pool.discover() or not pool.probe(port).get('ok'):
                                raise ValueError('Выбранный выход YouTube не прошёл проверку')
                            return {'ok':True}
            warp_chain_model.require_healthy(status['choice'])
            return {'ok':True}
        if action in ('reserve-plan','reserve-set'):return reserve_action(request)
        if action in ('local-reserve-plan','local-reserve-set'):return local_reserve_action(request)
        if action in ('warp-reserved-plan','warp-reserved-set'):return reserved_warp_action(request)
        if action in ('warp-status','warp-plan','warp-set'):return warp_action(request)
        if action=='withdraw':return withdraw(token)
        state=read(token)
        if action=='status':return public(token,state)
        if state['state'] not in ('offered','committed') or (state['state']!='committed' and state['deadline']<=time.time()):raise ValueError('Relay lease is not available')
        verify(state)
        if action=='offer':return {'ok':True,'offer':state['offer'],'deadline':state['deadline']}
        if state['state']!='committed' and state['deadline']<=time.time():raise ValueError('Relay lease expired during verification')
        state['state']='committed';save(token,state);return public(token,state)


def recover_due():
    results=[]
    with locked():
        for receipt in sorted(BASE.glob('*/state.json')):
            state=json.loads(receipt.read_text())
            if state['state'] in ('committed','withdrawn'):continue
            if state['state']!='withdrawing' and state['deadline']>time.time():continue
            try:results.append(withdraw(receipt.parent.name))
            except Exception:results.append({'operation':receipt.parent.name,'state':'recovery_needed'})
    return results


if __name__=='__main__':
    import sys
    if os.geteuid()!=0:raise SystemExit('Root private channel required')
    try:
        if sys.argv[1:]==['recover-due']:result=recover_due()
        elif sys.argv[1:]:raise ValueError('Unsupported arguments')
        else:
            raw=sys.stdin.buffer.read(4097)
            if len(raw)>4096:raise ValueError('Request too large')
            result=handle(json.loads(raw))
        print(json.dumps(result))
    except Exception:
        # Never echo profiles/UUIDs in the public management journal.
        # Keep a bounded root-only diagnostic instead of losing the cause.
        import traceback
        try:
            BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
            tx.atomic(BASE/'last-error.private.log',traceback.format_exc()[-16384:].encode())
        except OSError:pass
        print(json.dumps({'ok':False,'error':'Relay operation refused; inspect private receipt and configuration recovery'}));raise SystemExit(1)
