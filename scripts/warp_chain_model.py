"""Server-forward chain entry and exact removal of owned downstream stages."""
import copy
import hashlib
import json

import chain_model
import connection_policy
import relay_model
import warp_profiles
import warp_stage_policy


def choice(value):
    if not isinstance(value,dict) or set(value)!={'traffic','family'}:
        raise ValueError('Выберите трафик и режим WARP ступени')
    if value['traffic'] not in warp_profiles.MODES:raise ValueError('Неизвестный трафик WARP')
    warp_profiles.slots.validate(value['family'])
    return dict(value)


def choices(values,nodes):
    if not isinstance(values,dict) or set(values)!=set(nodes):
        raise ValueError('Нужны настройки каждой ступени каскада')
    return {n:choice(values[n]) for n in nodes}


def require_healthy(value):
    value=choice(value)
    if value['traffic']=='off':return
    import warp_health,warp_management,warp_slots
    family=value['family']
    if family=='node':
        state=warp_management.status()
        if not state['installed'] or state['service']!='active' or not warp_management.health().get('warp_ok'):
            raise ValueError('Общий WARP этой ступени не прошёл проверку')
    else:
        state=warp_slots.status(family)
        if not state['installed'] or not state.get('active') or not warp_slots.probe(family):
            raise ValueError('Сначала подготовьте и проверьте отдельный WARP-выход этой ступени')
    if not warp_health.youtube(warp_profiles.slots.PORTS[family],api=True)['ok']:
        raise ValueError('YouTube/CDN через WARP этой ступени не отвечает')


def compose(config,catalog,node,name,source,hops,policies):
    nodes=[node['node']]+[h['offer']['exit'] for h in hops]
    policies=choices(policies,nodes)
    for h in hops:
        if not isinstance(h,dict) or set(h)-{'via_warp'}!={'offer','family'}:raise ValueError('Некорректная ступень')
        warp_profiles.slots.link_mode(h.get('via_warp','off'))
    result,profile=chain_model.compose(config,catalog,node,name,source,[{k:v for k,v in h.items() if k!='via_warp'} for h in hops])
    meta=profile['managed_route']['chain']
    tags=[h['tag'] for h in meta['hops']]
    # Keep the existing entry route identity; it now sends the original
    # destination to the first node rather than nesting all later transports.
    first=relay_model.outbound(hops[0]['offer'],chain_model._address(hops[0]['offer'],hops[0]['family']),tags[-1])
    result['outbounds']=[o for o in result['outbounds'] if o['tag'] not in tags]+[first]
    warp_profiles.slots.attach_link(result,first,hops[0].get('via_warp','off'))
    meta.update(mode='server-forward',owned_outbounds=[tags[-1]],outbounds_hash=chain_model._digest([first]),warp=policies)
    for row,h in zip(meta['hops'],hops):row['via_warp']=h.get('via_warp','off')
    selected=policies[node['node']]
    result=warp_profiles.candidate(result,{**catalog,connection_policy.profile_id(name):profile},connection_policy.profile_id(name),selected['traffic'],selected['family'])
    result=entry_youtube(result,{**catalog,connection_policy.profile_id(name):profile},connection_policy.profile_id(name))
    profile['warp_downstream']=any(v['traffic']!='off' for n,v in policies.items() if n!=node['node']) or any(h.get('via_warp','off')!='off' for h in hops)
    profile['warp_enabled']=profile['warp_downstream'] or selected['traffic']!='off'
    return result,profile


def entry_youtube(config,catalog,profile,*,managed_only=True,allow_explicit=False):
    """Keep a server-forward chain's YouTube on its explicit stage path.

    The Russian default is still retained for direct/ordinary profiles.
    Insert only an identity-scoped YouTube exception, after existing guards
    and local WARP policy; never move the catch-all above protections.
    """
    import cascade_youtube as youtube
    source=catalog[profile];meta=source.get('managed_route',{})
    if managed_only and meta.get('chain',{}).get('mode')!='server-forward':
        raise ValueError('Нужен каскад с отдельными серверными ступенями')
    fallback=[r for r in config['routing']['rules'] if set(r)<={'type','ruleTag','domain','outboundTag'} and r.get('domain') and set(r['domain'])<=youtube.DOMAINS and r.get('outboundTag')=='direct']
    if not fallback:return copy.deepcopy(config)
    index,selectors,overrides,_=youtube._parts(config)
    emails=warp_profiles.identities(config,catalog,profile)
    keys=[key for key,(_,r) in selectors.items() if set(r.get('user',[]))==set(emails)]
    if len(keys)!=1:raise ValueError('Нужен отдельный маршрут всех учётных записей каскада')
    key=keys[0]
    if overrides.get(key)=='ru' and not allow_explicit:raise ValueError('Для каскада явно выбран YouTube через RU; сначала измените этот выбор')
    if overrides.get(key)=='relay' or key not in overrides and youtube._mode(index,selectors)=='relay':return copy.deepcopy(config)
    # Validate that the inherited prefix contains no hidden late restriction.
    # Use a copy only; the probe policy is never retained or applied.
    import warp_reserve
    clean=warp_reserve.build(config,catalog,profile,False) if warp_reserve.enabled(config,profile) else config
    warp_profiles.candidate(clean,catalog,profile,'youtube','node')
    overrides=dict(overrides);overrides[key]='relay'
    return youtube._restore_overrides(youtube._strip_overrides(config),overrides)


def entry_youtube_status(config,catalog,profile):
    """Audit the inherited YouTube fallback, not a live network measurement.

    This bounded audit preserves domain/IP guards; it cannot resolve arbitrary
    geosite contents or prove that a current tunnel is reachable.
    """
    import cascade_youtube as youtube
    import time
    result={'source':'Xray routing.rules','checked_at':time.time()}
    try:
        emails=warp_profiles.identities(config,catalog,profile)
        fallbacks=[r for r in config['routing']['rules'] if set(r)<={'type','ruleTag','domain','outboundTag'} and r.get('domain') and set(r['domain'])<=youtube.DOMAINS and r.get('outboundTag')=='direct']
        if not fallbacks:return {**result,'policy':'forward','explicit':False,'repair_required':False}
        index,selectors,overrides,_=youtube._parts(config)
        keys=[key for key,(_,r) in selectors.items() if set(r.get('user',[]))==set(emails)]
        if len(keys)!=1:raise ValueError('Неоднозначный маршрут учётных записей')
        key=keys[0];mode=overrides.get(key,youtube._mode(index,selectors))
        # A repair preview also verifies guard ordering and ownership.
        entry_youtube(config,catalog,profile,managed_only=False,allow_explicit=True)
        # A local WARP rule (including its explicit reserve outbound) terminates
        # routing before the Russian fallback. It must not be reported as a
        # broken TEST 1/3 just because its dormant inherited default is RU.
        rules=config['routing']['rules'];local=warp_profiles.owned(config,profile,emails)
        local_positions=[i for i,r in enumerate(rules) if r.get('ruleTag') in (warp_profiles.tag(profile),warp_profiles.tag(profile)+'-reserve')]
        effective=min(index,selectors[key][0],*[i for i,r in enumerate(rules) if r.get('ruleTag')==youtube.PREFIX+key])
        if local in ('youtube','all') and local_positions and min(local_positions)<effective:
            return {**result,'policy':'local-warp','inherited_policy':'forward' if mode=='relay' else 'entry-direct','explicit':key in overrides,'repair_required':False}
        return {**result,'policy':'forward' if mode=='relay' else 'entry-direct','explicit':key in overrides,
                'repair_required':mode!='relay','reason':'YouTube перехватывается правилом входной ноды' if mode!='relay' else None}
    except ValueError as error:
        return {**result,'policy':'unknown','repair_required':True,'reason':str(error)}


def youtube_request(request,raw,catalog,profile):
    """Bounded entry-only repair, hash/catalog-bound preview and native rollback."""
    import native_transaction as tx
    before=json.loads(raw)
    candidate=entry_youtube(before,catalog,profile,managed_only=False,allow_explicit=True)
    expected=tx.digest(raw+b'\0'+json.dumps(catalog,sort_keys=True,separators=(',',':')).encode())
    if request['action'].endswith('plan'):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory(prefix='dkbox-youtube-plan-') as name:
            path=Path(name)/'candidate.json';tx.atomic(path,json.dumps(candidate).encode());tx.validate('xray',path)
        return {'ok':True,'expected':expected,'changed':candidate!=before,'before':entry_youtube_status(before,catalog,profile),'after':'forward'}
    if request.get('expected')!=expected:raise ValueError('Повторите предпросмотр маршрута YouTube')
    if candidate==before:return {'ok':True,'changed':False}
    return {'ok':True,'changed':True,'transaction':tx.apply('xray',candidate,tx.digest(raw))}


def require_link(hop):
    family=warp_profiles.slots.link_mode(hop.get('via_warp','off'))
    if family=='off':return
    target=relay_model.outbound(hop['offer'],chain_model._address(hop['offer'],hop['family']),'link-check')['settings']['vnext'][0]
    warp_profiles.slots.check_link(family,target['address'],target['port'])


def owned(config,operation):
    marker='dkbox-warp-stage-'+relay_model.operation(operation)
    return {'rules':[copy.deepcopy(r) for r in config['routing']['rules'] if r.get('ruleTag','').startswith(marker+'-')],
            'outbounds':[copy.deepcopy(o) for o in config['outbounds'] if o.get('tag','').startswith(marker+'-')]}


def detach(config,operation,expected):
    """Remove only a lease's server-forward route; shared WARP exits stay."""
    actual=owned(config,operation)
    if actual!=expected:raise ValueError('Правила ступени изменены вне управления')
    tags={o['tag'] for o in actual['outbounds']};rule_tags={r['ruleTag'] for r in actual['rules']}
    for r in config['routing']['rules']:
        if r.get('ruleTag') not in rule_tags and r.get('outboundTag') in tags:
            raise ValueError('Выход ступени используется другим правилом')
    for out in config['outbounds']:
        if out.get('tag') not in tags and (out.get('proxySettings',{}).get('tag') in tags or out.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy') in tags):
            raise ValueError('Выход ступени используется другим подключением')
    selectors=[s for b in config['routing'].get('balancers',[]) for s in b.get('selector',[])]+config.get('observatory',{}).get('subjectSelector',[])
    if any(t.startswith(s) for t in tags for s in selectors) or any(b.get('fallbackTag') in tags for b in config['routing'].get('balancers',[])):
        raise ValueError('Выход ступени используется группой')
    result=copy.deepcopy(config)
    result['routing']['rules']=[r for r in result['routing']['rules'] if r.get('ruleTag') not in rule_tags]
    result['outbounds']=[o for o in result['outbounds'] if o.get('tag') not in tags]
    return result
