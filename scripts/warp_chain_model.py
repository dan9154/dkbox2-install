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
    profile['warp_downstream']=any(v['traffic']!='off' for n,v in policies.items() if n!=node['node']) or any(h.get('via_warp','off')!='off' for h in hops)
    profile['warp_enabled']=profile['warp_downstream'] or selected['traffic']!='off'
    return result,profile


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
