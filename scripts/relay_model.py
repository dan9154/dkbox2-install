"""Dedicated inter-node identities and pure cascade composition.

Existing node policies, owner credentials, ports and transports are retained.
Only a newly allocated identity and explicitly named relay objects are owned.
"""
import copy
import ipaddress
import re
import uuid
import connection_policy as connections

PROFILE_FIELDS=('address','sni','transport','flow','public_key','short_id','path','service_name','encryption')


def operation(value):
    if not isinstance(value,str) or not re.fullmatch('[a-f0-9]{32}',value):raise ValueError('Invalid relay operation')
    return value


def allocate(config,catalog,node,source,request,identity=None):
    operation(request)
    if source not in {s['id'] for s in connections.sources(config,catalog,node)}:raise ValueError('Select a local direct transport')
    profile={k:catalog[source][k] for k in PROFILE_FIELDS if k in catalog[source]}
    identity=identity or str(uuid.uuid4())
    if str(uuid.UUID(identity))!=identity:raise ValueError('Invalid relay identity')
    email='relay-'+request+'@dkbox'
    clients=[c for i in config['inbounds'] for c in i.get('settings',{}).get('clients',[])]
    if any(c.get('id')==identity or c.get('email')==email for c in clients):raise ValueError('Relay identity collision')
    result=copy.deepcopy(config)
    inbound,template=next((i,c) for i in result['inbounds'] for c in i.get('settings',{}).get('clients',[]) if c['id']==catalog[source]['uuid'])
    client=copy.deepcopy(template);client.update(id=identity,email=email)
    inbound['settings']['clients'].append(client)
    profile.update(uuid=identity,dial_ipv4=str(ipaddress.IPv4Address(node['ipv4'])))
    return result,{'profile':profile,'client':copy.deepcopy(client),'inbound':inbound['tag'],'exit':node['node'],'operation':request}


def withdraw(config,receipt):
    """Remove exactly the allocated credential, preserving intervening edits."""
    result=copy.deepcopy(config);client=receipt['client'];matches=[]
    for inbound in result['inbounds']:
        for item in inbound.get('settings',{}).get('clients',[]):
            if item.get('id')==client['id'] or item.get('email')==client['email']:matches.append((inbound,item))
    if not matches:return result
    if len(matches)!=1 or matches[0][0]['tag']!=receipt['inbound'] or matches[0][1]!=client:raise ValueError('Relay credential changed externally; manual recovery required')
    if any(client['email'] in rule.get('user',[]) for rule in result.get('routing',{}).get('rules',[])):raise ValueError('Relay identity is referenced by a new rule')
    matches[0][0]['settings']['clients'].remove(matches[0][1]);return result


def outbound(offer,address,tag):
    from connection_codec import full_config
    profile=copy.deepcopy(offer['profile']);profile['dial_ipv4']=str(ipaddress.ip_address(address))
    result=full_config(profile)['outbounds'][0];result['tag']=tag
    if result.get('streamSettings',{}).get('security')=='tls':
        from cascade_batch import trust_internal
        trust_internal(result)
    # Persist a verified address pair inside the owned outbound, not in client links.
    other = offer.get('ipv6') if ipaddress.ip_address(address).version == 4 else offer['profile'].get('dial_ipv4')
    if other:
        peer = ipaddress.ip_address(other)
        if peer.is_global and not peer.is_multicast and peer.version != ipaddress.ip_address(address).version:
            result['dkboxAlternate'] = str(peer)
    return result


def compose(config,catalog,node,name,source,offer,family):
    connections.identifier(name);operation(offer['operation'])
    if offer['exit']==node['node']:raise ValueError('A cascade must use another exit node')
    if family not in ('v4','v6','auto'):raise ValueError('Select IPv4, IPv6 or AUTO')
    ipv4=str(ipaddress.IPv4Address(offer['profile']['dial_ipv4']))
    ipv6=str(ipaddress.IPv6Address(offer['ipv6'])) if offer.get('ipv6') else None
    if family!='v4' and ipv6 is None:raise ValueError('Exit node has no selected IPv6 address')
    base='managed-relay-'+name;result=copy.deepcopy(config)
    tags=[base+'-'+v for v in (('v4','v6') if family=='auto' else (family,))]
    existing={o['tag'] for o in result['outbounds']}
    balancers=result.get('routing',{}).get('balancers',[])
    if set(tags)&existing or any(b['tag']==base for b in balancers):raise ValueError('Relay tag already exists')
    # Xray selectors match prefixes. Reject cross-capture by old selectors or
    # a new selector accidentally matching another pre-existing outbound.
    selectors=[s for b in balancers for s in b.get('selector',[])]+result.get('observatory',{}).get('subjectSelector',[])
    if any(tag.startswith(s) for tag in tags for s in selectors):raise ValueError('Existing selector would capture this relay')
    for tag in tags:result['outbounds'].append(outbound(offer,ipv6 if tag.endswith('-v6') else ipv4,tag))
    if family=='auto':
        if any(tag.startswith(base+'-v6') for tag in existing) or result.get('burstObservatory'):raise ValueError('Incompatible observation configuration')
        from cascade_observation import watch
        watch(result,base+'-v6',base+'-v4')
        result['routing'].setdefault('balancers',[]).append({'tag':base,'selector':[base+'-v6'],'fallbackTag':base+'-v4','strategy':{'type':'leastPing'}})
    destination='bal:'+base if family=='auto' else 'out:'+tags[0]
    result,profile=connections.create(result,catalog,node,name,source,destination)
    profile['managed_route']['label']=offer['exit'].upper()+' · '+{'v4':'IPv4','v6':'IPv6','auto':'AUTO IPv6→IPv4'}[family]
    import hashlib,json
    owned=[o for o in result['outbounds'] if o['tag'] in tags]
    digest=hashlib.sha256(json.dumps(owned,sort_keys=True).encode()).hexdigest()
    profile['managed_route']['relay']={'operation':offer['operation'],'exit':offer['exit'],'family':family,'outbounds':tags,'outbounds_hash':digest,'balancer':base if family=='auto' else None,'observer_created':'observatory' not in config,'balancers_created':'balancers' not in config.get('routing',{})}
    transport={'raw':'RAW REALITY Vision','xhttp':'XHTTP TLS','xhttp-reality':'XHTTP REALITY','ws':'WS TLS','grpc':'gRPC TLS'}[offer['profile'].get('transport','raw')]
    if offer['profile'].get('encryption','none')!='none':transport+=' ML-KEM'
    profile['managed_route']['relay']['transport_label']=transport
    return result,profile


def detach(config,meta):
    """Only after the profile/user references have been removed."""
    import hashlib,json
    result=copy.deepcopy(config);owned=meta['relay'];tags=set(owned['outbounds']);balancer=owned.get('balancer')
    expected='managed-relay-'+connections.identifier(meta['id'])
    if not tags or not tags<={expected+'-v4',expected+'-v6'} or balancer not in (None,expected):raise ValueError('Invalid owned relay metadata')
    objects=[o for o in result['outbounds'] if o['tag'] in tags]
    if hashlib.sha256(json.dumps(objects,sort_keys=True).encode()).hexdigest()!=owned['outbounds_hash']:raise ValueError('Relay outbound changed externally')
    if balancer:
        existing=[b for b in result['routing'].get('balancers',[]) if b['tag']==balancer]
        if existing!=[{'tag':balancer,'selector':[expected+'-v6'],'fallbackTag':expected+'-v4','strategy':{'type':'leastPing'}}]:raise ValueError('Relay balancer changed externally')
    for selector in result.get('observatory',{}).get('subjectSelector',[]):
        if any(tag.startswith(selector) for tag in tags) and selector not in ([expected+'-v6',expected+'-v4'] if balancer else []):raise ValueError('Relay is referenced by another observer selector')
    for rule in result['routing']['rules']:
        if rule.get('outboundTag') in tags or (balancer and rule.get('balancerTag')==balancer):raise ValueError('Relay is still used by a routing rule')
    for out in result['outbounds']:
        if out['tag'] not in tags and (out.get('proxySettings',{}).get('tag') in tags or out.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy') in tags):raise ValueError('Relay is still used by another outbound')
    for b in result['routing'].get('balancers',[]):
        if b['tag']!=balancer and (b.get('fallbackTag') in tags or any(t.startswith(s) for t in tags for s in b.get('selector',[]))):raise ValueError('Relay is still used by a balancer')
    result['outbounds']=[o for o in result['outbounds'] if o['tag'] not in tags]
    if balancer:
        result['routing']['balancers']=[b for b in result['routing']['balancers'] if b['tag']!=balancer]
        if not result['routing']['balancers'] and owned.get('balancers_created'):result['routing'].pop('balancers')
    if result.get('observatory'):
        selectors=result['observatory'].get('subjectSelector',[])
        result['observatory']['subjectSelector']=[s for s in selectors if s not in tags]
        if not result['observatory']['subjectSelector'] and owned.get('observer_created'):result.pop('observatory')
    return result


# Shared by the local rule editor and isolated inbound relays.
import json
import subprocess
import native_transaction as tx
from warp_reserve_health import RULE_REGION,WEB_REGION,WEB_AUTO

DOMAIN_MODES=('ru','web','auto','warp','direct','node')
REGION_GROUPS={'ru':RULE_REGION,'web':WEB_REGION,'auto':WEB_AUTO}


def domain_rule(token,mode='ru'):
    import warp_slot_model
    token=operation(token)
    if mode=='video6':
        from server_routing import video6_marker
        return video6_marker(token)
    if mode not in DOMAIN_MODES:raise ValueError('Неизвестный выход')
    if mode=='node':return None
    rule=dict(type='field',ruleTag='dkbox-domain-relay-'+token,
              user=['relay-'+token+'@dkbox'],network='tcp,udp')
    if mode in REGION_GROUPS:rule['balancerTag']=REGION_GROUPS[mode]
    else:rule['outboundTag']='direct' if mode=='direct' else warp_slot_model.outbound('auto')['tag']
    return rule


def domain_owned(rule):
    m=re.fullmatch('dkbox-domain-relay-([0-9a-f]{32})',rule.get('ruleTag',''))
    return bool(m and any(rule==domain_rule(m[1],mode) for mode in REGION_GROUPS))


def attach_domain(config,offer,mode='ru',*,standby=False):
    import warp_profiles,warp_slot_model,warp_slots
    token=offer['operation']
    row=domain_rule(token,mode)
    if row is None:return
    rules=config['routing']['rules']
    if any(r.get('ruleTag')==row['ruleTag'] for r in rules):raise ValueError('Канал уже существует')
    if mode=='video6':
        from server_routing import compile_routes
        if not standby or not warp_slots.status('ipv6-only').get('installed'):
            raise ValueError('Для отдельного резерва YouTube нужен WARP IPv6')
        if not rules or rules[0].get('inboundTag')!=['server-dns']:
            raise ValueError('Нужно включить обработчик маршрутов IPOnDemand')
        rules.insert(1,row)
        compile_routes(config)
        return
    if mode in REGION_GROUPS and not region_ready(config):
        raise ValueError('На выходной ноде нужен WARP с монитором резерва')
    # Preserve the same guard boundary as a managed cascade.
    scope='stage-'+token
    warp_profiles.candidate(config,{scope:{'uuid':offer['client']['id']}},scope,'all','ipv4-only')
    if mode=='direct':
        if [o.get('protocol') for o in config['outbounds'] if o['tag']=='direct']!=['freedom']:
            raise ValueError('Не подтверждён прямой выход ноды')
    if mode=='warp':
        slot=warp_slot_model.outbound('auto')
        if not warp_slots.probe('auto'):raise ValueError('Нет успешной проверки WARP AUTO')
        found=[o for o in config['outbounds'] if o['tag']==slot['tag']]
        if found and found!=[slot]:raise ValueError('Конфликт выхода WARP AUTO')
        if not found:
            if any(slot['tag'].startswith(s) for b in config['routing'].get('balancers',[]) for s in b['selector']):
                raise ValueError('Выход входит в существующую группу')
            config['outbounds'].append(slot)
    rules.insert(warp_profiles.boundary(rules),row)
    if mode in REGION_GROUPS:
        # A standby is eligible only after the entry has probed the entire path.
        first=(19640 if standby else region_first()) if mode=='ru' else web_first(prefer_ru=mode=='web')
        region_group(config,True,first,key=REGION_GROUPS[mode])


def web_first(*,prefer_ru=True):
    import warp_reserve_health as health
    try:checks=json.loads(health.STATE.read_bytes()).get('api_checks',{})
    except (OSError,ValueError):checks={}
    choices=[]
    for port in (19640,19660):
        sample=health.web_sample(port,checks)
        if sample['ok']:choices.append((prefer_ru and sample.get('region')=='RU',-port))
    if not choices:raise ValueError('Нет успешной проверки WARP по HTTPS')
    return -max(choices)[1]


def region_ready(config):
    import warp_reserve_health as health,warp_slots
    try:
        health.api(config)
        tx.run(['systemctl','is-active','--quiet','dkbox2-warp-reserve-health.timer'])
        return all(warp_slots.status(f).get('installed') for f in ('ipv4-only','ipv6-only'))
    except (OSError,KeyError,ValueError,RuntimeError,TypeError,subprocess.SubprocessError):
        return False


def region_first():
    # A new node can have two installed listeners and no scheduled regional
    # probes yet. Only probe on an explicit preview/apply, never on menu open.
    import warp_reserve_health as health,warp_health,time
    inventory=health.regional_inventory()
    if inventory.get('regional_ready') or inventory.get('regional_extra_ready'):
        return 19660 if inventory.get('regional_preferred')=='ipv6-only' else 19640
    try:samples=json.loads(health.STATE.read_bytes()).get('api_checks',{})
    except (OSError,ValueError):samples={}
    now=time.time()
    choices=[]
    for port in (19640,19660):
        sample=health.local_sample(samples,str(port),now)
        if not warp_health.fresh_api(sample,now):
            try:sample=warp_health.regional_probe(port)
            except (OSError,ValueError,subprocess.SubprocessError):continue
        if sample.get('ok') and warp_health.fresh_api(sample):
            choices.append((sample.get('region')=='RU',-port))
    if not choices:raise ValueError('Нет свежей успешной проверки WARP. Правило не изменено.')
    return -max(choices)[1]


def region_group(config,create=False,first=19640,*,key=RULE_REGION):
    # This one pool belongs only to custom rules. Do not bind a domain to
    # another subscription's selector or change a node-wide WARP default.
    import warp_region,warp_region_pool as pool
    if key not in REGION_GROUPS.values():raise ValueError('Неизвестная группа WARP')
    routing=config['routing']
    groups=routing.get('balancers',[])
    members=[o for o in config['outbounds'] if o['tag'].startswith(key)]
    own=[b for b in groups if b['tag']==key]
    users=[r for r in routing['rules'] if r.get('balancerTag')==key]
    if (any(not r.get('ruleTag','').startswith('dkbox-custom-') and not domain_owned(r) for r in users)
        or any(r.get('outboundTag','').startswith(key) for r in routing['rules'])
        or any(b.get('fallbackTag','').startswith(key) or any(
               key.startswith(s) or s.startswith(key) for s in b.get('selector',[]))
               for b in groups if b['tag']!=key)
        or any(any(str(t).startswith(key) for t in (o.get('proxySettings',{}).get('tag'),
               o.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy'))) for o in config['outbounds'])):
        raise ValueError('Группа WARP используется вне правил. Изменение отменено.')
    if own:
        primary=next((o for o in members if o['tag']==key+'-primary'),{})
        import warp_reserve_health as health
        first=health.local_port(primary)
        if first not in (19640,19660):raise ValueError('Основной выход WARP изменён')
    _,bal,pair=warp_region.parts(key,[],False,first)
    if not own:
        if members or not create or len(users)!=1:raise ValueError('Конфликт регионального выхода WARP')
        config['outbounds'].extend(pair)
        routing.setdefault('balancers',[]).append(bal)
        if key!=WEB_AUTO:pool.attach(config,key)
        if key==RULE_REGION:pool.seed(config,key,'RU')
        return
    extra=list(pool.attached(config,key).values())
    if (len(own)!=1 or len(members)!=len(pair)+len(extra) or any(o not in members for o in pair)
            or (own[0]!=bal and not pool.starting_port(config,own[0]))):
        raise ValueError('Региональная группа изменена вне управления')
    if not users:
        groups.remove(own[0])
        if not groups:routing.pop('balancers')
        for member in members:config['outbounds'].remove(member)
