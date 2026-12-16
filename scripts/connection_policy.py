"""Compose new local credentials on existing transports and relay routes.

No new listening port, peer key, firewall rule or modification of old credentials.
Only this manager's named profiles may be removed; assigned profiles are refused.
"""
import copy
import ipaddress
import re
import uuid


def identifier(value):
    if not isinstance(value,str) or not re.fullmatch('[a-z][a-z0-9-]{0,40}',value):raise ValueError('Invalid connection ID')
    return value


def profile_id(value):return 'cascade-managed-'+identifier(value)+'-client'


def load_catalog(path):
    import json
    return {p.stem:json.loads(p.read_text()) for p in sorted(path.glob('*client.json'))}


def source_label(source,node):
    meta={'entry':node['node'],'kind':'direct','label':'','id':source.get('transport','raw')}
    return managed_title({**source,'managed_route':meta})


def managed_title(c):
    from node_identity import label
    m=c['managed_route'];countries=dict(m.get('node_countries',{}))
    if c.get('country_code'):countries[m['entry']]=c['country_code']
    entry=label(m['entry'],countries)
    route=entry+' → '+m['label'] if m['kind']=='cascade' else entry+' • ПРЯМОЙ'
    transport={'raw':'RAW REALITY Vision','xhttp':'XHTTP TLS','xhttp-reality':'XHTTP REALITY','ws':'WS TLS','grpc':'gRPC TLS'}.get(c.get('transport','raw'),c.get('transport','raw'))
    if c.get('encryption','none')!='none':transport+=' ML-KEM'
    if m.get('relay'):
        relay=m['relay'];peer=relay['exit'];family={'v4':'IPv4','v6':'IPv6','auto':'AUTO IPv6→IPv4'}[relay['family']]
        route=entry+' → '+label(peer,countries)
        transport+=' → '+relay.get('transport_label','межсерверный транспорт')+' • '+family
    if m.get('chain'):
        chain=m['chain']
        route=' → '.join(label(node,countries) for node in chain['nodes'])
        if not m.get('relay'):
            transport+=' • '+', '.join({'v4':'IPv4','v6':'IPv6','auto':'AUTO IPv6→IPv4'}[hop['family']] for hop in chain['hops'])
    return ('🧪 ' if c.get('experimental') else '')+route+' • '+transport+' • '+m['id']


def extend_subscription(source):
    """Install just the managed-profile branches; preserve all existing formats."""
    import ast
    tree=ast.parse(source)
    names={n.name for n in tree.body if isinstance(n,ast.FunctionDef)}
    if 'profile_order' not in names:return extend_legacy_subscription(source)
    for name in ('profile_title','profile_order'):
        definitions=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name]
        if len(definitions)!=1 or [a.arg for a in definitions[0].args.args]!=['c']:raise ValueError('Unsupported subscription renderer; migration required')
    for name,body in (
        ('profile_title',"        from connection_policy import managed_title\n        return managed_title(c)\n"),
        ('profile_order',"        m=c['managed_route']\n        return (m['kind']=='cascade',9,9,0,m['entry'],m['id'])\n")):
        marker='# dkbox-managed-connections-'+name
        if marker in source:continue
        anchor='def '+name+'(c):\n'
        if source.count(anchor)!=1:raise ValueError('Unsupported subscription renderer formatting')
        source=source.replace(anchor,anchor+'    '+marker+"\n    if c.get('managed_route'):\n"+body,1)
    compile(source,'subscription.py','exec');return source


def extend_legacy_subscription(source):
    """Append managed profiles to a known legacy handler, preserving its codec.

    Only new credentials use connection_codec. Existing VLESS/JSON responses,
    headers, paths and UA selection keep the original functions and behavior.
    """
    import ast
    marker='# dkbox-managed-legacy-subscription-v1'
    if marker in source:return source
    tree=ast.parse(source)
    names={n.name for n in tree.body if isinstance(n,ast.FunctionDef)}
    if not {'vless','full_config','headers','main'}<=names:raise ValueError('Unsupported legacy subscription service')
    main=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='main')
    handlers=[n for n in main.body if isinstance(n,ast.ClassDef) and n.name=='Handler']
    if len(handlers)!=1:raise ValueError('Unsupported legacy subscription handler')
    handler=handlers[0];serve=next((n for n in handler.body if isinstance(n,ast.FunctionDef) and n.name=='serve'),None)
    if serve is None:raise ValueError('Missing legacy serve method')
    assignments=[n for n in ast.walk(serve) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='body' for t in n.targets)]
    rendered=[n for n in assignments if isinstance(n.value,ast.IfExp) and isinstance(n.value.test,ast.Name) and n.value.test.id=='full']
    if len(rendered)!=1:raise ValueError('Unsupported legacy response expression')
    calls={n.func.id for n in ast.walk(rendered[0].value) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)}
    if not {'vless','full_config'}<=calls:raise ValueError('Unexpected legacy renderer')
    has_clients=any(isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='clients' for t in n.targets) for n in main.body)
    injected=ast.parse(('' if has_clients else 'clients=[c]\n')+"clients=clients+[json.loads(p.read_text()) for p in sorted(creds.glob('cascade-managed-*-client.json')) if json.loads(p.read_text()).get('managed_route')]\n").body
    index=main.body.index(handler);main.body[index:index]=injected
    rendered[0].value=ast.parse("json.dumps([full_config(item) for item in clients],ensure_ascii=False).encode() if full else ('\\n'.join(vless(item) for item in clients)+'\\n').encode()",mode='eval').body
    wrappers=ast.parse('''
_dkbox_original_vless=vless
_dkbox_original_full_config=full_config
def vless(c):
    if c.get('managed_route'):
        from connection_codec import vless as render
        return render(c)
    return _dkbox_original_vless(c)
def full_config(c):
    if c.get('managed_route'):
        from connection_codec import full_config as render
        return render(c)
    return _dkbox_original_full_config(c)
''').body
    # Wrappers must exist before the __main__ call, and after the old codecs.
    position=tree.body.index(main);tree.body[position:position]=wrappers
    result=marker+'\n'+ast.unparse(ast.fix_missing_locations(tree))+'\n'
    compile(result,'subscription.py','exec');return result


def sources(config,catalog,node):
    result=[];seen=set()
    for key,source in catalog.items():
        if source.get('address')!=node['address'] or source.get('cascade') or source.get('managed_route'):continue
        matches=[i for i in config['inbounds'] for c in i.get('settings',{}).get('clients',[]) if c.get('id')==source.get('uuid')]
        if len(matches)==1 and matches[0].get('protocol')=='vless' and source['uuid'] not in seen:
            seen.add(source['uuid'])
            result.append({'id':key,'inbound':matches[0]['tag'],'transport':source.get('transport','raw'),'mlkem':source.get('encryption','none')!='none'})
    return result


def destinations(config):
    rows=[{'id':'direct','kind':'direct','label':'Прямой: стандартные правила этой ноды'}]
    known={o['tag']:o for o in config.get('outbounds',[])}
    if known.get('direct',{}).get('protocol')!='freedom':rows=[]
    for tag,out in known.items():
        peers=out.get('settings',{}).get('vnext',[])
        if out.get('protocol')!='vless' or len(peers)!=1:continue
        try:family='IPv'+str(ipaddress.ip_address(peers[0]['address']).version)
        except ValueError:continue
        rows.append({'id':'out:'+tag,'kind':'cascade','label':tag+' · '+family,'target':tag,'family':family,'peer':peers[0]['address']})
    for balancer in config.get('routing',{}).get('balancers',[]):
        selectors=balancer.get('selector',[])
        selected=[tag for tag in known if any(tag.startswith(s) for s in selectors)]
        allowed={row['target'] for row in rows if row['id'].startswith('out:')}
        if selected and set(selected)<=allowed and balancer.get('fallbackTag') in allowed:
            rows.append({'id':'bal:'+balancer['tag'],'kind':'cascade','label':balancer['tag']+' · AUTO','target':balancer['tag'],'family':'AUTO'})
    return rows


def create(config,catalog,node,name,source_id,destination,entry_uuid=None):
    russian = node.get('routing_region', 'ru' if node['node']=='ru' else 'foreign') == 'ru'
    identifier(name);key=profile_id(name)
    if key in catalog:raise ValueError('Connection ID already exists')
    if source_id not in {s['id'] for s in sources(config,catalog,node)}:raise ValueError('Choose an existing local direct transport')
    selected=next((d for d in destinations(config) if d['id']==destination),None)
    if not selected:raise ValueError('Choose an existing validated relay or direct route')
    result=copy.deepcopy(config);source=copy.deepcopy(catalog[source_id]);entry_uuid=entry_uuid or str(uuid.uuid4())
    if str(uuid.UUID(entry_uuid))!=entry_uuid:raise ValueError('Invalid credential')
    all_clients=[c for i in result['inbounds'] for c in i.get('settings',{}).get('clients',[])]
    email='managed-'+name+'@dkbox'
    if any(c.get('id')==entry_uuid or c.get('email')==email for c in all_clients):raise ValueError('Credential collision')
    inbound,template=next((i,c) for i in result['inbounds'] for c in i.get('settings',{}).get('clients',[]) if c.get('id')==source['uuid'])
    client=copy.deepcopy(template);client.update(id=entry_uuid,email=email);inbound['settings']['clients'].append(client)
    meta={'id':name,'entry':node['node'],'kind':selected['kind'],'destination':destination,'label':selected['label'],'family':selected.get('family'),'email':email,'source':source_id,'inbound':inbound['tag']}
    from node_identity import known_countries
    countries=known_countries(node)
    if countries:meta['node_countries']=countries
    if selected['kind']=='cascade':
        rules=result['routing']['rules']
        if russian:
            if rules[-1]!={'type':'field','network':'tcp,udp','outboundTag':'block'}:raise ValueError('Russian cascade requires its audited final block')
            position=len(rules)-1
        else:
            # Foreign nodes keep their existing direct/blocked domain and IP
            # policy. Put this user's route after those guards, without a
            # network qualifier that could fall through to the default direct.
            for existing in rules:
                selectors=set(existing)-{'type','outboundTag','balancerTag','ruleTag'}
                if not selectors or selectors=={'network'} and existing['network'] in ('tcp','udp','tcp,udp'):
                    raise ValueError('An unscoped route precedes the managed cascade')
            position=len(rules)
        route={'type':'field','ruleTag':'dkbox-managed-'+name,'user':[email]}
        if russian:route['network']='tcp,udp'
        route['balancerTag' if destination.startswith('bal:') else 'outboundTag']=selected['target']
        if russian:
            from cascade_youtube import inventory,layout
            youtube=inventory(result,'ru')
            if youtube['supported'] and youtube['mode']=='relay':
                # The shared RU YouTube fallback must stay after every
                # cascade selector, including profiles created later.
                position=layout(result)[0]
        rules.insert(position,route);source['cascade']='managed-'+node['node']
    # Direct credentials inherit the node's policy, including RU's final block.
    # Never add a user->direct catch-all that would bypass those restrictions.
    source.update(uuid=entry_uuid,managed_route=meta,experimental=True)
    return result,source


def remove(config,catalog,registry,name,allow_relay=False):
    key=profile_id(name);profile=catalog.get(key);meta=(profile or {}).get('managed_route',{})
    if meta.get('id')!=name or meta.get('email')!='managed-'+name+'@dkbox':raise ValueError('Only manager-owned profiles may be removed')
    if (meta.get('relay') or meta.get('chain')) and not allow_relay:raise ValueError('Use the dedicated relay wizard to withdraw every exit identity too')
    if any(key in u.get('assignments',{}) for u in registry.get('users',[])):raise ValueError('Remove all user assignments before deleting this profile')
    if any(meta['email'] in r.get('user',[]) and str(r.get('outboundTag',r.get('balancerTag',''))).startswith('dkbox-warp-cascade-') for r in config['routing']['rules']):
        raise ValueError('Каскад использует выделенный выход WARP: сначала требуется согласованное снятие управления на обеих нодах')
    result=copy.deepcopy(config);matches=[]
    for inbound in result['inbounds']:
        matches.extend((inbound,c) for c in inbound.get('settings',{}).get('clients',[]) if c.get('id')==profile['uuid'])
    if len(matches)!=1 or matches[0][1].get('email')!=meta['email'] or matches[0][0]['tag']!=meta['inbound']:raise ValueError('Managed credential changed outside this manager')
    expected='dkbox-managed-'+name;rules=result['routing']['rules']
    # A validated per-cascade YouTube exception owns the same identity and
    # must disappear with its route, without touching other overrides.
    youtube_tag='dkbox-youtube-'+expected
    if any(r.get('ruleTag')==youtube_tag for r in rules):
        from cascade_youtube import _parts
        _parts(result)
        rules[:]=[r for r in rules if r.get('ruleTag')!=youtube_tag]
    for rule in rules:
        if meta['email'] in rule.get('user',[]) and (rule.get('ruleTag')!=expected or rule.get('user')!=[meta['email']]):raise ValueError('Credential is referenced by another routing rule')
    matches[0][0]['settings']['clients'].remove(matches[0][1])
    result['routing']['rules']=[r for r in rules if r.get('ruleTag')!=expected]
    return result
