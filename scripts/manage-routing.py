#!/usr/bin/env python3
"""Manage explicit custom domain rules; never remove system/cascade rules."""
import argparse, tempfile, subprocess
import copy
import json
from pathlib import Path
import re
import native_transaction as tx

PREFIX='dkbox-custom-'
from warp_reserve_health import RULE_REGION,WEB_REGION,WEB_AUTO


from relay_model import region_ready,region_first,region_group,web_first,DOMAIN_MODES


def ru_policy(rules):
    """Read the actual system rules, independent of node names or country labels."""
    result={}
    for i,r in enumerate(rules):
        if (r.get('ruleTag','').startswith(PREFIX)
                or set(r)-{'type','ruleTag','domain','ip','outboundTag'}
                or r.get('outboundTag') not in ('direct','block')):
            continue
        if set(r.get('domain',[])) & {'geosite:category-ru','domain:ru','domain:xn--p1ai'}:
            result.setdefault('domain',(i,r['outboundTag']))
        if 'geoip:ru' in r.get('ip',[]):
            result.setdefault('ip',(i,r['outboundTag']))
    return result


def targets(config,slots=()):
    import warp_slot_model
    from route_diagnostic import peers,link_label
    nodes=peers()
    result={}
    for out in config['outbounds']:
        tag=out['tag']
        if tag.startswith('dkbox-domain-video6-'):continue
        if tag in ('direct','block'):
            result[tag]=tag
        elif out.get('protocol')=='vless' and re.fullmatch(r'[a-zA-Z0-9._-]{1,100}',tag):
            result[tag]=link_label(out,nodes)
        elif any(out==warp_slot_model.outbound(f) for f in ('auto','ipv4-only','ipv6-only')):
            result[tag]='WARP этой ноды · '+tag.removeprefix('dkbox-warp-slot-').upper()
    known={o['tag'] for o in config['outbounds']}
    for mode in slots:
        tag=warp_slot_model.outbound(mode)['tag']
        if tag not in known:result[tag]='WARP этой ноды · '+mode.upper()
    return result


def ready_slots(*,youtube=False):
    import warp_slots
    modes=[]
    for mode in ('auto','ipv4-only','ipv6-only'):
        try:
            state=warp_slots.status(mode)
            ready=state.get('healthy') if youtube else state.get('transport_healthy',state.get('healthy'))
            if state.get('active') and ready and not state.get('stale'):
                modes.append(mode)
        except (OSError,ValueError,KeyError,IndexError,TypeError):
            continue
    return modes


def profiles(config,*,prepare=False):
    import warp_profiles,subscription
    catalog=warp_profiles.load_catalog(Path('/etc/dkbox-xray'))
    labels={}
    actual={c.get('email') for i in config.get('inbounds',[]) for c in i.get('settings',{}).get('clients',[])}
    for pid,item in catalog.items():
        try:
            emails=warp_profiles.identities(config,catalog,pid)
        except ValueError:
            continue
        if emails[0] in actual or (prepare and warp_profiles.direct(item)):
            labels[pid]=(subscription.profile_title(item),emails)
    return labels


def exception_position(rules,anchor):
    # Only the two adjacent, global foreign guards may be crossed.
    policy=ru_policy(rules)
    pos,action=policy.get('domain',(-1,None))
    if (action!='block' or policy.get('ip')!=(pos+1,'block') or pos<=anchor
            or 'domain:ru' not in rules[pos].get('domain',[])
            or not any(r.get('outboundTag')=='block' and 'geoip:private' in r.get('ip',[])
                       and not set(r)-{'type','ruleTag','ip','outboundTag'} for r in rules[:anchor])):
        raise ValueError('Исключение доступно только на ноде с блокировкой доменов и IP РФ и защитой локальных сетей')
    return pos


def is_exception(row,index,policy):
    pos,dest=policy.get('domain',(-1,None))
    return (row.get('ruleTag','').startswith(PREFIX) and row.get('outboundTag')=='direct'
            and dest=='block' and index<pos and policy.get('ip')==(pos+1,'block'))


def candidate(current,action,identifier,domains=None,target=None,own_zones=None,port='',network='',profile='',*,slots=(),reserve_all=False,regional_exception=None):
    from route_policy import addresses,filters,overlaps
    from route_geo import Contents
    if not re.fullmatch('[a-z][a-z0-9-]{0,40}',identifier):raise ValueError('Invalid rule ID')
    tag=PREFIX+identifier
    result=copy.deepcopy(current);rules=result['routing']['rules']
    found=[i for i,r in enumerate(rules) if r.get('ruleTag')==tag]
    if action in ('edit','remove'):
        if len(found)!=1:raise ValueError('Не найдено однозначное правило')
        original=rules[found[0]]
        regional=original.get('balancerTag') in (RULE_REGION,WEB_REGION,WEB_AUTO) and 'outboundTag' not in original
        if (set(original)-{'type','ruleTag','domain','ip','balancerTag' if regional else 'outboundTag','port','network','user'}
                or original.get('type')!='field' or (not regional and original.get('outboundTag') not in targets(current))
                or ('user' in original and not identifier.startswith('scope-'))):
            raise ValueError('Служебное правило защищено')
        if action=='remove':
            rules.pop(found[0])
            if regional:region_group(result,key=original['balancerTag'])
            return result
        if original.get('user') and not profile:
            raise ValueError('Нельзя расширить область правила при редактировании')
    elif action!='add' or found:raise ValueError('Повтор или неизвестная операция')
    if target in (RULE_REGION,WEB_REGION,WEB_AUTO):
        if not region_ready(current):raise ValueError('Нужны два выхода WARP, локальный API и монитор резерва')
        first=region_first() if target==RULE_REGION else web_first(prefer_ru=target==WEB_REGION)
    elif target not in targets(current,slots):raise ValueError('Выход недоступен')
    if target.startswith('dkbox-warp-slot-') and not any(o['tag']==target for o in result['outbounds']):
        import warp_slot_model
        result['outbounds'].append(warp_slot_model.outbound(warp_slot_model.family_from_tag(target)))
    if reserve_all and (not profile or domains!=[] or target!='direct' or action!='add'):
        raise ValueError('Общее резервирование доступно только внутри одного профиля')
    match={} if reserve_all else addresses(domains,own_zones or [])
    row=dict(type='field',ruleTag=tag,outboundTag=target,**match,**filters(port,network))
    if target in (RULE_REGION,WEB_REGION,WEB_AUTO):row['balancerTag']=row.pop('outboundTag')
    if profile:
        if not identifier.startswith('scope-') or profile not in (options:=profiles(current,prepare=True)):
            raise ValueError('Нет однозначной привязки к профилю')
        row['user']=options[profile][1]
        # Legacy RAW can have no Xray email. Only label the selected local
        # identity in the transaction candidate, never in the menu read path.
        clients=[c for i in result.get('inbounds',[]) if i.get('protocol')=='vless'
                 for c in i.get('settings',{}).get('clients',[])]
        if row['user'][0].startswith('warp-profile-') and not any(c.get('email')==row['user'][0] for c in clients):
            import warp_profiles
            catalog=warp_profiles.load_catalog(Path('/etc/dkbox-xray'))
            if warp_profiles.identities(current,catalog,profile)!=row['user']:
                raise ValueError('Профиль изменился. Откройте список заново')
            matches=[c for c in clients if c['id']==catalog[profile]['uuid']]
            if len(matches)!=1 or matches[0].get('email'):
                raise ValueError('Не удалось подготовить метку этого профиля')
            matches[0]['email']=row['user'][0]
    expected={'domain:'+z for z in (own_zones or [])}
    anchors=[i for i,r in enumerate(rules) if r.get('outboundTag')=='direct' and expected and set(r.get('domain',[]))==expected and not r.get('ruleTag','').startswith(PREFIX)]
    if len(anchors)!=1:raise ValueError('Не удалось определить приоритет исключений ноды')
    # Keep both the foreign deny and the domestic exit ahead of new routes.
    # A local deny may still narrow access on a domestic node.
    boundary=anchors[0]+1
    for i in range(boundary,len(rules)):
        protected=rules[i]
        if protected.get('ruleTag','').startswith(PREFIX):
            continue
        if (protected.get('outboundTag')!='block' or protected.get('user')
                or not (protected.get('domain') or protected.get('ip'))):
            break
        boundary=i+1
    for pos,action_type in ru_policy(rules).values():
        if action_type=='block' or target!='block':
            boundary=max(boundary,pos+1)
    if reserve_all:
        # A profile default must not shadow custom routes, video, or site overrides.
        while boundary<len(rules) and rules[boundary].get('ruleTag','').startswith((PREFIX,'dkbox-video-','dkbox-fail-')):
            boundary+=1
    prior=bool(found and is_exception(original,found[0],ru_policy(rules)))
    if prior and regional_exception is None:
        raise ValueError('Уточните приоритет исключения в обновлённом меню')
    if regional_exception:
        blanket={'geoip:ru','geoip:private','geosite:category-ru'}
        if (target!='direct' or reserve_all or not match
                or blanket.intersection(match.get('domain',[])+match.get('ip',[]))):
            raise ValueError('Укажите отдельный сайт, сервис или сеть и выход с этой ноды')
        boundary=exception_position(rules,anchors[0])
    if found and not prior and found[0]<boundary and not regional_exception:
        raise ValueError('Старое правило выше системных правил. Удалите и создайте заново.')
    if prior and regional_exception and found[0]<=anchors[0]:
        raise ValueError('Старое правило выше защиты ноды. Удалите и создайте заново.')
    index=found[0] if found and prior==bool(regional_exception) else boundary
    db=Contents()
    for i,r in enumerate(rules):
        if i not in found and r.get('ruleTag','').startswith((PREFIX,'dkbox-video-','dkbox-fail-')) and overlaps(r,row,db):
            raise ValueError('Пересечение с правилом № '+str(i+1)+'. Измените его в пункте 1 или разделите условия')
    if found:
        rules.pop(found[0])
        if found[0]<index:index-=1
    rules.insert(index,row)
    previous=original['balancerTag'] if found and regional else None
    if previous and target!=previous:region_group(result,key=previous)
    if target in (RULE_REGION,WEB_REGION,WEB_AUTO):
        region_group(result,create=previous!=target,first=first,key=target)
    return result


def inventory(config,search=''):
    from route_geo import matches
    result=[]
    policy=ru_policy(config.get('routing',{}).get('rules',[]))
    for index,r in enumerate(config.get('routing',{}).get('rules',[])):
        # Never disclose client UUIDs, secret paths or outbound credentials.
        item={'index':index,'id':r.get('ruleTag'),'custom':r.get('ruleTag','').startswith(PREFIX),
              'domain':r.get('domain',[]),'ip':r.get('ip',[]),'port':r.get('port'),
              'protocol':r.get('protocol',[]),'destination':r.get('outboundTag',r.get('balancerTag')),
              'users':len(r.get('user',[])), 'network':r.get('network',''),
              'conditional':bool(set(r)-{'type','ruleTag','domain','ip','outboundTag','balancerTag','network','port'})}
        if is_exception(r,index,policy):item['regional_exception']=True
        if not search or matches(item,search):result.append(item)
    return result


def domain_candidate(config,peer,token,offer,mode='ru'):
    from route_diagnostic import peers
    import relay_model,ipaddress
    ip=ipaddress.IPv4Address(offer['profile']['dial_ipv4'])
    if (offer['operation']!=token or offer['exit']!=peer or peers().get(ip)!=peer
            or offer['client']['id']!=offer['profile']['uuid']
            or offer['client']['email']!='relay-'+token+'@dkbox'
            or offer['profile']['transport']!='xhttp' or offer.get('ipv6')):
        raise ValueError('Выходная нода не подтвердила параметры канала')
    tag='dkbox-domain-'+mode+'-'+peer
    selectors=[s for b in config['routing'].get('balancers',[]) for s in b['selector']]
    for key in ('observatory','burstObservatory'):
        selectors.extend(config.get(key,{}).get('subjectSelector',[]))
    if (any(tag.startswith(s) for s in selectors)
            or any(o['tag']==tag for o in config['outbounds']+config['routing'].get('balancers',[]))):
        raise ValueError('Канал уже создан или пересекается с другой группой. Обновите список выходов.')
    result=copy.deepcopy(config)
    result['outbounds'].append(relay_model.outbound(offer,str(ip),tag))
    return result,tag


def domain_transaction(config,revision,entry,peer,build,preview,mode='ru',youtube=False):
    """Plan with a disposable identity. Never send a real credential to the UI."""
    import relay_management as relays,uuid
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}',peer) or peer==entry or peer not in relays.peers():
        raise ValueError('Нужна зарегистрированная выходная нода')
    if mode not in DOMAIN_MODES:raise ValueError('Недопустимый режим выхода')
    options={'youtube':True} if youtube and mode=='warp' else {}
    token=uuid.uuid4().hex
    def call(action,**kwargs):
        try:return relays.call(peer,dict(action=action,operation=token,**kwargs))
        except (ValueError,OSError,RuntimeError,subprocess.SubprocessError) as exc:
            raise ValueError('Нет подтверждения от '+peer.upper()+'. Проверьте связь, XHTTP и состояние WARP.') from exc
    def prepare(data):
        if data.get('unavailable'):
            check='проверку YouTube' if mode=='ru' or options else 'проверку HTTPS'
            raise ValueError('На '+peer.upper()+' WARP не прошёл '+check+'. Правило не изменено.')
        if data.get('mode')!=mode:raise ValueError('Выход не подтвердил режим канала')
        updated=build(*domain_candidate(config,peer,token,data['offer'],mode))
        validate_config(updated)
        return updated
    plan=call('domain-plan',entry=entry,mode=mode,**options)
    proposed=prepare(plan)
    if preview:return proposed
    publishing=False
    try:
        offered=call('domain-prepare',entry=entry,mode=mode,expected=plan['revision'],**options)
        actual=prepare(offered)
        if call('accept').get('state')!='committed':
            raise ValueError('Выходная нода не приняла канал')
        publishing=True
        return tx.apply('xray',actual,revision)
    except BaseException as exc:
        # Never withdraw after a lost reply if the entry may already be live.
        # A concurrent edit can change the digest before our own write.
        # The peer account was allocated solely for this operation.
        if (not publishing or isinstance(exc,tx.RevisionConflict)
                or tx.digest(Path(tx.TARGETS['xray'][0]).read_bytes())==revision):
            call('withdraw')
        raise


def validate_config(updated):
    with tempfile.TemporaryDirectory() as tmp:
        file=Path(tmp)/'candidate.json'
        file.write_text(json.dumps(updated))
        tx.validate('xray',file)
        if updated['routing'].get('domainStrategy')=='IPIfNonMatch' and updated.get('dns',{}).get('tag')=='server-dns':
            from server_routing import render
            runtime=Path(tmp)/'runtime.json'
            render(file,runtime)
            tx.validate('xray',runtime)


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['list','choices','diagnose','add','edit','remove']);p.add_argument('--preview',action='store_true')
    p.add_argument('--search',default='');p.add_argument('--id');p.add_argument('--domains',nargs='+');p.add_argument('--target');p.add_argument('--port',default='');p.add_argument('--network',default='');p.add_argument('--profile',default='')
    p.add_argument('--regional-exception',action=argparse.BooleanOptionalAction,default=None)
    a=p.parse_args()
    if a.regional_exception and (a.action not in ('add','edit') or a.target!='direct'):
        raise ValueError('Исключение возможно только для выхода с этой ноды')
    if a.action=='diagnose':
        from route_diagnostic import run
        print(json.dumps(run(json.loads(a.search),profiles,inventory),ensure_ascii=False))
        return
    raw=Path(tx.TARGETS['xray'][0]).read_bytes();c=json.loads(raw)
    if a.action=='choices':
        import route_diagnostic
        ready=ready_slots()
        options={k:v for k,v in targets(c,ready).items()
                 if not k.startswith('dkbox-warp-slot-') or k.removeprefix('dkbox-warp-slot-') in ready}
        if region_ready(c):
            options[RULE_REGION]='☁️ Предпочтительно 🇷🇺 RU · по проверкам YouTube'
            if set(ready)&{'ipv4-only','ipv6-only'}:
                options.setdefault('dkbox-warp-slot-auto','WARP этой ноды · AUTO')
        catalog=profiles(c,prepare=True)
        bindings={}
        for rule in c['routing']['rules']:
            tag=rule.get('ruleTag','')
            if not tag.startswith(PREFIX) or not rule.get('user'):continue
            matches=[k for k,(_,users) in catalog.items() if sorted(users)==sorted(rule['user'])]
            if len(matches)==1:bindings[tag]=matches[0]
        print(json.dumps(dict(targets=options,links=route_diagnostic.links(c,options),bindings=bindings,
                              ru_policy={k:v for k,(_,v) in ru_policy(c['routing']['rules']).items()},
                              profiles={k:v[0] for k,v in catalog.items()})))
        return
    if a.action=='list':print(json.dumps(inventory(c,a.search),ensure_ascii=False));return
    from node_config import load_node
    slots=[]
    from route_menu import traffic_class
    from route_diagnostic import youtube_revision
    region=a.target in (RULE_REGION,WEB_REGION)
    new=re.fullmatch(r'dkbox-new-(region|warp|node|direct)-([a-z][a-z0-9-]{0,20})',a.target or '')
    if a.action in ('add','edit') and (region or new or a.target.startswith('dkbox-warp-slot-')):
        scope=traffic_class(dict(domains=a.domains),youtube_revision())
        if region:a.target=RULE_REGION if scope in ('youtube','mixed') else WEB_REGION
        if a.target=='dkbox-warp-slot-auto' and scope not in ('youtube','mixed') and region_ready(c):
            a.target=WEB_AUTO
    if a.target and a.target.startswith('dkbox-warp-slot-'):
        import warp_slot_model,warp_slots
        mode=warp_slot_model.family_from_tag(a.target)
        if mode not in ready_slots(youtube=scope in ('youtube','mixed')) or not warp_slots.probe(mode):
            raise ValueError('Нет подтверждения WARP. Правило не изменено')
        slots.append(mode)
    node=load_node(required=True)
    def build(config,target):
        return candidate(config,a.action,a.id,a.domains,target,node['own_zones'],a.port,a.network,a.profile,slots=slots,regional_exception=a.regional_exception)
    peer=None
    if a.action in ('add','edit') and new:
        mode,peer=new.groups()
        if mode=='region':mode='ru' if scope in ('youtube','mixed') else 'web'
        if mode=='warp' and scope not in ('youtube','mixed'):mode='auto'
        updated=domain_transaction(c,tx.digest(raw),node['node'],peer,build,a.preview,mode,youtube=scope in ('youtube','mixed'))
        if not a.preview:
            print(json.dumps(updated))
            return
    else:updated=build(c,a.target)
    if a.preview:
        if updated==c:raise ValueError('Правило уже имеет такие настройки')
        if not peer:validate_config(updated)
        def row(conf):
            item=next((r for r in inventory(conf) if r['id']==PREFIX+a.id),None)
            if item and item['destination'] not in ('direct','block'):
                name=item['destination']
                label='WARP этой ноды · предпочтительно RU' if name in (RULE_REGION,WEB_REGION) else targets(conf).get(name)
                if name==WEB_AUTO:label='WARP этой ноды · AUTO по доступности HTTPS'
                if peer and name=='dkbox-domain-'+mode+'-'+peer:
                    label='XHTTP TLS по IPv4 → '+peer.upper()+' → '+dict(
                        direct='без WARP',node='по общим правилам ноды',warp='WARP AUTO',auto='WARP AUTO по доступности HTTPS',
                        web='WARP · предпочтительно RU',ru='WARP · предпочтительно RU для YouTube')[mode]
                if label:item['channel']=label.removesuffix(' · '+name)
            return item
        from route_geo import preview
        from route_policy import precedence
        notes=precedence(updated,PREFIX+a.id) if a.action!='remove' else []
        print(json.dumps(dict(before=row(c),after=row(updated),revision=tx.digest(raw),category=preview(a.domains),advice=notes,**({'restart_peer':peer} if peer else {}))))
        return
    print(json.dumps(tx.apply('xray',updated,tx.digest(raw))))


if __name__=='__main__':
    try:main()
    except ValueError as exc:
        if '--preview' in __import__('sys').argv and re.search('[А-Яа-я]',str(exc)):
            print(json.dumps({'error':str(exc)}))
        else:raise
