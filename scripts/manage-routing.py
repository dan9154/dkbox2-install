#!/usr/bin/env python3
"""Manage explicit custom domain rules; never remove system/cascade rules."""
import argparse, tempfile
import copy
import json
from pathlib import Path
import re
import native_transaction as tx

PREFIX='dkbox-custom-'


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


def ready_slots():
    import warp_slots
    modes=[]
    for mode in ('auto','ipv4-only','ipv6-only'):
        try:
            state=warp_slots.status(mode)
            if state.get('active') and state.get('healthy') and not state.get('stale'):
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


def candidate(current,action,identifier,domains=None,target=None,own_zones=None,port='',network='',profile='',*,slots=()):
    from route_policy import addresses,filters,overlaps
    from route_geo import Contents
    if not re.fullmatch('[a-z][a-z0-9-]{0,40}',identifier):raise ValueError('Invalid rule ID')
    tag=PREFIX+identifier
    result=copy.deepcopy(current);rules=result['routing']['rules']
    found=[i for i,r in enumerate(rules) if r.get('ruleTag')==tag]
    if action in ('edit','remove'):
        if len(found)!=1:raise ValueError('Не найдено однозначное правило')
        original=rules[found[0]]
        if (set(original)-{'type','ruleTag','domain','ip','outboundTag','port','network','user'}
                or original.get('type')!='field' or original.get('outboundTag') not in targets(current)
                or ('user' in original and not identifier.startswith('scope-'))):
            raise ValueError('Служебное правило защищено')
        if action=='remove':
            rules.pop(found[0])
            return result
        if original.get('user') and not profile:
            raise ValueError('Нельзя расширить область правила при редактировании')
    elif action!='add' or found:raise ValueError('Повтор или неизвестная операция')
    if target not in targets(current,slots):raise ValueError('Выход недоступен')
    if target.startswith('dkbox-warp-slot-') and not any(o['tag']==target for o in result['outbounds']):
        import warp_slot_model
        result['outbounds'].append(warp_slot_model.outbound(warp_slot_model.family_from_tag(target)))
    row=dict(type='field',ruleTag=tag,outboundTag=target,**addresses(domains,own_zones or []),**filters(port,network))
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
    index=found[0] if found else boundary
    if index<boundary:raise ValueError('Старое правило выше системных правил. Удалите и создайте заново.')
    db=Contents()
    for i,r in enumerate(rules):
        if i not in found and r.get('ruleTag','').startswith(PREFIX) and overlaps(r,row,db):
            raise ValueError('Пересечение с правилом № '+str(i+1)+'. Измените его в пункте 1 или разделите условия')
    if found:rules[index]=row
    else:rules.insert(index,row)
    return result


def inventory(config,search=''):
    from route_geo import matches
    result=[]
    for index,r in enumerate(config.get('routing',{}).get('rules',[])):
        # Never disclose client UUIDs, secret paths or outbound credentials.
        item={'index':index,'id':r.get('ruleTag'),'custom':r.get('ruleTag','').startswith(PREFIX),
              'domain':r.get('domain',[]),'ip':r.get('ip',[]),'port':r.get('port'),
              'protocol':r.get('protocol',[]),'destination':r.get('outboundTag',r.get('balancerTag')),
              'users':len(r.get('user',[])), 'network':r.get('network',''),
              'conditional':bool(set(r)-{'type','ruleTag','domain','ip','outboundTag','balancerTag','network','port'})}
        if not search or matches(item,search):result.append(item)
    return result


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['list','choices','diagnose','add','edit','remove']);p.add_argument('--preview',action='store_true')
    p.add_argument('--search',default='');p.add_argument('--id');p.add_argument('--domains',nargs='+');p.add_argument('--target');p.add_argument('--port',default='');p.add_argument('--network',default='');p.add_argument('--profile',default='');a=p.parse_args()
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
        print(json.dumps(dict(targets=options,links=route_diagnostic.links(c,options),
                              ru_policy={k:v for k,(_,v) in ru_policy(c['routing']['rules']).items()},
                              profiles={k:v[0] for k,v in profiles(c,prepare=True).items()})))
        return
    if a.action=='list':print(json.dumps(inventory(c,a.search),ensure_ascii=False));return
    from node_config import load_node
    slots=[]
    if a.target and a.target.startswith('dkbox-warp-slot-'):
        import warp_slot_model,warp_slots
        mode=warp_slot_model.family_from_tag(a.target)
        if mode not in ready_slots() or not warp_slots.probe(mode):
            raise ValueError('Нет подтверждения WARP. Правило не изменено')
        slots.append(mode)
    updated=candidate(c,a.action,a.id,a.domains,a.target,load_node(required=True)['own_zones'],a.port,a.network,a.profile,slots=slots)
    if a.preview:
        if updated==c:raise ValueError('Правило уже имеет такие настройки')
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'candidate.json'
            file.write_text(json.dumps(updated))
            tx.validate('xray',file)
            if updated['routing'].get('domainStrategy')=='IPIfNonMatch' and updated.get('dns',{}).get('tag')=='server-dns':
                from server_routing import render
                runtime=Path(tmp)/'runtime.json'
                render(file,runtime)
                tx.validate('xray',runtime)
        def row(conf):
            return next((r for r in inventory(conf) if r['id']==PREFIX+a.id),None)
        from route_geo import preview
        from route_policy import precedence
        notes=precedence(updated,PREFIX+a.id) if a.action!='remove' else []
        print(json.dumps(dict(before=row(c),after=row(updated),revision=tx.digest(raw),category=preview(a.domains),advice=notes)))
        return
    print(json.dumps(tx.apply('xray',updated,tx.digest(raw))))


if __name__=='__main__':
    try:main()
    except ValueError as exc:
        if '--preview' in __import__('sys').argv and re.search('[А-Яа-я]',str(exc)):
            print(json.dumps({'error':str(exc)}))
        else:raise
