"""Shared validation and read-only routing diagnostics for console and subscription."""
import hashlib
import ipaddress
import json
import re
from pathlib import Path

KEY = 'client_routes_v1'
DEST = {'direct':'📱 Сеть устройства без VPN','proxy':'🔒 VPN выбранного профиля','block':'⛔ Блокировка на устройстве'}


def addresses(values, zones):
    if not isinstance(values,list) or not 1<=len(values)<=100:
        raise ValueError('Укажите от 1 до 100 адресов')
    if any(isinstance(v,str) and v.startswith(('geosite:','geoip:')) for v in values):
        from route_geo import checked
        if len(values)!=1:
            raise ValueError('Одна категория на правило. Остальные адреса добавьте отдельно')
        return checked(values[0])
    result=[]
    kind=None
    for value in values:
        if not isinstance(value,str):
            raise ValueError('Недопустимый адрес')
        exact=value.startswith('full:')
        if exact:
            value=value[5:]
        d=value.lower().rstrip('.')
        if ':' in d or '/' in d or re.fullmatch('[0-9.]+',d):
            if exact:
                raise ValueError('Для точного совпадения нужен домен')
            try:
                net=ipaddress.ip_network(value,strict=True)
            except ValueError:
                raise ValueError('Проверьте адрес и границу подсети') from None
            if not net.prefixlen or '%' in value:
                raise ValueError('Нельзя перенаправить весь интернет или выбрать интерфейс')
            key,item='ip',str(net)
        else:
            if len(d)>253 or '.' not in d or not all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part) for part in d.split('.')):
                raise ValueError('Проверьте доменное имя')
            if any(d==z or d.endswith('.'+z) or z.endswith('.'+d) for z in zones):
                raise ValueError('Собственный домен уже защищён исключением')
            key,item='domain',('full:' if exact else 'domain:')+d
        if kind and kind!=key:
            raise ValueError('Для доменов и IP создайте отдельные правила')
        kind=key
        if item not in result:
            result.append(item)
    return {kind:result}


def intervals(port):
    if not isinstance(port,str) or len(port)>100:
        raise ValueError('Проверьте порты')
    for item in (port or '1-65535').split(','):
        if not re.fullmatch('[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?',item):
            raise ValueError('Пример портов 80,443,8000-8100')
        pair=list(map(int,item.split('-')))
        if not pair[0]<=pair[-1]<=65535:
            raise ValueError('Допустимы порты 1–65535')
        yield pair[0],pair[-1]


def filters(port,network):
    list(intervals(port))
    if network not in ('','tcp','udp'):
        raise ValueError('Выберите TCP, UDP или оба')
    return {k:v for k,v in [('port',port),('network',network)] if v}


def relation(a,b,db):
    """Return (intersection, first covers all of second, indeterminate)."""
    from route_geo import domain_relation,ip_relation
    def networks(r):
        return set((r.get('network') or 'tcp,udp').split(','))
    if networks(a).isdisjoint(networks(b)):
        return False,False,False
    full=networks(a)>=networks(b)
    for k in ('user','inboundTag'):
        if a.get(k) and b.get(k) and set(a[k]).isdisjoint(b[k]):
            return False,False,False
        if a.get(k) and (not b.get(k) or not set(a[k]).issuperset(b[k])):
            full=False
    ap=list(intervals(str(a.get('port') or '')))
    bp=list(intervals(str(b.get('port') or '')))
    if not any(x<=v and u<=y for x,y in ap for u,v in bp):
        return False,False,False
    full &= all(any(x<=u and y>=v for x,y in ap) for u,v in bp)
    for k,fn in [('domain',domain_relation),('ip',ip_relation)]:
        if not (a.get(k) and b.get(k)):continue
        if set(b[k]).issubset(a[k]):return True,full,False
        hit,covers,unknown=fn(db.expand(a[k]),db.expand(b[k]))
        return hit,full and covers,unknown
    return False,False,False


def overlaps(a,b,db=None):
    from route_geo import Contents
    try:
        hit,_,unknown=relation(a,b,db or Contents())
    except ValueError:
        if db is not None:raise
        return False
    if not hit and unknown and db is not None:
        raise ValueError('Пересечение шаблонов не исключено. Уточните адреса или разделите порты')
    return hit


def client_advice(changed,rows,db):
    rule=changed['rule']
    notes=[]
    if rule['outboundTag']=='proxy':
        prot=domestic()
        for guard in prot:
            if not (rule.get('domain') and guard.get('domain') or rule.get('ip') and guard.get('ip')):continue
            if 'geosite:youtube' in rule.get('domain',[]):continue
            if any(d.removeprefix('full:').removeprefix('domain:').endswith(('.ru','.xn--p1ai')) for d in rule.get('domain',[])):
                raise ValueError('Домен РФ защищён. Исключите его из правила ВПН')
            hit,full,unknown=relation(guard,rule,db)
            if full:
                raise ValueError('Назначение защищено обходом РФ. Выберите другой адрес')
            if hit or unknown:
                notes.append('Часть адресов может попасть под обход РФ. Для совпадений приоритет у сети устройства.')
        notes.append('Перед VPN проверяются домены и IP РФ. Для YouTube сохранено исключение по доменам.')
    for other in rows:
        if other is changed or not other['enabled']:continue
        if other['owner']!=changed['owner'] and 'all' not in (other['owner'],changed['owner']):continue
        if other['profile'] and changed['profile'] and other['profile']!=changed['profile']:continue
        if bool(rule.get('ip'))!=bool(other['rule'].get('ip')):
            notes.append('Есть правила для имён и IP. Пересечение по адресу зависит от ответа DNS на устройстве.')
            continue
        if other['owner']==changed['owner'] and other['profile']==changed['profile']:
            if overlaps(rule,other['rule'],db):
                raise ValueError('Пересечение с действующим правилом для того же назначения')
            continue
        def rank(r):return r['owner']=='all',not r['profile']
        first,last=sorted((changed,other),key=rank)
        hit,full,unknown=relation(first['rule'],last['rule'],db)
        if hit:
            scope=('Личное' if first['owner']!='all' else 'Общее')+(' для профиля' if first['profile'] else ' для всех профилей')
            notes.append(scope+' выше по приоритету. При совпадении действует '+DEST[first['rule']['outboundTag']]+
                         (' для всего набора адресов в этой области.' if full else ' для части адресов.'))
        elif unknown:
            notes.append('Пересечение категорий разных уровней не исключено. Личное правило выше общего.')
    return list(dict.fromkeys(notes))[:8]


def domestic():
    # Keep the canonical local bypass lists, including operator additions.
    from deployment_routing import routing_policy
    defaults=routing_policy()
    return [dict(type='field',outboundTag='direct',**{kind:list(dict.fromkeys(required+defaults[key]))})
            for kind,key,required in [('domain','FOREIGN_DOMAINS',['domain:ru','domain:xn--p1ai','geosite:category-ru']),
                                     ('ip','FOREIGN_IP',['geoip:ru'])]]


def precedence(config,tag):
    """Explain matches above a candidate without returning any account labels."""
    import route_geo
    rules=config['routing']['rules']
    pos=next(i for i,row in enumerate(rules) if row.get('ruleTag')==tag)
    proposed=rules[pos]
    db=route_geo.Contents()
    warnings=[]
    # Distinguish the base rule numbers from lines projected at runtime.
    for i,rule in enumerate(rules[:pos]):
        if rule.get('inboundTag') or rule.get('protocol'):continue
        if not (rule.get('domain') and proposed.get('domain') or rule.get('ip') and proposed.get('ip')):continue
        try:hit,full,unknown=relation(rule,proposed,db)
        except (ValueError,OSError):
            warnings.append('Не удалось проверить все геокатегории перед правилом. Проверьте базы.')
            continue
        if hit:
            dest={'block':'блокировка','direct':'интернет этой ноды'}.get(rule.get('outboundTag'),'другой маршрут')
            if full and not set(rule)-{'type','domain','ip','user','ruleTag','outboundTag','network','port'}:
                warnings.append(f'Правило № {i+1} полностью перекрывает новое. Сработает {dest}.')
                break
            warnings.append(f'Часть запросов перехватит правило № {i+1} ({dest}). Оно стоит выше.')
        elif unknown:
            warnings.append(f'У правила № {i+1} есть шаблоны. Полное пересечение не проверено.')
    if any(r.get('ruleTag','').startswith('dkbox-custom-') and bool(r.get('ip'))!=bool(proposed.get('ip'))
           for r in rules if r is not proposed):
        warnings.append('Есть свои правила для имён и IP. Совпадение по DNS зависит от адреса назначения.')
    if proposed.get('domain'):
        if any('geoip:ru' in r.get('ip',[]) for r in rules[:pos]):
            from server_routing import YOUTUBE
            if set(proposed['domain']).issubset(YOUTUBE) and config['routing'].get('domainStrategy')=='IPIfNonMatch':
                warnings.append('В режиме IPOnDemand домены YouTube обрабатываются до проверки IP РФ.')
            else:
                warnings.append('Если IP назначения российский, приоритет у системного правила РФ. Для YouTube есть исключение.')
    return list(dict.fromkeys(warnings))[:8]


def trace(rows,query,port,network,*,categories=()):
    """Report possible matches in order. Only positive geodata hits are conclusive."""
    key,values=next(iter(addresses([query],[]).items()))
    if '/' in query or not str(port).isdigit() or network not in ('tcp','udp'):
        raise ValueError('Укажите один адрес, порт и протокол')
    filters(str(port),network)
    hits=[]
    for i,r in enumerate(rows):
        if network not in (r.get('network') or 'tcp,udp').split(','):
            continue
        if r.get('port') and not any(l<=int(port)<=h for l,h in intervals(str(r['port']))):
            continue
        uncertain=bool(r.get('users') or r.get('protocol') or r.get('conditional'))
        if key=='ip' and r.get('domain'):
            continue
        if key=='domain' and r.get('ip'):
            uncertain=True
        if r.get(key):
            matched=unknown=False
            for pattern in r[key]:
                if pattern in categories:
                    matched=True
                elif key=='domain':
                    d=values[0].removeprefix('domain:').removeprefix('full:')
                    if pattern.startswith('domain:'):
                        matched |= d==pattern[7:] or d.endswith('.'+pattern[7:])
                    elif pattern.startswith('full:'):
                        matched |= d==pattern[5:]
                    else:
                        unknown=True
                else:
                    try:
                        matched |= ipaddress.ip_network(values[0]).subnet_of(ipaddress.ip_network(pattern))
                    except (ValueError,TypeError):
                        unknown=True
            if not matched and not unknown:
                continue
            uncertain |= not matched
        hits.append((r.get('index',i)+1,r['destination'],uncertain))
        if not uncertain:
            break
    return hits


def client_rows(policy,path,profile):
    from app_bypass import key
    rows=policy.get(KEY,{}).get('rows',[])
    return sorted((r for r in rows if r['enabled'] and r['owner'] in ('all',key(path))
                   and r['profile'] in ('',profile)),key=lambda r:(r['owner']=='all',not r['profile']))


def render(config,policy,path,profile,zones=()):
    rows=client_rows(policy,path,profile)
    if not rows:
        return config
    rules=config['routing']['rules']
    # Preserve DNS and system blocks. Custom rules precede default proxy/direct lists.
    index=next((i for i,r in enumerate(rules) if r.get('outboundTag') in ('direct','proxy')
                and not r.get('inboundTag') and ('domain' in r or 'ip' in r)),len(rules))
    added=[r['rule'] for r in rows]
    proxy=next((i for i,r in enumerate(added) if r['outboundTag']=='proxy'),None)
    if proxy is not None:
        # A domain proxy match in IPIfNonMatch otherwise skips the GeoIP guard.
        from server_routing import YOUTUBE
        guards=domestic()
        youtube=[dict(type='field',domain=list(YOUTUBE),outboundTag='proxy')] if any(
            r.get('outboundTag')=='proxy' and 'geosite:youtube' in r.get('domain',[]) for r in rules) else []
        # Keep explicit direct/deny decisions ahead of the generic video exception.
        if youtube:
            bases=tuple(x[7:] for x in YOUTUBE if x.startswith('domain:'))
            def video(value):
                name=value.partition(':')[2]
                return value in YOUTUBE or (value.startswith(('domain:','full:')) and
                    any(name==base or name.endswith('.'+base) for base in bases))
            for r in reversed(added[proxy:]):
                selected=[v for v in r.get('domain',[]) if video(v)]
                if selected:
                    youtube.insert(0,dict(r,domain=selected))
        added[proxy:proxy]=[guards[0],*youtube,guards[1]]
        config['routing']['domainStrategy']='IPOnDemand'
    if zones and (proxy is not None or any(value.startswith(('geosite:','geoip:')) for rule in added
                     for value in rule.get('domain',[])+rule.get('ip',[]))):
        # A category may acquire one of our service hosts on its next update.
        added.insert(0,dict(type='field',domain=['domain:'+z for z in zones],outboundTag='direct'))
    rules[index:index]=added
    return config


def digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True).encode()).hexdigest()


def client_edit(policy,paths,catalog,zones,params):
    from app_bypass import key
    state=policy.get(KEY,{})
    rows=state.get('rows',[])
    scope=params['scope']
    if scope!='all' and scope not in paths:
        raise ValueError('Подписка не найдена')
    owner='all' if scope=='all' else key(paths[scope])
    rev=digest([policy,paths,sorted(catalog),zones])
    visible=[{k:v for k,v in r.items() if k!='owner'} for r in rows if r['owner']==owner]
    if params['op']=='list':
        return dict(rows=visible,revision=rev,undo='previous' in state and state.get('scope')==owner)
    if params['expected']!=rev:
        raise ValueError('Состав правил изменился, откройте список заново')
    after=list(rows)
    op=params['op']
    if op in ('add','edit'):
        profile=params['profile']
        if profile and profile not in catalog or params['target'] not in DEST:
            raise ValueError('Профиль или направление недоступны')
        rule=dict(type='field',outboundTag=params['target'],**addresses(params['domains'],zones),
                  **filters(params['port'],params['network']))
        if op=='add':
            after.insert(0,dict(owner=owner,profile=profile,rule=rule,enabled=True,id=digest([rev,rule])[:16]))
        else:
            if not any(r['id']==params['id'] for r in visible):
                raise ValueError('Правило не найдено')
            idx=next(i for i,r in enumerate(rows) if r['id']==params['id'])
            after[idx]=dict(rows[idx],profile=profile,rule=rule)
    elif op=='undo' and state.get('scope')==owner and 'previous' in state:
        after=state['previous']
    elif op in ('remove','toggle') and any(r['id']==params['id'] for r in visible):
        idx=next(i for i,r in enumerate(rows) if r['id']==params['id'])
        if op=='remove':
            after.pop(idx)
        else:
            after[idx]=dict(rows[idx],enabled=not rows[idx]['enabled'])
    else:
        raise ValueError('Правило не найдено')
    if len(after)>128:
        raise ValueError('Допустимо до 128 правил')
    from route_geo import Contents
    db=Contents()
    advice=[]
    for changed in after:
        if changed['enabled'] and changed not in rows:
            advice.extend(client_advice(changed,after,db))
    candidate=dict(policy)
    candidate[KEY]=dict(rows=after,previous=rows,scope=owner)
    previous={r['id']:r for r in rows}
    current={r['id']:r for r in after}
    def delta(a,b):
        return [{k:v for k,v in r.items() if k!='owner'} for ident,r in a.items() if b.get(ident)!=r]
    from route_geo import preview
    return dict(advice=advice[:8],category=preview(params.get('domains')),count=len(after),subscriptions=len(paths) if scope=='all' else 1,
                before=delta(previous,current),after=delta(current,previous)),candidate


def client_command(action,params):
    fields={'scope','op'}
    op=params.get('op')
    if op not in ('list','add','edit','toggle','remove','undo') or (op=='list')!=(action=='client-route-list'):
        raise ValueError('Неверная операция')
    if op!='list':
        fields.add('expected')
    if op in ('add','edit'):
        fields.update(('profile','target','domains','port','network'))
    if op in ('edit','toggle','remove'):
        fields.add('id')
    if set(params)!=fields or not all(isinstance(params[k],str) for k in fields-{'domains'}) or len(json.dumps(params))>32000:
        raise ValueError('Неверные параметры')
    if not re.fullmatch(r'all|@owner|user-[a-z0-9][a-z0-9_-]{0,47}',params['scope']):
        raise ValueError('Неверная подписка')
    if op in ('add','edit'):
        addresses(params['domains'],[])
        filters(params['port'],params['network'])
        if params['target'] not in DEST:
            raise ValueError('Недопустимый выход')
    return ['python3',str(Path(__file__).resolve()),action,json.dumps(params)],action=='client-route-apply'


def check_candidate(policy):
    # Validate rule syntax using a disposable config, without subscriber credentials.
    import tempfile
    import native_transaction as tx
    active=[r['rule'] for r in policy[KEY]['rows'] if r['enabled']]
    if any(r['outboundTag']=='proxy' for r in active):
        from server_routing import YOUTUBE
        guards=domestic()
        active=[guards[0],dict(type='field',domain=list(YOUTUBE),outboundTag='proxy'),guards[1]]+active
    config={'routing':{'rules':active},'outbounds':[
        dict(protocol='freedom',tag='direct'),dict(protocol='blackhole',tag='block'),
        dict(protocol='freedom',tag='proxy')]}
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'rules.json'
        path.write_text(json.dumps(config))
        tx.validate('xray',path)


def main():
    import sys,fcntl
    from app_bypass import read_policy,save,USERS
    from cluster_fence import access
    from cluster_users import owner_state
    from subscription import load_catalog,NODE
    action,raw=sys.argv[1:]
    params=json.loads(raw)
    _,write=client_command(action,params)
    creds=Path('/etc/dkbox-xray')
    with access(coordinator=write),(USERS/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        reg=USERS/'registry.json'
        users=json.loads(reg.read_bytes())['users'] if reg.exists() else []
        paths={'@owner':owner_state(creds)['path'],**{'user-'+u['id']:u['path'] for u in users}}
        catalog=load_catalog(creds)
        if params['scope'].startswith('user-'):
            assignments=next(u['assignments'] for u in users if 'user-'+u['id']==params['scope'])
            catalog={k:v for k,v in catalog.items() if k in assignments}
        result=client_edit(read_policy(USERS),paths,catalog,NODE['own_zones'],params)
        if params['op']=='list':
            from subscription import profile_title
            result['profiles']=[dict(id=k,label=profile_title(v)) for k,v in catalog.items()]
        else:
            result,candidate=result
            check_candidate(candidate)
            if write:
                save(USERS,candidate)
        print(json.dumps(result))


if __name__=='__main__':
    main()
