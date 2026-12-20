"""Interactive routing forms. All writes go through the management audit."""
import secrets
import re
from collections import Counter
from route_policy import DEST, addresses, filters


def choose(ui,title,items):
    return ui.select_items(title,[dict(id=k,label=v) for k,v in items.items()])


def reference(value):
    if value.startswith(('geosite:','geoip:')) and value.count(':')==2:
        return value.rsplit(':',1)[0]
    return value


def item_label(value):
    kind,_,text=value.partition(':')
    if kind=='domain':
        return text+' и поддомены'
    if kind=='full':
        return text+' · только этот адрес'
    if kind=='keyword':
        return 'Содержит «'+text+'»'
    if kind=='regexp':
        return 'Шаблон · '+text
    return value


def summary(data):
    from route_geo import YOUTUBE
    lines=[data['ref']+' · записей '+str(data['count'])]
    if data['ref']=='geosite:youtube':
        for value in data['highlights']:
            host=value.partition(':')[2]
            lines.append(YOUTUBE[host]+' · '+host+(' (точно)' if value.startswith('full:') else ''))
        if 'domain:googlevideo.com' not in data['highlights']:
            lines.append('⚠ В этой версии нет записи googlevideo.com со всеми поддоменами.')
        lines.append('Вся категория Google не добавляется. Общие домены могут затронуть другие сервисы.')
        lines.append('Без распознанного домена правило GeoSite не сработает.')
    else:
        lines.extend(item_label(v) for v in data['items'][:4])
    lines.append('Категория обновляется с базой. Отдельно выбранные адреса фиксированы.')
    lines.append('Категории могут пересекаться. Более ранние правила имеют приоритет.')
    return '\n'.join(lines)


def category_picker(ui,node,ref):
    offset=0
    revision=None
    while True:
        data=ui.read_payload('routing-geo',dict(ref=ref,offset=offset),node)
        if not data:
            return
        if data.get('error'):
            raise ValueError(data['error'])
        if revision and revision!=data['revision']:
            raise ValueError('База обновилась. Повторите поиск.')
        revision=data['revision']
        count=data['count']
        options={'all':'Применить ко всей категории',
                 'view':'Посмотреть состав','select':'Выбрать отдельные адреса'}
        if ref=='geosite:youtube' and 'domain:googlevideo.com' in data['highlights']:
            options['video']='Только googlevideo.com и поддомены'
        from route_geo import PAGE
        if offset+PAGE<count:
            options['next']='Следующие записи'
        if offset:
            options['prev']='Предыдущие записи'
        intro=summary(data)
        if count>PAGE:
            intro+='\nЗаписи '+str(offset+1)+'–'+str(offset+len(data['items']))+' из '+str(count)
        pick=ui.select_items('Состав категории',[dict(id=k,label=v) for k,v in options.items()],intro=intro)
        if not pick:
            return
        if pick=='all':
            return [ref+':'+revision]
        if pick=='video':
            return ['googlevideo.com']
        if pick=='view':
            from report_cards import text
            text(ui,ref,[str(i)+'. '+item_label(v) for i,v in enumerate(data['items'],offset+1)])
        elif pick=='select':
            items={}
            for v in data['items']:
                if ref.startswith('geosite:') and not v.startswith(('domain:','full:')):
                    continue
                try:
                    addresses([v.removeprefix('domain:')],[])
                except ValueError:
                    continue
                items[v.removeprefix('domain:')]=item_label(v)
            selected=ui.select_items('Адреса из '+ref,[dict(id=k,label=v) for k,v in items.items()],
                                     multiple=True,intro='До 100 адресов. Шаблоны и ключевые слова доступны только в составе категории.')
            if selected:
                addresses(selected,[])
                return selected
        elif pick=='next':
            offset+=PAGE
        elif pick=='prev':
            offset-=PAGE


def discover(ui,node,raw,existing=False):
    data=ui.read_payload('routing-geo',dict(query=raw),node)
    if not data:
        return
    if data.get('error'):
        raise ValueError(data['error'])
    import route_library
    from route_services import normalize
    items=[]
    custom={}
    literal=None
    try:
        literal=normalize(raw)
    except ValueError:
        pass
    if literal:
        if '/' not in literal and not literal.startswith('full:'):
            items.append(dict(id='exact',label='Только '+literal+' · без поддоменов'))
        items.append(dict(id='literal',label=route_library.show_value(literal)))
    if existing:
        state=route_library.library(ui)
        for row in (state or {}).get('rows',[]):
            if raw.casefold() in row['name'].casefold() or any(raw.casefold() in v.casefold() for v in row['values']):
                key='mine:'+row['id']
                custom[key]=row['values']
                items.append(dict(id=key,label='Моя категория · '+row['name']+' · '+str(len(row['values']))))
    for row in data['results']:
        ref=row['ref']
        label=('▶ YouTube · ' if ref=='geosite:youtube' else '')+ref+(' · '+item_label(row['match']) if row.get('match') else '')
        items.append(dict(id=ref,label=label))
    if existing:
        if literal and '/' not in raw and not raw.startswith('full:'):
            items.append(dict(id='observed',label='📋 Искать в журнале подключений Xray'))
        elif not literal:
            from route_sites import query_name
            try:query_name(raw)
            except ValueError:pass
            else:items.append(dict(id='site',label='🌐 Поиск сайта в Wikidata с подтверждением'))
        items.append(dict(id='existing',label='📋 Найти в настроенных правилах ноды'))
    warnings=[]
    if data['missing']:
        warnings.append('Недоступны базы · '+', '.join(data['missing']))
    if data['reverse']:
        warnings.append('Поиск по сетям, доменам и точным адресам. Регулярные выражения и ключевые слова не проверяются.')
    if not data['results']:
        warnings.append('Подходящих категорий не найдено.')
    while items:
        picked=ui.select_items('🔎 '+raw,items,intro='\n'.join(warnings))
        if not picked:
            return
        if picked=='existing':
            from report_cards import routing
            routing(ui,node,raw)
            return
        if picked in custom:
            return custom[picked]
        if picked=='observed':
            return route_library.activity(ui,node,raw)
        if picked=='site':
            return route_library.sites(ui,raw)
        if picked=='literal':
            return [literal]
        if picked=='exact':
            return ['full:'+literal]
        selected=category_picker(ui,node,picked)
        if selected:
            return selected
    ui.print('\n'.join(warnings))


def search(ui,node):
    raw=ui.prompt('Сервис, категория, домен или IP · например Ютуб · 0 назад: ').strip()
    if not raw or raw=='0':
        return
    assign(ui,node,discover(ui,node,raw,True))


def assign(ui,node,selected,allow_save=True):
    import route_library
    if not selected:
        return
    options={'server':'🖥 На ноде или в каскаде'}
    if not node:
        options['client']='📱 На устройстве по подписке'
    geo=selected[0].startswith(('geosite:','geoip:'))
    if allow_save and not geo:
        options['save']='🗂 Только сохранить в категории'
    subtitle=', '.join(reference(x) if geo else route_library.show_value(x) for x in selected[:2])
    if len(selected)>2:subtitle+=' · ещё '+str(len(selected)-2)
    target=choose(ui,'Куда добавить · '+subtitle,options)
    if not target:return
    if target=='save':
        route_library.append(ui,node,selected)
        return
    selected=route_library.grouped(ui,selected)
    if not selected:return
    if target=='server':
        server(ui,node,selected=selected)
    if target=='client':
        client(ui,selected=selected)


def destination_text(values):
    from route_library import show_value
    def label(value):
        return reference(value) if value.startswith(('geoip:', 'geosite:')) else show_value(value)
    return label(values[0])+(' · ещё '+str(len(values)-1) if len(values)>1 else '')


def read_addresses(ui,node):
    from route_library import scope,grouped
    ui.title('🔎 Куда идёт запрос?')
    ui.print('Домен, IP, сеть или сервис')
    ui.print('Например example.org или Ютуб')
    while True:
        raw=ui.prompt('Адрес или название · 0 назад: ').strip()
        if raw=='0':return
        if not raw or not raw.strip(', '):
            ui.print('Введите адрес или название.')
            continue
        try:
            if raw.lower().startswith(('geosite:','geoip:')) or ('.' not in raw and ':' not in raw):
                values=discover(ui,node,raw,existing=not node)
            else:
                from urllib.parse import urlsplit
                items=[]
                for value in raw.replace(',',' ').split():
                    if value.lower().startswith(('https://','http://')):
                        host=urlsplit(value)
                        if not host.hostname or host.username is not None:
                            raise ValueError('Укажите домен без данных авторизации')
                        value=host.hostname
                    items.append(value)
                values=scope(ui,items)
            if not values:return
            values=grouped(ui,values)
            if not values:return
            if not values[0].startswith(('geoip:','geosite:')):addresses(values,[])
            return values
        except ValueError as exc:
            ui.print('⚠ '+str(exc))


def profile_info(label):
    """Parse display titles only. Never infer a backend profile ID from the title."""
    label=re.sub(r'\s*→\s*',' → ',label.strip())
    title,*parts=[p.strip() for p in re.split(r'[•·]',label)]
    cloud='☁' in title or 'WARP' in title
    test=next((v for v in parts if re.fullmatch(r'(?:ТЕСТ|СХЕМА)\s+\d+',v)),None)
    title=re.sub(r'^(?:☁️?|🧪|WARP|\s)+','',title)
    if re.fullmatch(r'ТЕСТ(?:\s+\d+)?',title) and parts:
        if title!='ТЕСТ':test=title
        title=parts.pop(0).replace('☁️','').replace('☁','')
    if parts and parts[0]=='ПРЯМОЙ':
        parts[0],title=title,'ПРЯМОЙ'
    def endpoint(text):
        text=text.replace('КАСКАД','').replace('ПРЯМОЙ','').strip()
        if re.fullmatch('[🇦-🇿]{2}',text):
            text+=' '+''.join(chr(ord(c)-ord('🇦')+65) for c in text[:2])
        return text
    if '→' in title:
        direction=' → '.join(endpoint(t) for t in title.split(' → '))
        kind='tests' if test and cloud else 'warp' if cloud else 'cascade'
    elif 'ПРЯМОЙ' in title and parts:
        direction=endpoint(title+' '+parts.pop(0))
        kind='direct'
    else:
        return ('other','Прочие','',label,label)
    # Managed profiles can append a technical route name after the family.
    label_parts=[v for v in parts if not re.fullmatch('[a-z0-9]+(?:-[a-z0-9]+){2,}',v)]
    family=next((v for v in label_parts if v.startswith(('IPv4','IPv6','AUTO'))),'')
    transport=next((v for v in label_parts if re.match(r'(VLESS|RAW|XHTTP|gRPC|WS|TCP)\b',v,re.I)),'')
    legs=transport.removesuffix(' 443').split(' → ')
    # Legacy generated names encode the second transport only in the template suffix.
    mixed=next((m for v in parts if (m:=re.fullmatch(
        r'auto-[a-z0-9-]+-to-(xhttp-reality|mlkem|xhttp|raw|ws|grpc)-(?:v4|v6|auto)',v))),None)
    if mixed and len(legs)==1:
        legs.append({'xhttp-reality':'XHTTP REALITY','mlkem':'XHTTP TLS ML-KEM',
                     'xhttp':'XHTTP TLS','raw':'RAW REALITY Vision','ws':'WS TLS','grpc':'gRPC TLS'}[mixed[1]])
    if len(legs)==2 and legs[0]==legs[1]:legs.pop()
    transport=' → '.join(legs)
    if test:
        summary=test+(' · '+transport if transport else '')
    else:
        summary=' · '.join(v for v in (transport,family) if v) or ' · '.join(label_parts)
    compact=('☁️ ' if cloud else '')+direction+(' · '+summary if summary else '')
    if parts and (parts[-1] in ('по общему правилу','☁ WARP','передать следующей ноде')
                  or parts[-1].startswith('выход с ')):
        compact+=' · '+parts[-1]
        summary+=' · '+parts[-1]
    return kind,direction,transport,summary,compact


def profile_matches(info,query):
    kind,direction,transport,summary,compact=info
    # Match node names as whole words. "DE" must not match "cascade" or "DE2".
    terms=re.findall(r'\w+',query.casefold())
    title=re.sub(r'AUTO\s+(?:IPv)?[46]\s*→\s*(?:IPv)?[46]','AUTO',compact,flags=re.I)
    words=set(re.findall(r'\w+',title.casefold()))
    if '☁' in title:words.add('warp')
    if kind=='direct':words.add('прямой')
    return bool(terms) and all(t in words for t in terms)


def profile_picker(ui,names,heading,allow_all=True):
    """Navigate by type, direction, transport, then variant. Keep real IDs."""
    info={k:profile_info(v) for k,v in names.items()}
    all_label='Все прямые и каскады'
    def variants(title,keys,compact=False):
        labels={k:info[k][3 if compact else 4] or names[k] for k in keys}
        duplicates=Counter(labels.values())
        for k,v in labels.items():
            if duplicates[v]>1:labels[k]=names[k]
        duplicates=Counter(labels.values())
        return choose(ui,title,{k:v if duplicates[v]==1 else v+' · '+k for k,v in labels.items()})
    # Direction is the user's choice. A cloud in the subscription title is
    # only a label, never proof of a particular route.
    for key,(kind,direction,transport,summary,compact) in info.items():
        if kind=='warp':info[key]=('cascade',direction,transport,'☁️ '+summary,compact)
    kinds={'direct':'📱 Прямые подключения','cascade':'🔗 Каскады по направлению',
           'tests':'🧪 Тесты WARP','other':'📂 Прочие подключения'}
    available={k:v for k,v in kinds.items() if any(r[0]==k for r in info.values())}
    if not available or (len(available)==1 and len(info)<=5 and len({r[1] for r in info.values()})==1):
        labels={k:r[4] for k,r in info.items()}
        if len(set(labels.values()))!=len(labels):labels=names
        return choose(ui,heading,{**({'*':all_label} if allow_all else {}),**labels})
    while True:
        choices={'*':all_label} if allow_all else {}
        choices.update(available)
        choices['find']='🔎 Поиск по всем подключениям'
        kind=choose(ui,heading,choices)
        if not kind or kind=='*':return kind
        if kind=='find':
            while True:
                query=ui.prompt('Например DE WS IPv4 · 0 назад: ').strip()
                if not query or query=='0':break
                hits=[k for k,row in info.items() if profile_matches(row,query)]
                if not hits:
                    ui.print('Нет совпадений. Для авторежима укажите AUTO.')
                    continue
                result=variants('🔎 '+query,hits)
                if result:return result
                break
            continue
        directions={}
        for key,row in info.items():
            if row[0]==kind:directions.setdefault(row[1],[]).append(key)
        while True:
            if len(directions)>1:
                group=choose(ui,'🌍 Направление',{k:k for k in sorted(directions)})
                if not group:break
            else:group=next(iter(directions))
            keys=directions[group]
            by_transport={}
            for key in keys:
                transport=info[key][2] or 'Другие варианты'
                by_transport.setdefault(transport,[]).append(key)
            use_filter=kind=='cascade' and len(by_transport)>1
            while True:
                family=choose(ui,group+' · транспорт',{v:v for v in sorted(by_transport)}) if use_filter else None
                if use_filter and not family:break
                subset=by_transport[family] if family else keys
                def family_order(key):
                    label=info[key][3]
                    return next((i for i,v in enumerate(('AUTO','IPv4','IPv6')) if v in label),3)
                result=variants(group,sorted(subset,key=family_order),True)
                if result:return result
                if not use_filter:break
            if len(directions)==1:break


def create(ui,node):
    while True:
        values=read_addresses(ui,node)
        if not values:return
        local=ui.console.node_label(node)
        while True:
            options={'node':'🖥 Все прямые и каскады '+local,'profile':'🔗 Одно подключение или каскад'}
            if not node:options['client']='📱 На устройстве по подписке'
            target=ui.select_items('Где применять правило?',
                [dict(id=k,label=v) for k,v in options.items()],intro=destination_text(values)+'\nНа ноде — для всех, кто использует выбранные подключения. Обход на устройстве сохранится.')
            if not target:break
            if target=='client':
                done=client(ui,selected=values)
            else:
                done=server(ui,node,selected=values,whole=target=='node',single=target=='profile')
            if done:return


def edit_filters(ui,values):
    mode=choose(ui,'Протокол',{'any':'TCP и UDP','tcp':'TCP','udp':'UDP'})
    if not mode:return
    while True:
        port=ui.prompt('Порты · Enter все · 0 назад: ').strip()
        if port=='0':return
        try:
            network='' if mode=='any' else mode
            filters(port,network)
            values.update(port=port,network=network)
            return
        except ValueError as exc:
            ui.print('⚠ '+str(exc)+' · пример 80,443,8000-8100')


def previous_values(ui,node,rule):
    values=[v.removeprefix('domain:') for v in rule.get('domain') or rule.get('ip',[])]
    if not values:return
    if values[0].startswith(('geoip:','geosite:')):
        values=category_picker(ui,node,values[0])
        if not values:return
    return dict(domains=values,network=rule.get('network') or '',port=str(rule.get('port') or ''))


def draft(ui,node,names,profile,values,targets,select_target,submit,*,target=None,
          locked=False,allow_all=True,client_name=None,options=None):
    """One editable in-memory card. Only the preview path can request a write."""
    if target not in targets:
        if target:ui.print('Прежний выход недоступен. Выберите замену или вернитесь без записи.')
        target=select_target(values)
        if not target:return
    while True:
        topic=client_name or str(ui.console.node_label(node))
        ui.title(('📱 Подписка · ' if client_name else '🖥 Правило · ')+topic)
        ui.print('🎯 '+destination_text(values['domains']))
        ui.print(rule_profile(profile,names,bool(client_name)))
        ui.print(rule_exit(target,targets,options or {}))
        if target in ('dkbox-warp-profile-custom-ru-reserve','dkbox-warp-profile-custom-web-ru-reserve'):
            ui.print('Без RU — другой доступный регион WARP. Страна на других сайтах может отличаться.')
        ui.print((values['network'].upper() or 'TCP и UDP')+' · '+(values['port'] or 'все порты'))
        ui.print('После обновления JSON-подписки' if client_name else '⚠ Применение перезапустит Xray')
        ui.menu('1. 🔍 Проверить перед записью\n2. 🎯 Адрес и поддомены\n3. 🔀 Изменить выход\n4. ⚙ Порты и протокол')
        if not locked:ui.menu('5. 🔗 Изменить подключение')
        if len(values['domains'])>1:ui.menu('6. 📋 Все адреса')
        answer=ui.prompt()
        if answer=='0':return
        if answer=='1':
            if submit(dict(values,profile='' if profile=='*' else profile,target=target)):return True
        elif answer=='2':
            changed=read_addresses(ui,node)
            if changed:
                candidate=dict(values,domains=changed)
                # The egress policy of a peer can differ for YouTube.
                other=select_target(candidate) if not client_name and target not in ('direct','block') and not target.startswith('dkbox-warp-slot-') else target
                if other:values,target=candidate,other
        elif answer=='3':
            target=select_target(values) or target
        elif answer=='4':edit_filters(ui,values)
        elif answer=='5' and not locked:
            profile=profile_picker(ui,names,'Для каких подключений?',allow_all) or profile
        elif answer=='6':
            from report_cards import text
            text(ui,'Адреса правила',[destination_text([v]) for v in values['domains']])


def describe(rule):
    values=rule.get('domain') or rule.get('ip',[])
    return (', '.join(item_label(v) for v in values)+' · '+
            (rule.get('network') or 'TCP и UDP').upper()+' · '+(rule.get('port') or 'все порты'))


def peer_channel(ui,peer):
    import json
    from pathlib import Path
    try:local=json.loads(Path('/etc/dkbox2/management.json').read_bytes())['node']
    except (OSError,ValueError,KeyError,TypeError):local=None
    if local==peer:return True,None
    return peer in ui.peer_nodes(),peer


def exit_picker(ui,node,options,targets,values):
    links=options.get('links')
    if not links:
        return choose(ui,'Куда отправить совпавший трафик',targets)
    entries=links['items']
    slots={'auto':'🔄 Автоматический выбор','ipv4-only':'Только IPv4','ipv6-only':'Только IPv6','node':'Как задано на ноде'}
    local={t:slots.get(t.removeprefix('dkbox-warp-slot-'),v) for t,v in targets.items() if t.startswith('dkbox-warp-slot-')}
    from warp_reserve_health import RULE_REGION
    if RULE_REGION in targets:local[RULE_REGION]=targets[RULE_REGION]
    other={t:v for t,v in targets.items() if t not in ('direct','block') and t not in local and t not in entries and not t.startswith('dkbox-new-')}
    paths={'direct':targets['direct']} if 'direct' in targets else {}
    if local:paths['@warp']=f'☁ WARP на {ui.console.node_label(node)}'
    for peer in sorted({e['peer'] for e in entries.values()} | set(links.get('regional_peers',[]))):
        paths['@peer-'+peer]=f'→ {ui.console.node_label(peer)} · выбрать выход'
    if other:paths['@other']='Другие каналы · нода не подтверждена'
    if 'block' in targets:paths['block']=targets['block']
    while True:
        choice=choose(ui,'Куда направить трафик?',paths)
        if choice is None or choice in ('direct','block'):return choice
        if choice=='@warp':
            tag=choose(ui,'☁ WARP · '+ui.console.node_label(node)+' · доступные режимы',local)
        elif choice=='@other':
            tag=choose(ui,'Каналы без подтверждённой ноды',other)
        else:
            tag=peer_picker(ui,node,choice.removeprefix('@peer-'),targets,values,links)
        if tag or len(paths)==1:return tag


def channel_label(entry,label,tag):
    """Distinguish destination IP from the WARP transport used to reach it."""
    peer=entry['peer'].upper()
    family=entry.get('family')
    if not family:return label.removesuffix(' · '+tag)
    transport=entry.get('transport','')
    via={'direct':'Без WARP','warp-auto':'WARP AUTO','warp':'Через WARP','unknown':'Канал не сверён'}[entry['via']]
    target='Адрес '+peer+' · IPv'+str(family)
    if entry.get('fallback'):target+=' → резерв IPv'+str(entry['fallback'])
    return via+(' · '+transport if transport else '')+'\n'+target


def channel_variant(tag):
    # Display hints only. Never infer IP family, fallback or egress from tags.
    test=re.fullmatch(r'managed-chain-warp-[a-z0-9-]+-t(\d+)-hop-\d+',tag)
    if test:return 'Тест '+test[1]
    parts=[]
    if tag.startswith('managed-chain-users-'):parts.append('По назначению')
    elif tag.startswith('mixed-'):parts.append('Смешанный')
    elif tag.startswith('dkbox-warp-cascade-'):parts.append('Каскад WARP')
    if '-to-' in tag or '-tls-mlkem-' in tag or '-tls-reality-' in tag:parts.append('с XHTTP TLS')
    if '-mlkem-' in tag:parts.append('ML-KEM')
    if '-auto-v' in tag:parts.append('ветка AUTO')
    return ' · '.join(parts)


def channel_options(group,entries):
    rows={k:channel_label(entries[k],v,k) for k,v in group.items()}
    duplicates=Counter(rows.values())
    for k,v in rows.items():
        if duplicates[v]>1 and channel_variant(k):
            rows[k]=v+' · '+channel_variant(k)
    # Preserve the exact identity even for two custom channels with the
    # same properties. Never silently pick the first one.
    duplicates=Counter(rows.values())
    order=Counter()
    for k,v in rows.items():
        if duplicates[v]>1:
            order[v]+=1
            rows[k]=v+' · канал '+str(order[v])+' из '+str(duplicates[v])
    return rows


def rule_profile(profile,names,client=False):
    if not profile or profile=='*':
        return 'Все профили подписки' if client else 'Все прямые и каскады на ноде'
    return 'Профиль · '+re.sub('[🇦-🇿]{2} ', '',profile_info(names[profile])[4])


def rule_exit(tag,targets,options):
    links=options.get('links') or {}
    entry=links.get('items',{}).get(tag)
    if not entry:
        return 'Выход · '+str(targets[tag]).replace('IPV4-ONLY','только IPv4').replace('IPV6-ONLY','только IPv6')
    channel=links.get('channel_titles',{}).get(tag) or channel_label(entry,targets[tag],tag)
    mode=links.get('chosen',{}).get(tag)
    return 'До '+entry['peer'].upper()+' · '+channel+'\nВыход · '+(mode or 'отдельно не проверен')


def traffic_class(values,revision):
    from warp_profiles import YOUTUBE
    from route_geo import Contents,domain_relation
    from route_diagnostic import youtube_revision
    domains=[reference(d).lower() for d in values['domains']]
    bases=[d[7:] for d in YOUTUBE if d.startswith('domain:')]
    if all(d=='geosite:youtube' or any(d.removeprefix('full:')==base or d.endswith('.'+base)
                                      for base in bases) for d in domains):return 'youtube'
    if any('/' in d or d.startswith('geoip:') for d in domains):return 'uncertain'
    if not revision or revision!=youtube_revision():return 'uncertain'
    try:
        db=Contents()
        conditions=[d if d.startswith(('geosite:','full:')) else 'domain:'+d for d in domains]
        hit,full,unknown=domain_relation(db.expand(YOUTUBE),db.expand(conditions))
    except (OSError,ValueError):return 'uncertain'
    if full:return 'youtube'
    if unknown:return 'uncertain'
    return 'mixed' if hit else 'other'


def peer_mode(state,scope):
    if state.get('policy')=='node':return 'node'
    def mode(k):
        kind=state.get(k)
        if kind=='warp' and state.get('regions',{}).get(k,{}).get('preferred')=='RU':
            return 'regional'
        return kind if kind in ('warp','direct') else 'unknown'
    yt,rest=mode('youtube'),mode('other')
    if scope in ('youtube','other'):return mode(scope)
    if yt==rest:return yt
    if scope=='mixed' and yt in ('regional','warp') and rest=='direct':
        return 'split-ru' if yt=='regional' else 'split'
    return 'unknown'


def peer_picker(ui,node,peer,targets,values,links):
    entries=links['items']
    selected={k:v['check'] for k,v in entries.items() if v['peer']==peer}
    checks=list(dict.fromkeys(selected.values()))
    reachable,remote=peer_channel(ui,peer)
    policies={}
    data=None
    if reachable and peer!=node and 0<len(checks)<=256:
        data=ui.read_payload('routing-diagnose',dict(op='egress',peer=peer,nonce=links['nonce'],checks=checks),remote)
        if data:policies=data.get('policies',{})
    scope=traffic_class(values,(data or {}).get('youtube_revision'))
    groups={}
    for tag,key in selected.items():
        if tag in ('dkbox-domain-web-'+peer,'dkbox-domain-auto-'+peer) and scope in ('youtube','mixed'):continue
        if tag=='dkbox-domain-ru-'+peer and scope=='other':continue
        mode=peer_mode(policies.get(key,{}),scope)
        groups.setdefault(mode,{})[tag]=targets[tag]
    if peer in links.get('regional_peers',[]):
        for kind in ('warp','regional','direct','node'):
            if kind not in groups:
                groups['create-'+('ru' if kind=='regional' else kind)]={}
    name=peer.upper()
    labels={'warp':'☁️ Через WARP '+name,
            'regional':'☁️ WARP '+name+' · предпочтительно 🇷🇺 RU',
            'create-warp':'☁️ Через WARP '+name+' · новый канал',
            'create-ru':'☁️ WARP '+name+' · предпочтительно 🇷🇺 RU · новый канал',
            'direct':'🌐 С '+name+' без WARP',
            'create-direct':'🌐 С '+name+' без WARP · новый канал',
            'split':'▶️ YouTube через WARP '+name+', остальное с '+name+' без WARP',
            'split-ru':'▶️ YouTube через WARP '+name+' с приоритетом RU, остальное без WARP',
            'node':'📋 По общим правилам '+name,
            'create-node':'📋 По общим правилам '+name+' · новый канал',
            'unknown':'⚠️ Выход '+name+' не удалось проверить'}
    origin=re.sub('[🇦-🇿]{2} ', '',str(ui.console.node_label(node)))
    while True:
        heading='Выход '+name+' · '+destination_text(values['domains'])
        if scope=='other' and 'regional' not in groups and 'create-ru' not in groups and any(s.get('regions',{}).get('youtube') for s in policies.values()):
            heading+=' · здесь приоритет RU только для YouTube'
        mode=choose(ui,heading,{k:label for k,label in labels.items() if k in groups})
        if not mode:return
        if mode.startswith('create-'):
            kind='region' if mode=='create-ru' else mode.removeprefix('create-')
            tag='dkbox-new-'+kind+'-'+peer
            targets[tag]=labels[mode]+'\nДо '+name+' · XHTTP TLS по IPv4 без WARP'
            if kind=='node':
                targets[tag]+='\nИтоговый выход зависит от правил '+name+', включая блокировки.'
            return tag
        if mode=='unknown':
            if scope=='uncertain':ui.print('Для этого адреса не удалось однозначно определить выход. Выберите проверенный канал.')
            else:ui.print('Нет однозначной проверки канала. Выберите другой выход или проверьте связь с '+name+'.')
            if len(groups)==1:return
            continue
        group=groups[mode]
        intro=labels[mode]
        if mode=='node':
            intro+='\nНа '+name+' нет отдельного правила канала. Возможны блокировка или другой выход.'
        if mode in ('regional','split-ru'):
            intro+='\nРегион по проверкам YouTube. При отказе RU — другой доступный WARP.'
        if mode in ('split','split-ru'):
            intro+='\nЧерез WARP идут только совпадения с YouTube. Остальные адреса — без WARP.'
        intro+='\nТолько созданные каналы. Второй IP показан при подтверждённом резерве.'
        if any(entries[k].get('via')=='warp-auto' for k in group):
            intro+='\nAUTO выбирает WARP, адрес '+name+' указан отдельно.'
        by_transport={}
        for key in group:
            by_transport.setdefault(entries[key].get('transport') or 'Другой транспорт',{})[key]=group[key]
        filtered=len(group)>5 and len(by_transport)>1
        tag=None
        while True:
            if filtered:
                transport=ui.select_items(origin+' → '+name+' · транспорт',
                    [dict(id=k,label=k) for k in sorted(by_transport)],intro=intro)
                if not transport:break
                subset=by_transport[transport]
            else:subset=group
            channels=channel_options(subset,entries)
            if mode in ('regional','split-ru'):
                for k in channels:
                    regions=policies[selected[k]].get('regions',{})
                    sample=regions.get('other' if scope=='other' else 'youtube',{})
                    country=sample.get('observed')
                    if country and sample.get('checked_at'):
                        import time
                        channels[k]+=' · по проверке '+country+' '+time.strftime('%H:%M UTC',time.gmtime(sample['checked_at']))
                    else:channels[k]+=' · регион не подтверждён'
            if filtered:
                channels={k:v.replace(' · '+transport+'\n','\n') for k,v in channels.items()}
            tag=ui.select_items('Между нодами · '+origin+' → '+name+(' · '+transport if filtered else ''),
                [dict(id=k,label=v.replace('\n',' · ')) for k,v in channels.items()],intro=intro)
            if tag or not filtered:break
        if tag:break
    links.setdefault('chosen',{})[tag]=labels[mode]+(' · возможен другой регион WARP' if mode in ('regional','split-ru') else '')
    links.setdefault('channel_titles',{})[tag]=channel_options(subset,entries)[tag]
    return tag


def server(ui,node,edit=None,selected=None,pinned=None,*,whole=False,single=False,copy_from=None):
    options=ui.read_payload('routing-choices',node=node)
    if not options:return
    names=options['profiles']
    if pinned is not None and pinned not in names:
        ui.print('Нет однозначной привязки к этому профилю. Правило не создано.')
        return
    original=edit or copy_from
    if original:
        values=previous_values(ui,node,original)
        if not values:return
    else:
        domains=selected or read_addresses(ui,node)
        if not domains:return
        values=dict(domains=domains,port='',network='')
    if original:
        profile=options.get('bindings',{}).get(original['id']) if original.get('users') else '*'
        if profile not in names and profile!='*':
            ui.print('Профиль правила не удалось определить. Изменения не внесены.')
            return
    elif whole:profile='*'
    elif pinned is not None:profile=pinned
    else:profile=profile_picker(ui,names,'Для каких подключений?',not single)
    if not profile:return
    targets={k:ui.route_label(k,node) if k in ('direct','block') else v for k,v in options['targets'].items()}
    name=edit['id'].removeprefix('dkbox-custom-') if edit else 'scope-'+secrets.token_hex(6)
    def submit(params):
        ui.title('🔎 Проверка · '+str(ui.console.node_label(node)))
        ui.print(rule_profile(params['profile'],names))
        ui.print(rule_exit(params['target'],targets,options))
        ui.print('Остальное · по прежним правилам')
        if params['target'].startswith('dkbox-new-'):
            ui.print('После подтверждения DKBOX подготовит канал. Защитные правила обеих нод сохраняются.')
        if params['target'].startswith('dkbox-new-region-'):
            ui.print('Только совпадения с правилом. Регион оценивается по YouTube и может отличаться для других сайтов.')
            ui.print('Если RU недоступен, используется другой исправный WARP.')
        if params['target'] in (options.get('links') or {}).get('items',{}):
            ui.print('На второй ноде сохраняются её правила и блокировки.')
        if params['target']!='block':
            policy=options.get('ru_policy',{})
            for action,message in [('direct','выход с этой ноды'),('block','блокировка')]:
                subjects=[n for k,n in [('domain','домены'),('ip','IP')] if policy.get(k)==action]
                if subjects:ui.print('Выше по приоритету · '+' и '.join(subjects)+' РФ → '+message)
        if reference(params['domains'][0])=='geosite:youtube':
            ui.print('⚠ Может изменить маршрут YouTube. Резерв WARP здесь не настраивается.')
        result=ui.rpc('routing-edit' if edit else 'routing-add',dict(params,id=name),node,True)
        return bool(result and (result.get('ok') or result.get('queued')))
    target=original['destination'] if original else None
    if target=='dkbox-warp-profile-custom-web-ru-reserve':target='dkbox-warp-profile-custom-ru-reserve'
    if target=='dkbox-warp-profile-custom-web-auto-reserve':target='dkbox-warp-slot-auto'
    return draft(ui,node,names,profile,values,targets,lambda v:exit_picker(ui,node,options,targets,v),submit,
                 target=target,options=options,
                 locked=pinned is not None or not name.startswith('scope-'),
                 allow_all=not (single or (edit and edit.get('users'))))


def explain(ui,node):
    from datetime import datetime
    options=ui.read_payload('routing-diagnose',dict(op='list'),node)
    if not options or not options.get('cores'):
        ui.print('Нет доступных ядер для проверки. Конфигурация управления не подставляется.')
        return
    cores=options['cores']
    unit=choose(ui,'Какое ядро проверить',cores) if len(cores)>1 else next(iter(cores))
    if not unit:return
    profile='*'
    if unit=='dkbox-xray' and options['profiles']:
        profile=profile_picker(ui,options['profiles'],'Подключение для проверки')
        if not profile:return
    query=ui.prompt('Точное имя сайта или IP · 0 назад: ').strip()
    if not query or query=='0':return
    while True:
        port=ui.prompt('Порт · Enter 443 · 0 назад: ').strip() or '443'
        if port=='0':return
        if port.isascii() and port.isdigit() and len(port)<=5 and 1<=int(port)<=65535:break
        ui.print('Укажите один порт от 1 до 65535.')
    network=choose(ui,'Транспорт',{'tcp':'TCP','udp':'UDP'})
    if not network:return
    params=dict(op='trace',unit=unit,profile='' if profile=='*' else profile,
                query=query,port=port,network=network)
    from route_diagnostic import validate
    validate(params)
    while True:
        data=ui.read_payload('routing-diagnose',params,node)
        if not data:return
        if data.get('error'):
            ui.print(data['error'])
            return
        ui.title('🔎 '+query+' · '+network.upper()+'/'+port)
        ui.print(cores[unit]+' · '+data['strategy'])
        ui.print(profile_info(options['profiles'][profile])[4] if profile!='*' else 'Без фильтра по профилю')
        ui.print('📋 Журнал · последние 15 минут · '+data['source'])
        events=sorted(data['events'],key=lambda x:x['last'],reverse=True)
        def event_line(event):
            when=datetime.fromtimestamp(event['last']).strftime('%H:%M:%S')
            return when+' · '+str(event['hits'])+' × '+ui.route_label(event['target'],node)
        if events:
            ui.print(event_line(events[0]))
            ui.print('Последний выбор выхода. Доставка не проверена.')
        else:ui.print('Выход по журналу не подтверждён.')
        if data['limited']:ui.print('Журнал прочитан частично.')
        if data['rules']:
            first=data['rules'][0]
            ui.print('🧭 Прогноз · №'+str(first['number'])+' → '+ui.route_label(first['target'],node))
            if first['uncertain']:ui.print('⚠ Возможное совпадение. Зависит от DNS и условий.')
        else:ui.print('Прогноз · совпадений не найдено.')
        if data.get('geo_error'):ui.print('Не удалось проверить геобазу.')
        hops=[e for e in events if e.get('next')]
        ui.menu('1. 🔄 Обновить')
        if hops:ui.menu('2. 🔗 Сверить переход на следующую ноду')
        ui.menu('3. 📋 Совпадения по правилам')
        if events:ui.menu('4. 🕒 Все найденные события')
        ui.menu('0. Назад · M. Главное меню')
        action=ui.prompt()
        if action=='2' and hops:
            check_next(ui,node,hops,params)
            ui.prompt('Enter — вернуться к первой ноде ')
        elif action in ('3','4'):
            from report_cards import text
            if action=='4':
                text(ui,'🕒 Журнал · '+query,[event_line(e) for e in events])
            else:
                lines=['Проверяется запущенное ядро. Срабатывает первое подходящее правило.']
                if data['categories']:lines.append('Категории · '+', '.join(data['categories']))
                for row in data['rules']:
                    lines.append('№ '+str(row['number'])+' · '+ui.route_label(row['target'],node)+
                        (' · возможно' if row['uncertain'] else ' · если выше нет совпадения'))
                lines.append('Показано '+str(len(data['rules']))+' из '+str(data['count']))
                text(ui,'🧭 Прогноз · '+query,lines)
        elif action!='1':return


def check_next(ui,node,hops,params):
    from datetime import datetime
    from route_diagnostic import validate
    pick='0' if len(hops)==1 else choose(ui,'Переход для проверки',
            {str(i):row['target'] for i,row in enumerate(hops)})
    if pick is None:return
    request=hops[int(pick)]['next']
    if not isinstance(request,dict) or request.get('op')!='next':
        ui.print('Нет подтверждённых данных перехода.')
        return
    validate(request)
    peer=request['peer']
    if (peer==node or
            any(request[k]!=params[k] for k in ('query','network','port'))):
        ui.print('Данные проверки изменились. Обновите журнал.')
        return
    reachable,remote=peer_channel(ui,peer)
    if not reachable:
        ui.print('Нет канала управления с '+peer.upper()+'. Выход не подтверждён.')
        return
    data=ui.read_payload('routing-diagnose',request,remote)
    if not data:return
    if data.get('error'):
        ui.print(data['error'])
        return
    ui.title(f"🔗 {ui.console.node_label(node)} → {ui.console.node_label(peer)} · {params['query']}")
    ui.print('Вход второй ноды совпал · '+data['source'])
    ui.print('Ищем тот же адрес, порт и протокол в пределах 5 секунд.')
    for event in data['events']:
        ui.print(datetime.fromtimestamp(event['last']).strftime('%H:%M:%S')+' · '+
                 str(event['hits'])+' × '+ui.route_label(event['target'],peer))
    if data['events']:
        ui.print('Общий канал может обслуживать несколько клиентов. Совпадение не доказывает доставку конкретного запроса.')
    else:
        ui.print('События на второй ноде не совпали. Итоговый выход не подтверждён.')
    if data['limited']:ui.print('Журнал прочитан частично.')
    for rule in data['rules'][:4]:
        ui.print('По правилам № '+str(rule['number'])+' · '+ui.route_label(rule['target'],peer)+
                 (' · возможно' if rule['uncertain'] else ' · если нет совпадения выше'))


def refresh_notice(result):
    note={'standalone':'Подписка доступна на этой ноде.',
          'requested':'Запрошена синхронизация копий. Завершение ещё не подтверждено.',
          'inactive':'Таймер копирования выключен. Проверьте копии подписок.',
          'unconfirmed':'Запрос копирования не подтверждён. Проверьте плановую синхронизацию.'}
    return (note.get(result.get('subscription_sync'),'Проверьте синхронизацию подписок.')+
            ' Клиент получит изменения при следующем обновлении. Рекомендуемый интервал — 1 час. '
            'Для немедленного обновления нажмите ↻ после синхронизации. Может понадобиться переподключение.')


def client(ui,selected=None):
    from pathlib import Path
    if Path('/etc/dkbox2/cluster-console.json').is_file():
        import cluster_menu
        cfg=cluster_menu.settings()
        primary=cluster_menu.local(cfg,'status')['state']['primary']
        if primary!=cfg['node']:
            ui.print('Изменение подписок выполняет '+primary.upper())
            if ui.prompt('1 — открыть консоль управления · 0 назад: ')=='1':
                cluster_menu.open_console(cfg)
            return
    users=ui.read_payload('users-list')
    if users is None:
        return
    scopes={'all':'Все подписки'}
    scopes.update({('@owner' if u.get('role')=='owner' else 'user-'+u['id']):u['name'] for u in users})
    scope=choose(ui,'📱 Чья подписка?',scopes)
    if not scope:
        return
    while True:
        state=ui.read_payload('client-route-list',dict(scope=scope,op='list'))
        if not state:
            return
        names={p['id']:p['label'] for p in state['profiles']}
        def label(r):
            rule=r['rule']
            values=rule.get('domain') or rule.get('ip') or []
            address=(item_label(values[0]) if values else 'Все адреса')+(' +'+str(len(values)-1) if len(values)>1 else '')
            profile=profile_info(names[r['profile']])[4] if r['profile'] in names else ('профиль недоступен' if r['profile'] else 'все профили')
            return ('🟢 ' if r['enabled'] else '⏸ ')+address+' → '+DEST[rule['outboundTag']]+' · '+profile
        choices={'add':'➕️ Добавить правило'}
        if state['undo']:choices['undo']='↩ Отменить последнюю правку'
        choices.update({r['id']:label(r) for r in state['rows']})
        pick='add' if selected else ui.select_items('📱 '+scopes[scope],
            [dict(id=k,label=v) for k,v in choices.items()],
            intro='Правил · '+str(len(state['rows']))+' · после обновления подписки')
        if not pick:return
        params=dict(scope=scope,expected=state['revision'])
        if pick not in ('add','undo'):
            row=next(r for r in state['rows'] if r['id']==pick)
            actions={'edit':'✏️ Изменить','toggle':'⏸ Отключить' if row['enabled'] else '▶️ Включить',
                     'details':'📋 Все условия','remove':'🗑 Удалить'}
            op=ui.select_items('📱 '+scopes[scope],[dict(id=k,label=v) for k,v in actions.items()],
                               intro=label(row)+'\n'+((row['rule'].get('network') or 'TCP и UDP').upper())+' · '+(row['rule'].get('port') or 'все порты'))
            if op=='details':
                from report_cards import text
                rule=row['rule']
                text(ui,'📱 Условия на устройстве',[label(row)]+[item_label(x) for x in rule.get('domain') or rule.get('ip',[])])
                continue
            if not op:continue
            params.update(op=op,id=pick)
        def submit(fields):
            update=dict(params,**fields)
            plan=ui.read_payload('client-route-plan',update)
            if plan is None:return False
            ui.title('🔎 '+scopes[scope]+' · проверка')
            for note in plan.get('advice',[]):ui.print('⚠ '+note)
            for key,title in [('before','Было'),('after','Будет')]:
                for item in plan[key]:ui.print(title+' · '+label(item))
            ui.print('Подписок в области действия · '+str(plan['subscriptions']))
            if update.get('target')=='proxy':
                ui.print('Защита РФ и маршрут YouTube имеют приоритет. Обход приложений сохраняется.')
            if update.get('domains',[''])[0].startswith(('geoip:','geosite:')):
                ui.print('Состав категории зависит от базы клиента.')
            result=ui.rpc('client-route-apply',update,mutation=True,display=False)
            if result and result.get('ok'):
                ui.print('✅ Сохранено. '+refresh_notice(result))
                return True
            if result:ui.print('Не удалось записать правила. Проверьте журнал операций.')
            return False
        if pick=='undo':
            submit(dict(op='undo'))
        elif pick!='add' and params['op']!='edit':
            submit({})
        else:
            if pick=='add':
                domains=selected or read_addresses(ui,None)
                if not domains:continue
                values=dict(domains=domains,port='',network='')
                profile='*'
                dest=None
                params['op']='add'
            else:
                values=previous_values(ui,None,row['rule'])
                if not values:continue
                profile=row['profile'] or '*'
                if profile!='*' and profile not in names:
                    ui.print('Недоступен исходный профиль. Изменение отменено.')
                    continue
                dest=row['rule']['outboundTag']
            done=draft(ui,None,names,profile,values,DEST,lambda v:choose(ui,'Как отправить трафик?',DEST),
                       submit,target=dest,client_name=scopes[scope])
            if selected:return done
