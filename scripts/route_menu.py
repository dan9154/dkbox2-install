"""Interactive routing forms. All writes go through the management audit."""
import secrets
import re
from collections import Counter
from route_policy import DEST, addresses, filters


def choose(ui,title,items,**kwargs):
    return ui.select_items(title,[dict(id=k,label=v) for k,v in items.items()],**kwargs)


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
    ui.title('🎯 Для какого сайта или сервиса?')
    ui.print('Введите домен, ссылку, IP или название сервиса.')
    ui.print('Например example.org или Ютуб. Затем выберите, для кого действует правило.')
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


def test_caption(number,direction):
    """Names of the historical templates, not a measurement of current traffic."""
    names=[re.sub('[🇦-🇿]','',n).strip() for n in direction.split(' → ')]
    if len(names)!=2:return ''
    start,end=names
    return {1:f'YouTube через WARP {start}, резерв {end}',
            2:f'Только YouTube через WARP {end}',
            3:f'YouTube через WARP {start}, остальное через WARP {end}',
            4:f'WARP между нодами и на {end}',
            5:'WARP только между нодами',
            6:f'Между нодами WARP, YouTube через WARP {end}',
            7:f'YouTube через WARP {end} · IPOnDemand',
            8:f'YouTube через WARP {end}, резерв {start}'}.get(number,'')


def profile_picker(ui,names,heading,allow_all=True,*,diagnostic=False):
    """Navigate by type, direction, transport, then variant. Keep real IDs."""
    info={k:profile_info(v) for k,v in names.items()}
    all_label='Все прямые и каскады'
    def variants(title,keys,compact=False):
        labels={k:info[k][3 if compact else 4] or names[k] for k in keys}
        if diagnostic and compact:
            for key,label in labels.items():
                match=re.fullmatch(r'ТЕСТ (\d+)',label)
                if match and (hint:=test_caption(int(match[1]),info[key][1])):labels[key]+=' · '+hint
        duplicates=Counter(labels.values())
        for k,v in labels.items():
            if duplicates[v]>1:labels[k]=names[k]
        duplicates=Counter(labels.values())
        items={k:v if duplicates[v]==1 else v+' · вариант '+str(i) for i,(k,v) in enumerate(labels.items(),1)}
        if diagnostic and compact and all(info[k][0]=='tests' for k in keys):
            return choose(ui,title,items,intro='Показаны исходные схемы. Фактический выход виден, если есть запись в журнале.')
        return choose(ui,title,items)
    # Direction is the user's choice. A cloud in the subscription title is
    # only a label, never proof of a particular route.
    for key,(kind,direction,transport,summary,compact) in info.items():
        if kind=='warp':info[key]=('cascade',direction,transport,'☁️ '+summary,compact)
    kinds={'direct':'📱 Прямые подключения','cascade':'🔗 Каскады по направлению',
           'tests':'🧪 Тесты WARP','other':'📂 Прочие подключения'}
    if diagnostic:
        kinds['segment']='🔎 Выходные участки на этом сервере'
        for key in info:
            if key.startswith('@exit:'):
                info[key]=('segment','Выходные участки','',names[key],names[key])
    available={k:v for k,v in kinds.items() if any(r[0]==k for r in info.values())}
    if not available or (len(available)==1 and len(info)<=5 and len({r[1] for r in info.values()})==1 and 'segment' not in available):
        labels={k:r[4] for k,r in info.items()}
        if len(set(labels.values()))!=len(labels):labels=names
        return choose(ui,heading,{**({'*':all_label} if allow_all else {}),**labels})
    counts=Counter(r[0] for r in info.values())
    available={k:v+' · '+str(counts[k]) for k,v in available.items()}
    while True:
        choices={'*':all_label} if allow_all else {}
        choices.update(available)
        choices['find']='🔎 Поиск по всем подключениям'
        kind=choose(ui,heading,choices)
        if not kind or kind=='*':return kind
        if kind=='find':
            while True:
                query=ui.prompt('Например DE WS IPv4 или DE тест 2 · 0 назад: ').strip()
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
                group=choose(ui,'🌍 Направление',{k:k+' · '+str(len(directions[k])) for k in sorted(directions)})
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
                    test=re.search(r'(?:ТЕСТ|СХЕМА)\s+(\d+)',label)
                    if kind=='tests' and test:return int(test[1])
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
            options={'node':'🖥 Все прямые и каскады · '+local,'profile':'🔗 Один каскад или прямой профиль'}
            if not node:options['client']='📱 На устройстве · выбор подписки'
            target=ui.select_items('На кого повлияет правило?',
                [dict(id=k,label=v) for k,v in options.items()],intro='🎯 '+destination_text(values)+
                '\nНа сервере — для всех пользователей выбранных подключений.'+
                ('\nБез VPN — на устройстве.' if not node else ''))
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


def select_extra_nodes(ui,node,extra):
    role=ui.routing_role()
    base=node or role.get('node')
    nodes=ui.route_nodes(role)
    if base not in nodes:raise ValueError('Выбранная нода больше не входит в схему')
    items=[dict(id=n,label=ui.console.node_label(n)) for n in nodes if n!=base]
    selected=ui.select_items('🌍 Дополнительные ноды',items,multiple=True,selected=extra,
        intro='Уже выбрана '+base.upper()+'. На каждой ноде будет своё правило и свой выход в интернет.')
    return extra if selected is None else selected


def apply_nodes(ui,node,extra,params):
    import subprocess
    role=ui.routing_role()
    here=role['node']
    nodes=[node or here,*extra]
    if (len(set(nodes))!=len(nodes) or not set(nodes)<=set(ui.route_nodes(role))
            or params['target']!='direct' or params['profile']):
        raise ValueError('Проверьте состав нод и область правила')
    pending={}
    applied=[]
    failed=(OSError,ValueError,RuntimeError,subprocess.SubprocessError)
    def send(n,request):
        return ui.send_request(request,None if n==here else n)
    request=dict(action='routing-add',params=params)
    try:
        for n in nodes:
            ui.print('🔎 Проверка · '+n.upper())
            preview=send(n,dict(request,phase='preview'))
            if not preview or not preview.get('token'):
                ui.print('Не прошла проверка на '+n.upper()+'. Изменений нет.')
                if preview:ui.show(preview,'routing-add')
                return False
            pending[n]=preview['token']
            after=preview.get('detail',{}).get('after') or {}
            if (after.get('destination')!='direct' or after.get('users')!=0
                    or bool(after.get('regional_exception'))!=params.get('regional_exception',False)):
                ui.print('Нода '+n.upper()+' не подтвердила область или приоритет. Изменений нет.')
                return False
            ui.show(dict(preview,display_node=None if n==here else n),'routing-add')
        ui.print('⚠ Xray перезапустится по очереди · '+' → '.join(n.upper() for n in nodes))
        ui.print('При ошибке остановимся. Уже применённые правила останутся на своих нодах.')
        if not ui.confirm_operation('Применить правило на выбранных нодах'):return False
        for n in nodes:
            ui.print('⚠ Применение и перезапуск Xray · '+n.upper())
            result=send(n,dict(request,phase='apply',token=pending.pop(n)))
            if not result or not result.get('ok'):
                ui.print('Не подтверждено на '+n.upper()+'. Проверьте историю операций.')
                break
            applied.append(n)
            ui.print('✅ Правило применено · '+n.upper())
    except failed:
        ui.print('Проверка или применение прервано на '+n.upper()+'. Сверьте историю операций.')
    finally:
        for untouched,token in pending.items():
            try:
                reply=send(untouched,dict(action='operation-cancel',token=token))
                if not reply or reply.get('state')!='cancelled':ui.print('Проверьте отмену · '+untouched.upper())
            except failed:ui.print('Нет ответа при отмене · '+untouched.upper())
        if applied:ui.print('Применено · '+', '.join(a.upper() for a in applied))
    # Do not offer a blind repeat of the same write after partial success.
    return bool(applied)


def draft(ui,node,names,profile,values,targets,select_target,submit,*,target=None,
          locked=False,allow_all=True,client_name=None,options=None,edit=None):
    """One editable in-memory card. Only the preview path can request a write."""
    if target not in targets:
        if target:ui.print('Прежний выход недоступен. Выберите замену или вернитесь без записи.')
        target=select_target(values)
        if not target:return
    regional=bool(edit and edit.get('regional_exception'))
    extra=[]
    while True:
        direct=not client_name and target=='direct'
        priority=direct and all((options or {}).get('ru_policy',{}).get(k)=='block' for k in ('domain','ip'))
        multi=direct and not edit and profile=='*' and allow_all and hasattr(ui,'routing_role') and ui.routing_role().get('role')=='primary'
        if not priority:regional=False
        if not multi:extra=[]
        topic=client_name or str(ui.console.node_label(node))
        if extra:topic+=' + '+', '.join(n.upper() for n in extra)
        ui.title(('📱 Подписка · ' if client_name else '🖥 Правило · ')+topic)
        ui.print('🎯 '+destination_text(values['domains']))
        ui.print(rule_profile(profile,names,bool(client_name)))
        ui.print('Выход с каждой выбранной ноды' if extra else rule_exit(target,targets,options or {}))
        if priority:
            ui.print('🔓 Выбранным адресам разрешён выход даже при совпадении с РФ' if regional else '🛡 Блокировка РФ выше этого правила')
        if target in ('dkbox-warp-profile-custom-ru-reserve','dkbox-warp-profile-custom-web-ru-reserve'):
            ui.print('Без RU — другой доступный регион WARP. Страна на других сайтах может отличаться.')
        ui.print((values['network'].upper() or 'TCP и UDP')+' · '+(values['port'] or 'все порты'))
        ui.print('Остальной трафик идёт по прежним правилам.')
        ui.print('Вступит в силу после обновления подписки в совместимом приложении.' if client_name else '⚠ После подтверждения Xray перезапустится. Соединения могут прерваться.')
        ui.menu('1. 🔍 Проверить без применения\n2. 🎯 Изменить адрес или охват\n3. 🔀 Изменить выход\n4. ⚙ Порты и протокол')
        if not locked:ui.menu('5. 🔗 Изменить подключение')
        if len(values['domains'])>1:ui.menu('6. 📋 Все адреса')
        if priority:ui.menu('7. 🛡 Приоритет и исключение для РФ')
        if multi:ui.menu('8. 🌍 Выбрать несколько нод')
        answer=ui.prompt()
        if answer=='0':return
        if answer=='1':
            params=dict(values,profile='' if profile=='*' else profile,target=target)
            if regional or (edit and edit.get('regional_exception')):params['regional_exception']=regional
            if extra:params['extra_nodes']=extra
            if submit(params):return True
        elif answer=='7' and priority:
            picked=choose(ui,'Приоритет правила',{'normal':'🛡 Стандартный · сохранить блокировку РФ',
                'allow':'🔓 Исключение · разрешить совпадения с РФ'},
                intro='Исключение действует только для условий правила.\nДомен учитывается, если нода видит имя. Запрос по IP без имени требует отдельного правила для IP.')
            if picked:regional=picked=='allow'
        elif answer=='8' and multi:
            extra=select_extra_nodes(ui,node,extra)
        elif answer=='2':
            changed=read_addresses(ui,node)
            if changed:
                regional=False
                candidate=dict(values,domains=changed)
                # The egress policy of a peer can differ for YouTube.
                other=select_target(candidate) if not client_name and target not in ('direct','block') and not target.startswith('dkbox-warp-slot-') else target
                if other:values,target=candidate,other
        elif answer=='3':
            target=select_target(values) or target
        elif answer=='4':edit_filters(ui,values)
        elif answer=='5' and not locked:
            new_profile=profile_picker(ui,names,'Для каких подключений?',allow_all) or profile
            if profile!=new_profile:regional=False
            profile=new_profile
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
        choice=choose(ui,'Куда направить трафик?',paths,
            intro=('🎯 '+destination_text(values['domains'])+'\n' if values else '')+'Вход через '+str(ui.console.node_label(node))+
            '. Выберите выход в интернет или блокировку.'+
            ('\nДля другой ноды затем выберите, нужен ли там WARP.' if entries else ''))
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
        label=str(targets[tag]).replace('IPV4-ONLY','только IPv4').replace('IPV6-ONLY','только IPv6')
        return label if tag in ('direct','block') else 'Выход · '+label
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


def server(ui,node,edit=None,selected=None,pinned=None,*,whole=False,single=False,copy_from=None,warp_auto=False):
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
        if pinned is not None and profile!=pinned:
            ui.print('Область правила изменилась. Выберите правило заново.')
            return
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
        extra=params.pop('extra_nodes',[])
        if extra:return apply_nodes(ui,node,extra,dict(params,id=name))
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
        if params.get('regional_exception'):
            ui.print('🔓 При совпадении разрешён выход до блокировки РФ.')
        elif params['target']!='block':
            policy=options.get('ru_policy',{})
            for action,message in [('direct','выход с этой ноды'),('block','блокировка')]:
                subjects=[n for k,n in [('domain','домены'),('ip','IP')] if policy.get(k)==action]
                if subjects:ui.print('Выше по приоритету · '+' и '.join(subjects)+' РФ → '+message)
        if reference(params['domains'][0])=='geosite:youtube':
            ui.print('⚠ Может изменить маршрут YouTube. Резерв WARP здесь не настраивается.')
        result=ui.rpc('routing-edit' if edit else 'routing-add',dict(params,id=name),node,True)
        return bool(result and (result.get('ok') or result.get('queued')))
    target=original['destination'] if original else None
    if warp_auto:
        target='dkbox-warp-slot-auto'
        if target not in targets:
            ui.print('WARP AUTO недоступен на входной ноде. Правило не создано.')
            ui.prompt('Enter — назад: ')
            return
    if target=='dkbox-warp-profile-custom-web-ru-reserve':target='dkbox-warp-profile-custom-ru-reserve'
    if target=='dkbox-warp-profile-custom-web-auto-reserve':target='dkbox-warp-slot-auto'
    return draft(ui,node,names,profile,values,targets,lambda v:exit_picker(ui,node,options,targets,v),submit,
                 target=target,options=options,edit=edit,
                 locked=pinned is not None or not name.startswith('scope-'),
                 allow_all=not (single or (edit and edit.get('users'))))


def route_target(ui,node,value):
    """Old peers can still return internal Xray tags. Do not infer a country from a name."""
    value=str(value)
    if value.startswith(('Группа выходов ·','Повторный выбор маршрута ·')):
        return 'автовыбор выхода, нода не определена'
    if value.startswith('Между нодами'):return 'Переход между нодами, сервер не определён'
    if value.startswith('→ ') and value.count(' · ')>=3:
        value=value.rsplit(' · ',1)[0]
    if value.startswith('→ '):return 'До '+value[2:]
    if value in ('direct','block') or value.startswith(('dkbox-warp-slot-','dkbox-warp-profile-custom-')):
        return ui.route_label(value,node)
    if re.fullmatch(r'[\w.-]+',value,re.ASCII):
        return 'выход не удалось определить'
    return value


def rule_summary(ui,node,data,details=False):
    rules=data.get('rules') or []
    if not rules:return ['Подходящего правила не найдено.']
    first=rules[0]
    def target(row):return route_target(ui,node,row['target'])
    if not first['uncertain']:
        return ['По настройкам · '+target(first),'Совпало правило № '+str(first['number'])]
    normal=None
    for row in rules:
        if not row['uncertain']:break
        if row.get('condition')=='resolved':
            normal=row
            break
    lines=[]
    if normal:
        path=target(normal)
        if path.startswith('До '):
            peer,_,link=path[3:].partition(' · ')
            lines.append('🧭 Обычный путь до '+peer+' · правило №'+str(normal['number']))
            if link:lines.append('Между нодами · '+link)
            lines.append('Правила выхода на '+peer+' здесь не проверены.')
        else:
            lines.append('🧭 Обычный путь · '+path)
        lines.append('IP сайта не проверен. Возможны исключения.')
    elif any(r.get('condition')=='ip' for r in rules):
        lines.append('Выбор зависит от IP сайта и условий правил.')
    else:lines.append('Точный выход не определён. Нужна запись о запросе.')
    if details:
        lines+=['','Почему результат может отличаться']
        conditions={r.get('condition') for r in rules if r['uncertain']}
        if conditions.intersection(('ip','ru_ip','private')):
            lines.append('• IP сайта проверяется отдельно. Эта проверка не запрашивает его у DNS.')
        if conditions.intersection(('category','ru_site','youtube')):
            lines.append('• Для отдельных категорий сайтов есть исключения. Их совпадение не подтверждено.')
        if 'other' in conditions or None in conditions:
            lines.append('• Часть условий известна только при подключении.')
        definite=next((r for r in rules if not r['uncertain']),None)
        if definite and not normal:
            lines.append('Если условия выше не сработают · '+target(definite))
        if data.get('count',len(rules))>len(rules):
            lines.append('В ответе только часть правил. Путь может быть неполным.')
    return lines


def test_scheme(options,unit,profile,caption):
    """Keep the historical template separate from the current node's rules."""
    rows=[r for r in options.get('tests',{}).get(unit,[]) if r['profile']==profile and r.get('peer')]
    if len(rows)!=1:return []
    row=rows[0]
    direction=profile_info(caption)[1]
    hint=test_caption(row['number'],direction)
    if not hint:return []
    lines=['☁ По шаблону ТЕСТА '+str(row['number'])+' · '+hint]
    if row['number'] in (1,2,6,7,8):
        lines.append('Остальные сайты · '+row['peer'].upper()+' → интернет без WARP на выходе')
    return lines


def compare_protocols(ui,node,params,data,caption,scheme):
    from report_cards import text
    from route_diagnostic import validate
    other=dict(params,network='udp' if params['network']=='tcp' else 'tcp')
    validate(other)
    second=ui.read_payload('routing-diagnose',other,node)
    if not second or second.get('error'):
        return text(ui,'TCP и UDP',[(second or {}).get('error') or 'Не удалось получить правила второго протокола.'])
    if data.get('stamp')!=second.get('stamp'):
        return text(ui,'TCP и UDP',['За время проверки настройки изменились. Обновите проверку.'])
    pair={params['network']:data,other['network']:second}
    lines=[caption,'Правила выбранной ноды · порт '+params['port']]
    summaries={k:rule_summary(ui,node,v) for k,v in pair.items()}
    if summaries['tcp']==summaries['udp']:
        lines+=['','TCP и UDP · одинаковая оценка',*summaries['tcp']]
    else:
        for proto in ('tcp','udp'):
            lines+=['',proto.upper(),*summaries[proto]]
    for proto in ('tcp','udp'):
        result=pair[proto]
        if result.get('geo_error'):lines.append('⚠ '+proto.upper()+' · категории адресов не проверены.')
    lines+=['',*scheme,'Сравниваются настройки. Доставка трафика до сайта не проверяется.']
    text(ui,'TCP и UDP · '+params['query'],lines)


def preview_exit(ui,request,origin):
    """Optional sanitized lab fixture for a peer running the previous inspector.

    Never ship a fixture in the package. Check both runtime revisions before
    replay and use only the local isolated runner, never a stored outbound.
    """
    import json,time,stat
    from pathlib import Path
    import route_diagnostic as diagnostic
    path=Path(__file__).with_name('route-preview.json')
    if not path.is_file() or request['op']!='forecast-next':return
    if path.is_symlink() or path.stat().st_uid!=0 or stat.S_IMODE(path.stat().st_mode)!=0o600:return
    snapshot=json.loads(path.read_bytes())
    if any(snapshot[k]!=request[k] for k in ('unit','peer')) or snapshot['origin']!=origin['node']:return
    stale={'error':'Копия правил устарела. Для расчёта обновите диагностику на выходе.'}
    if not 0<=time.time()-snapshot['created']<86400 or snapshot['stamp']!=origin.get('stamp'):return stale
    host=request['query'].lower().rstrip('.')
    records=diagnostic.forecast_addresses(host)
    rows=[]
    for frame in snapshot['frames']:
        check=dict(op='trace',unit=frame['unit'],profile='',query=host,port=request['port'],network=request['network'])
        diagnostic.validate(check)
        remote=ui.read_payload('routing-diagnose',check,request['peer'])
        if not remote or remote.get('can_forecast'):return
        if remote.get('stamp')!=frame['stamp']:return stale
        mock,numbers=diagnostic.replay_config({'routing':frame['routing']},'entry',set(),host,records)
        chosen=diagnostic.replay_rule(mock,numbers,host,request['port'],request['network'])
        rows.append(dict(number=chosen,kind=frame['kinds'][str(chosen)]))
    return dict(node=request['peer'],addresses=len(records),literal=records==[host],rows=rows,preview=True)


def forecast_lines(ui,node,params):
    import subprocess
    from route_diagnostic import validate
    request=dict(params,op='forecast')
    remote=node
    seen=[]
    steps=[]
    origin=None
    def stop(message):
        return ['⚠ Расчёт неполный · '+message,*steps]
    for _ in range(6):
        try:
            validate(request)
            result=preview_exit(ui,request,origin) if len(seen)==1 and not node and remote else None
            if result is None:result=ui.read_payload('routing-diagnose',request,remote)
        except (RuntimeError,KeyError,IndexError,TypeError,ValueError,OSError,subprocess.SubprocessError):
            result=None
        if not result:
            return stop('Нет ответа. Проверьте связь и версию диагностики на '+(remote or 'этой ноде').upper()+'.')
        if result.get('error'):return stop(result['error'])
        here=result.get('node','')
        if (not re.fullmatch('[a-z][a-z0-9-]{0,20}',here) or
                remote and here!=remote or request.get('peer',here)!=here or here in seen):
            return stop('Не удалось подтвердить ноду или обнаружен повторный переход.')
        seen.append(here)
        if len(seen)==1:origin=result
        rows=result.get('rows',[])
        if not rows:return stop('Нет однозначного правила.')
        labels={'direct':'в интернет без WARP','warp':'в интернет через WARP',
                'block':'блокировка','hop':'к следующей ноде','unknown':'выход не определён'}
        if result.get('preview'):
            steps.append(here.upper()+' · копия правил, версия сверена с нодой. DNS и категории входной ноды.')
        elif not result.get('literal'):
            steps.append(here.upper()+' · адресов по DNS ноды — '+str(result['addresses']))
        for i,row in enumerate(rows,1):
            number='правило №'+str(row['number']) if row['number'] else 'по умолчанию'
            prefix=here.upper()+(' · выход '+str(i) if len(rows)>1 else '')
            steps.append(prefix+' · '+number+' → '+labels.get(row['kind'],labels['unknown']))
            if row.get('link'):steps.append(row['link'])
        kinds={r['kind'] for r in rows}
        if len(kinds)!=1:return stop('На выходах разные правила. Активный выход неизвестен.')
        kind=rows[0]['kind']
        if kind in ('warp','direct','block'):
            path=' → '.join(n.upper() for n in seen)
            end={'direct':'интернет без WARP на выходе','warp':'WARP '+here.upper()+' → интернет','block':'заблокировано'}[kind]
            return ['🧭 По правилам · '+path+' → '+end,'',*steps]
        if kind!='hop' or len(rows)!=1:return stop('Выход нельзя определить однозначно.')
        following=rows[0].get('next',{})
        if (following.get('op')!='forecast-next' or
                any(following.get(k)!=params[k] for k in ('unit','network','query','port'))):
            return stop('Данные перехода изменились.')
        try:validate(following)
        except ValueError:return stop('Не удалось подтвердить переход.')
        peer=following['peer']
        if peer in seen:return stop('Обнаружен повторный переход.')
        reachable,remote=peer_channel(ui,peer)
        if not reachable:return stop('Нет канала управления с '+peer.upper()+'.')
        request=following
    return stop('Слишком много переходов.')


def forecast_report(ui,node,params,caption):
    from report_cards import text
    lines=forecast_lines(ui,node,params)
    lines+=['',caption,'Обычный запрос через VPN. DNS системы может отличаться от DNS клиента и Xray.',
            'Расчёт в изоляции. Сайт не открывался. Фактический сеанс и состояние резерва не измерены.']
    text(ui,params['query']+' · '+params['network'].upper()+'/'+params['port'],lines)


def check_address(raw):
    from urllib.parse import urlsplit
    from route_services import normalize
    value=raw.strip()
    if value.lower().startswith(('http://','https://')):
        parsed=urlsplit(value)
        if not parsed.hostname or parsed.username is not None:raise ValueError('Укажите адрес без логина.')
        port=str(parsed.port if parsed.port is not None else (80 if parsed.scheme=='http' else 443))
        value=parsed.hostname
    else:port='443'
    if '/' in value or not 1<=int(port)<=65535:raise ValueError('Укажите один домен или IP.')
    return normalize(value).split('/')[0],port


def diagnostic_profiles(options,node):
    """Display connections together, keeping each diagnostic binding separate."""
    from operator_console import node_label
    from route_diagnostic import MAIN
    profiles=dict(options.get('profiles',{})) if MAIN in options['cores'] else {}
    bindings={k:(MAIN,k) for k in profiles}
    for unit,items in options.get('tests',{}).items():
        if unit not in options['cores'] or unit==MAIN:continue
        for row in items:
            peer=row['peer']
            if peer:
                key=row.get('connection') or '@test:'+unit+':'+row['profile']
                if key in bindings:continue
                label='🧪 WARP '+node_label(node)+' → '+node_label(peer)+' · ТЕСТ '+str(row['number'])
            else:
                key='@exit:'+unit
                label='ТЕСТ '+str(row['number'])+' · '+('дополнительный выход' if unit=='dkbox2-t8-green' else 'выход')+' на '+node_label(node)
            profiles[key]=label
            bindings[key]=(unit,row['profile'])
    # Older agents only identify a process. Do not infer the cascade direction.
    if 'tests' not in options:
        for unit,label in options['cores'].items():
            if unit!=MAIN:
                key='@exit:'+unit
                profiles[key]=label+' · участок на '+node_label(node)
                bindings[key]=(unit,'')
    return profiles,bindings


def path_actions(data,hops,can_compare,port):
    actions=[]
    if data.get('can_forecast'):actions.append(('forecast','🧭 Рассчитать весь путь с проверкой DNS'))
    if hops:actions.append(('next','🔗 Найти запрос на следующей ноде'))
    if can_compare:actions.append(('profile','🔀 Этот же сайт через другое подключение'))
    actions.append(('protocols','⇄ Сравнить TCP и UDP · порт '+port))
    actions.append(('why','📋 Какие правила влияют на выбор'))
    if data['events']:actions.append(('events','🕒 Все записи за 15 минут'))
    actions.append(('settings','⚙ Изменить протокол или порт'))
    actions.append(('refresh','🔄 Обновить проверку'))
    return {str(i):action for i,action in enumerate(actions,1)}


def explain(ui,node,selected_profile=None):
    from datetime import datetime
    from route_diagnostic import validate
    options=ui.read_payload('routing-diagnose',dict(op='list'),node)
    if options is None:return
    if not options.get('cores'):
        ui.print('Не удалось получить список подключений для проверки. Проверьте состояние ноды.')
        return
    profiles,bindings=diagnostic_profiles(options,node)
    if not profiles:
        ui.print('Не удалось связать подключения с работающим Xray. Проверка всех пользователей сразу не покажет ваш путь.')
        return
    while True:
        if selected_profile is not None and selected_profile not in bindings:
            ui.print('Не удалось сопоставить этот профиль с работающим подключением. Проверьте версию меню на входной ноде.')
            return
        picked=selected_profile or profile_picker(ui,profiles,f'🔎 Путь до сайта · {ui.console.node_label(node)}',False,diagnostic=True)
        if not picked:return
        unit,profile=bindings[picked]
        caption=profile_info(profiles[picked])[4]
        ui.title('🔎 Проверить путь до сайта')
        ui.print(caption)
        if picked.startswith('@exit:'):ui.print('Проверяется только этот участок. Для всего каскада начните с входной ноды.')
        ui.print('Сверим правила и журнал за 15 минут. Запрос на сайт не отправляется.')
        while True:
            raw=ui.prompt('Домен, IP или ссылка · 0 назад: ').strip()
            if not raw or raw=='0':break
            try:
                query,port=check_address(raw)
                params=dict(op='trace',unit=unit,profile=profile,query=query,port=port,network='tcp')
                validate(params)
                break
            except ValueError:
                ui.print('Введите имя сайта, например example.org, или один IP.')
        if raw and raw!='0':break
        if selected_profile is not None:return
    while True:
        data=ui.read_payload('routing-diagnose',params,node)
        if not data:return
        if data.get('error'):
            ui.print(data['error'])
            return
        ui.title('🔎 '+query+' · '+params['network'].upper()+'/'+params['port'])
        ui.print(caption)
        scheme=test_scheme(options,unit,profile,profiles[picked])
        events=sorted(data['events'],key=lambda x:x['last'],reverse=True)
        def event_line(event):
            when=datetime.fromtimestamp(event['last']).strftime('%H:%M:%S')
            return when+' · '+str(event['hits'])+' × '+route_target(ui,node,event['target'])
        if events:
            ui.print('📋 Последняя запись за 15 минут')
            ui.print(event_line(events[0]))
            ui.print('Виден выбор выхода. Ответ сайта не проверялся.')
        else:
            for line in rule_summary(ui,node,data):ui.print(line)
            disabled='выключен' in data['source']
            unavailable=any(k in data['source'].lower() for k in ('не удалось','не входит'))
            if disabled:ui.print('📋 Журнал выключен. Фактический путь не виден.')
            elif unavailable:ui.print('⚠ Не удалось прочитать журнал. Фактический путь неизвестен.')
            else:ui.print('📋 За 15 минут выход по журналу не подтверждён.')
            if not (disabled or unavailable):ui.print('Откройте сайт через этот профиль и обновите проверку.')
        if data['limited']:ui.print('⚠ Доступна только часть журнала.')
        if data.get('geo_error'):ui.print('⚠ Не удалось проверить категории адресов.')
        hops=[e for e in events if e.get('next')]
        if not events and data.get('can_forecast'):
            ui.print('Для расчёта до выхода выберите пункт 1. Сайт открывать не нужно.')
        actions=path_actions(data,hops,selected_profile is None and len(profiles)>1,params['port'])
        for key,(_,label) in actions.items():ui.menu(key+'. '+label)
        ui.menu('0. Назад · M. Главное меню')
        action=actions.get(ui.prompt(),('back',))[0]
        if action=='profile':
            other=profile_picker(ui,{k:v for k,v in profiles.items() if k!=picked},'🔀 '+query+' · другое подключение',False,diagnostic=True)
            if other:
                picked=other
                unit,profile=bindings[picked]
                params=dict(params,unit=unit,profile=profile)
                validate(params)
                caption=profile_info(profiles[picked])[4]
        elif action=='forecast':
            forecast_report(ui,node,params,caption)
        elif action=='protocols':
            compare_protocols(ui,node,params,data,caption,scheme)
        elif action=='next':
            check_next(ui,node,hops,params)
            ui.prompt('Enter — вернуться к первой ноде ')
        elif action in ('why','events'):
            from report_cards import text
            if action=='events':
                text(ui,'🕒 Журнал · '+query,[event_line(e) for e in events])
            else:
                lines=[caption,*rule_summary(ui,node,data,True)]
                if scheme:lines+=['','Начальные настройки профиля. Действующие правила могут отличаться.',*scheme]
                lines+=['','Показан выбор на '+str(ui.console.node_label(node))+'. Выход на следующей ноде проверяется отдельно.',
                        'Если приложение открывает сайт без VPN, сервер запроса не увидит. Для HTTP/3 выберите UDP, порт 443.']
                text(ui,'🧭 Как выбирается путь · '+query,lines)
        elif action=='settings':
            network=choose(ui,'Как приложение обращается к сайту?',{'tcp':'TCP · сайт или приложение','udp':'UDP · например HTTP/3'})
            if not network:continue
            while True:
                port=ui.prompt('Порт · Enter 443 · 0 назад: ').strip() or '443'
                if port=='0':break
                if port.isascii() and port.isdigit() and len(port)<=5 and 1<=int(port)<=65535:
                    params.update(network=network,port=port)
                    break
                ui.print('Укажите один порт от 1 до 65535.')
        elif action!='refresh':return


def check_next(ui,node,hops,params):
    from datetime import datetime
    from route_diagnostic import validate
    pick='0' if len(hops)==1 else choose(ui,'Переход для проверки',
            {str(i):route_target(ui,node,row['target']) for i,row in enumerate(hops)})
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
                 str(event['hits'])+' × '+route_target(ui,peer,event['target']))
    if data['events']:
        ui.print('Общий канал может обслуживать несколько клиентов. Совпадение не доказывает доставку конкретного запроса.')
    else:
        ui.print('События на второй ноде не совпали. Итоговый выход не подтверждён.')
    if data['limited']:ui.print('Журнал прочитан частично.')
    for line in rule_summary(ui,peer,data):ui.print(line)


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
