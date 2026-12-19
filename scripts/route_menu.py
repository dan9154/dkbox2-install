"""Interactive routing forms. All writes go through the management audit."""
import secrets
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
    options={'server':'На сервере · интернет этой ноды, другая нода, WARP или блокировка'}
    if not node:
        options['client']='На устройстве · без VPN, через профиль или блокировка'
    geo=selected[0].startswith(('geosite:','geoip:'))
    if allow_save and not geo:
        options['save']='🗂 Сохранить в своей категории без изменения маршрута'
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


def form(ui,node=None,selected=None):
    if selected:
        domains=selected
    else:
        raw=ui.prompt('Сервис, категория, домены или сети · 0 назад: ').strip()
        if not raw or raw=='0':
            return
        domains=raw.replace(',',' ').split()
        if raw.lower().startswith(('geosite:','geoip:')) or ('.' not in raw and ':' not in raw):
            domains=discover(ui,node,raw)
        else:
            from route_library import scope
            domains=scope(ui,domains)
        if not domains:
            return
    if not any(d.startswith(('geosite:','geoip:')) for d in domains):
        addresses(domains,[])
    network=choose(ui,'Протокол транспорта',{'any':'TCP и UDP','tcp':'TCP','udp':'UDP'})
    if network is None:
        return
    network='' if network=='any' else network
    port=ui.prompt('Порты, например 80,443,8000-8100 · Enter все · 0 назад: ').strip()
    if port=='0':
        return
    filters(port,network)
    return dict(domains=domains,port=port,network=network)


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
    local={t:v for t,v in targets.items() if t.startswith('dkbox-warp-slot-')}
    other={t:v for t,v in targets.items() if t not in ('direct','block') and t not in local and t not in entries}
    paths={'direct':targets['direct']} if 'direct' in targets else {}
    if local:paths['@warp']=f'☁ WARP на {ui.console.node_label(node)}'
    for peer in sorted({e['peer'] for e in entries.values()}):
        paths['@peer-'+peer]=f'→ {ui.console.node_label(peer)} · выбрать выход'
    if other:paths['@other']='Другие каналы · нода не подтверждена'
    if 'block' in targets:paths['block']=targets['block']
    choice=choose(ui,'Куда отправить совпавший трафик',paths)
    if choice is None or choice in ('direct','block'):return choice
    if choice=='@warp':
        ui.print('Трафик выйдет через Cloudflare на этой ноде. Следующих ступеней нет.')
        return choose(ui,'Соединение с Cloudflare',local)
    if choice=='@other':return choose(ui,'Каналы без подтверждённой ноды',other)
    peer=choice.removeprefix('@peer-')
    selected={k:v['check'] for k,v in entries.items() if v['peer']==peer}
    checks=list(dict.fromkeys(selected.values()))
    reachable,remote=peer_channel(ui,peer)
    policies={}
    if reachable and peer!=node and len(checks)<=256:
        data=ui.read_payload('routing-diagnose',dict(op='egress',peer=peer,nonce=links['nonce'],checks=checks),remote)
        if data:policies=data.get('policies',{})
    youtube=all(reference(d)=='geosite:youtube' or
        any(d.removeprefix('full:')==base or d.endswith('.'+base) for base in
            ('youtube.com','googlevideo.com','ytimg.com')) for d in values['domains'])
    groups={}
    for tag,key in selected.items():
        state=policies.get(key,{})
        yt,rest=state.get('youtube'),state.get('other')
        if youtube:mode=yt
        elif yt==rest:mode=yt
        elif yt=='warp' and rest=='direct':mode='split'
        else:mode='unknown'
        groups.setdefault(mode or 'unknown',{})[tag]=targets[tag]
    name=peer.upper()
    labels={'warp':'☁ WARP '+name,'direct':'🌐 Интернет с '+name+' без WARP',
            'split':'YouTube через WARP, остальное с '+name+' без WARP',
            'unknown':'Канал без подтверждённой политики выхода'}
    ui.print('Настройки каналов на '+name+' · '+('для YouTube' if youtube else 'для разрешённого трафика'))
    ui.print('Выбор заменяет следующий переход для правила. Правила второй ноды сохраняются, включая блокировки.')
    ui.print('Проверена настройка, доступность выхода проверяйте отдельно.' if policies else
             'Сопоставить канал с правилами второй ноды не удалось.')
    if 'warp' not in groups:ui.print('Для этого трафика нет подтверждённого канала с выходом через WARP '+name+'.')
    mode=choose(ui,'Как выходить с '+name,{k:label+' · '+str(len(groups[k])) for k,label in labels.items() if k in groups})
    if not mode:return
    ui.print('Выбран режим · '+labels[mode])
    ui.print('Показан протокол между нодами. Последующие изменения на '+name+' могут повлиять на выход.')
    tag=choose(ui,'Канал до '+name,groups[mode])
    if tag:
        base='Устройство → '+ui.console.node_label(node)
        if 'через WARP' in targets[tag]:base+=' → WARP входа'
        base+=' → '+name
        if mode=='split':
            ui.print('▶ YouTube · '+base+' → WARP '+name+' → интернет')
            ui.print('🌐 Остальное · '+base+' → интернет')
        else:
            ending={'warp':'WARP '+name+' → интернет','direct':'интернет',
                    'unknown':'выход не подтверждён'}[mode]
            ui.print('🗺 '+base+' → '+ending)
    return tag


def server(ui,node,edit=None,selected=None,pinned=None):
    options=ui.read_payload('routing-choices',node=node)
    if not options:
        return
    choices={'*':'Все подключения ноды'} if not edit or not edit['users'] else {}
    choices.update(options['profiles'])
    if pinned is not None and pinned not in options['profiles']:
        ui.print('Нет однозначной привязки к этому профилю. Правило не создано.')
        return
    profile=pinned if pinned is not None else choose(ui,'На какие подключения действует правило',choices)
    if profile is None:
        return
    values=form(ui,node,selected)
    if not values:
        return
    targets={k:ui.route_label(k,node) if k in ('direct','block') else v for k,v in options['targets'].items()}
    ui.print('→ Другая нода получает трафик по выбранному каналу и применяет свои правила.')
    target=exit_picker(ui,node,options,targets,values)
    if target is None:
        return
    ui.print(choices[profile]+' · '+targets[target])
    local=str(ui.console.node_label(node))
    path='Устройство → '+local+' → '
    if target=='direct':ui.print('🗺 '+path+'интернет без WARP')
    elif target=='block':ui.print('🗺 '+path+'блокировка')
    elif target.startswith('dkbox-warp-slot-'):ui.print('🗺 '+path+'WARP '+local+' → интернет')
    elif target not in (options.get('links') or {}).get('items',{}):
        ui.print('🗺 '+path+'межнодовый канал → выход не подтверждён')
    ui.print('Для запросов, попавших в VPN. При обходе на устройстве нода их не увидит.')
    policy=options.get('ru_policy',{})
    if target!='block':
        for action,message in [('direct','выход с этой ноды без WARP и каскада'),('block','блокировка на этой ноде')]:
            subjects=[name for key,name in [('domain','домены'),('ip','IP')] if policy.get(key)==action]
            if subjects:
                ui.print('🇷🇺 '+ ' и '.join(subjects)+' РФ → '+message+'. Это правило выше нового. Служебные исключения сохраняются.')
    if values['domains'][0].startswith(('geosite:','geoip:')):
        ui.print('Категория · '+reference(values['domains'][0])+' · база выбранной ноды. Перед применением проверьте приоритет и резерв.')
        if reference(values['domains'][0])=='geosite:youtube':
            ui.print('Правило может опередить прежний маршрут YouTube. Автоматический резерв WARP этим действием не настраивается.')
    name=edit['id'].removeprefix('dkbox-custom-') if edit else 'scope-'+secrets.token_hex(6)
    ui.rpc('routing-edit' if edit else 'routing-add',
           dict(values,id=name,target=target,profile='' if profile=='*' else profile),node,True)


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
        profile=choose(ui,'Подключение для проверки',{'*':'Все подключения без фильтра',**options['profiles']})
        if not profile:return
    query=ui.prompt('Точное имя сайта или IP · 0 назад: ').strip()
    if not query or query=='0':return
    port=ui.prompt('Порт · Enter 443: ').strip() or '443'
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
        ui.print(options['profiles'][profile] if profile!='*' else 'Без фильтра по профилю')
        ui.print('📋 Журнал · последние 15 минут · '+data['source'])
        for event in data['events']:
            when=datetime.fromtimestamp(event['last']).strftime('%H:%M:%S')
            ui.print(when+' · '+str(event['hits'])+' × '+ui.route_label(event['target'],node))
        if data['events']:
            ui.print('Подтверждён только выбор выхода на этой ноде. Доставка и следующие ступени не проверены.')
        else:
            ui.print('Выход по журналу не подтверждён.')
        if data['limited']:ui.print('Выборка ограничена размером журнала или 2000 записями.')
        ui.print('🧭 Правила запущенного ядра · номера после сборки')
        if data['categories']:ui.print('В базе ноды · '+', '.join(data['categories'][:5]))
        for row in data['rules']:
            ui.print('№ '+str(row['number'])+' · '+ui.route_label(row['target'],node)+
                     (' · возможно' if row['uncertain'] else ' · при отсутствии более раннего совпадения'))
        if data['rules']:
            first=data['rules'][0]
            if first['uncertain']:
                ui.print('⚠ До первого точного совпадения есть условные правила. Фактический выход сверяйте по журналу.')
            else:
                ui.print('✅ Первым совпало правило № '+str(first['number'])+' → '+ui.route_label(first['target'],node)+'. Правила ниже уже не применяются.')
        if not data['count']:ui.print('Подходящие правила не найдены. Проверьте выход по умолчанию.')
        if data['count']>len(data['rules']):ui.print('Показаны первые 12 из '+str(data['count']))
        if any(r['uncertain'] for r in data['rules']):
            ui.print('Выбор зависит от DNS, геобаз и условий подключения.')
        if data.get('geo_error'):ui.print('Не удалось проверить геобазу.')
        hops=[e for e in data['events'] if e.get('next')]
        if hops:ui.print('2 — проверить следующую ноду по последнему событию выбранного выхода')
        action=ui.prompt('1 — обновить · Enter — назад: ')
        if action=='2' and hops:
            check_next(ui,node,hops,params)
            ui.prompt('Enter — вернуться к первой ноде ')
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
    scope=choose(ui,'Правила устройства · выберите подписку',scopes)
    if not scope:
        return
    while True:
        state=ui.read_payload('client-route-list',dict(scope=scope,op='list'))
        if not state:
            return
        names={p['id']:p['label'] for p in state['profiles']}
        def label(r):
            return ('🟢 ' if r['enabled'] else '⏸ ')+describe(r['rule'])+' → '+DEST[r['rule']['outboundTag']]+' · '+(names.get(r['profile'],'профиль недоступен') if r['profile'] else 'все профили')
        ui.print('📱 Без VPN · устройство → Wi-Fi или мобильная сеть. Ноды и WARP не участвуют.')
        ui.print('Только полные JSON-профили. Сначала служебные DNS и блокировки, затем личные правила, потом общие. Внутри группы профиль имеет приоритет.')
        choices={'add':'➕ Добавить правило'}
        if state['undo']:
            choices['undo']='↩ Вернуть предыдущую версию правил устройств'
        choices.update({r['id']:label(r) for r in state['rows']})
        pick='add' if selected else choose(ui,'📱 '+scopes[scope]+' · правила устройства',choices)
        if not pick:
            return
        params=dict(scope=scope,expected=state['revision'])
        if pick not in ('add','undo'):
            row=next(r for r in state['rows'] if r['id']==pick)
            op=choose(ui,label(row),{'edit':'Изменить','toggle':'Отключить' if row['enabled'] else 'Включить','remove':'Удалить'})
            if not op:
                continue
            params.update(op=op,id=pick)
        if pick=='add' or params.get('op')=='edit':
            preset,selected=selected,None
            profile=choose(ui,'Для какого подключения',{'*':'Все профили',**names})
            if not profile:
                continue
            values=form(ui,selected=preset)
            if not values:
                continue
            dest=choose(ui,'Как отправить трафик',DEST)
            if not dest:
                continue
            if dest=='proxy':
                ui.print('📱 Защита РФ выше правила VPN. Для распознанных доменов и IP РФ остаётся сеть устройства. YouTube сохраняет отдельный маршрут.')
            elif dest=='direct':
                ui.print('📱 Через Wi-Fi или мобильную сеть устройства. Правила нод на этот запрос не действуют.')
            if values['domains'][0].startswith(('geosite:','geoip:')):
                ui.print('⚠ На телефоне состав категории зависит от базы клиента. Для неизменного списка выберите адреса отдельно.')
            params.update(values,op='add' if pick=='add' else 'edit',profile='' if profile=='*' else profile,target=dest)
            ui.print(', '.join(map(reference,values['domains']))+' · '+(values['network'] or 'TCP и UDP')+' · '+(values['port'] or 'все порты')+' → '+DEST[dest])
            ui.print(names.get(profile,'Все профили'))
        elif pick=='undo':
            params.update(op='undo')
        plan=ui.read_payload('client-route-plan',params)
        if plan is None:
            continue
        for note in plan.get('advice',[]):ui.print('⚠ '+note)
        for changed in plan.get('after',[]):
            if not changed['enabled']:continue
            rule=changed['rule']
            dest=rule['outboundTag']
            if dest=='direct':ui.print('🗺 Устройство → Wi-Fi или мобильная сеть → интернет')
            elif dest=='block':ui.print('🗺 Устройство → блокировка до VPN')
            else:
                via=names.get(changed['profile'],'выбранный на устройстве профиль')
                ui.print('🗺 Устройство → VPN → '+via+' → правила нод')
                ui.print('Для проверки выхода откройте пункт 10 на входной ноде. Приложения в обход VPN сюда не попадут.')
        for key,title in [('before','Было'),('after','Будет')]:
            for item in plan[key]:
                ui.print(title+' · '+label(item))
        ui.print(scopes[scope]+' · подписок в области действия до '+str(plan['subscriptions'])+' · всего правил после изменения '+str(plan['count']))
        result=ui.rpc('client-route-apply',params,mutation=True,display=False)
        if result and result.get('ok'):
            ui.print('✅ Правила JSON-профилей сохранены. '+refresh_notice(result))
        elif result:
            ui.print('Не удалось записать правила. Проверьте журнал операций.')
