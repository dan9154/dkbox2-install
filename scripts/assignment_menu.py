"""Numeric, task-based assignment editor. Drafts never write server state."""
FLAGS={'ru':'🇷🇺','fi':'🇫🇮','de':'🇩🇪','nl':'🇳🇱'}
TRANSPORTS={'raw':'RAW Vision','xhttp':'XHTTP TLS','xhttp-reality':'XHTTP REALITY',
            'xhttp-mlkem':'XHTTP ML-KEM','ws':'WS TLS','grpc':'gRPC TLS'}
FAMILIES={'ip4':'IPv4','ipv4':'IPv4','v4':'IPv4','ip6':'IPv6','ipv6':'IPv6',
          'v6':'IPv6','auto':'AUTO 6→4'}


def metadata(profile):
    """Allowlisted presentation fields only; never export credentials."""
    managed=profile.get('managed_route',{})
    test=profile.get('warp_test',{})
    if not isinstance(test,dict):test={}
    route=profile.get('cascade','').split('-')
    entry=managed.get('entry') or (route[0] if len(route)>=3 else test.get('entry') or profile['address'].split('.')[0])
    relay=managed.get('relay',{})
    exit_node=relay.get('exit') or (route[1] if len(route)>=3 else test.get('exit'))
    from node_identity import label as node_label
    node=lambda n:node_label(n,profile.get('node_countries'))
    direction=node(entry)+(' → '+node(exit_node) if exit_node else ' → '+str(managed.get('label','прямое')))
    chain=managed.get('chain',{})
    if chain.get('nodes'):direction=' → '.join(node(n) for n in chain['nodes'])
    family=relay.get('family') or managed.get('family') or (route[-1] if len(route)>=3 else '')
    family=FAMILIES.get(str(family).lower(),str(family) or 'Один вариант')
    if chain.get('hops'):family=' → '.join(FAMILIES.get(h.get('family'),h.get('family','?')) for h in chain['hops'])
    transport=TRANSPORTS.get(profile.get('transport','raw'),profile.get('transport','raw'))
    if profile.get('encryption','none')!='none' and 'ML-KEM' not in transport:transport=transport.replace(' TLS','')+' ML-KEM'
    incoming=profile.get('entry_transport_label',transport).replace('XHTTP TLS ML-KEM','XHTTP ML-KEM')
    outgoing=relay.get('transport_label') or profile.get('relay_transport_label') or TRANSPORTS.get(profile.get('relay_transport'))
    if outgoing:outgoing=outgoing.replace('XHTTP TLS ML-KEM','XHTTP ML-KEM')
    # Collapse identical legs only; retain both transports in mixed cascades.
    label=incoming+(' → '+outgoing if outgoing and outgoing!=incoming else '')
    from warp_test_templates import MODES
    label=test.get('transport') or label
    number=7 if test.get('mode')=='youtube-region-ru' else test.get('number')
    if type(number)!=int or number not in (1,2,3,4,5,6,7,8):number=MODES.index(test['mode'])+1 if test.get('mode') in MODES else None
    return {'direction':direction,'transport':label,'family':family,'test_number':number,
            'experimental':bool(profile.get('experimental')),'variant':str(managed.get('id',''))}


def prepare(rows):
    result=[]
    for row in rows:
        info=row.get('menu')
        if not isinstance(info,dict):
            # An older peer can still be browsed without guessing from its title.
            info={'direction':'Другие подключения','transport':row['title'],'family':'Один вариант'}
        result.append({'id':row['id'],'title':row['title'],**info})
    if len({r['id'] for r in result})!=len(result):raise ValueError('Повторяющиеся подключения в каталоге')
    return result


def brief(row,context=False):
    label=row['family'] if context else row['direction']+' · '+row['transport']+' · '+row['family']
    if row.get('variant'):label+=' · '+row['variant']
    return label+(' · 🧪 тест' if row.get('experimental') else '')


def choose(ui,heading,rows,intro='',footer=(),page_size=6):
    """Every visible action has a number, including paging. IDs stay internal."""
    if hasattr(ui,'record_option') and ui.console.interactive():
        # Keep arbitrary internal keys (including tuples) out of the picker.
        records=[dict(id=str(i),label=label) for i,(_,label) in enumerate(rows)]
        actions={str(i):label for i,(_,label) in enumerate(footer)}
        choice=ui.select_items(heading,records,actions=actions,intro=intro)
        if choice is None:return None
        return footer[int(choice[1:])][0] if choice.startswith('@') else rows[int(choice)][0]
    page=0
    while True:
        ui.title(heading)
        if intro:ui.print(intro)
        total=max(1,(len(rows)+page_size-1)//page_size)
        page=min(page,total-1)
        visible=list(rows[page*page_size:(page+1)*page_size])
        if total>1:ui.print('Страница '+str(page+1)+' из '+str(total))
        if not rows:ui.print('Список пуст.')
        actions=visible+list(footer)
        if page+1<total:actions.append(('__next__','▶ Следующая страница'))
        if page:actions.append(('__prev__','◀ Предыдущая страница'))
        for i,(_,label) in enumerate(actions,1):ui.print(str(i)+'. '+label)
        ui.print('0. ↩ Назад · M. Главное меню')
        value=ui.prompt()
        if value=='0':return None
        if not value.isdigit() or not 1<=int(value)<=len(actions):
            ui.print('Выберите номер показанного пункта.');continue
        selected=actions[int(value)-1][0]
        if selected=='__next__':page+=1;continue
        if selected=='__prev__':page-=1;continue
        return selected


def add(ui,rows,selected):
    home=[('__home__','✅ К назначениям')]
    while True:
        directions=list(dict.fromkeys(r['direction'] for r in rows))
        direction=choose(ui,'➕ Добавить · направление',[(d,d+' · '+str(sum(r['id'] not in selected for r in rows if r['direction']==d))+' доступно') for d in directions],footer=home)
        if direction is None or direction=='__home__':return
        subset=[r for r in rows if r['direction']==direction]
        while True:
            types=list(dict.fromkeys(r['transport'] for r in subset))
            transport=choose(ui,'➕ '+direction,[(t,t) for t in types],intro='Выберите транспорт',footer=home,page_size=8)
            if transport=='__home__':return
            if transport is None:break
            variants=[r for r in subset if r['transport']==transport]
            while True:
                picked=choose(ui,'➕ '+direction+' / '+transport,
                    [(r['id'],('✓ ' if r['id'] in selected else '＋ ')+brief(r,True)+(' · выбран' if r['id'] in selected else '')) for r in variants],
                    intro='Добавьте нужный вариант в черновик',footer=home)
                if picked=='__home__':return
                if picked is None:break
                selected.add(picked)


def edit(ui,name,profiles,original):
    rows=prepare(profiles);known={r['id'] for r in rows};original=set(original);selected=set(original)
    if not original<=known:raise ValueError('Назначения отсутствуют в каталоге. Сначала восстановите каталог.')
    while True:
        added=selected-original;removed=original-selected
        current=[r for r in rows if r['id'] in selected]
        summary=['Сейчас в подписке: '+str(len(original))+' · в плане: '+str(len(selected))]
        summary.extend(('＋ ' if r['id'] in added else '• ')+brief(r) for r in current[:4])
        if len(current)>4:summary.append('… ещё '+str(len(current)-4)+' · «Просмотреть или убрать выбранные»')
        if not current:summary.append('Подключения не выбраны.')
        summary.append('Добавить: '+str(len(added))+' · убрать: '+str(len(removed)))
        summary.append('Изменения ещё не сохранены.' if added or removed else 'Сохранённых назначений не меняли.')
        action=choose(ui,'🔀 Подключения · '+name,[('add','➕ Добавить подключения'),
            ('remove','➖ Просмотреть или убрать выбранные'),('save','✅ Проверить и сохранить'),
            ('reset','↩ Сбросить изменения')],intro='\n'.join(summary))
        if action is None:
            if not added and not removed:return None
            if choose(ui,'Выйти без сохранения?',[('discard','Да, отменить изменения')],intro='Сохранённые назначения останутся прежними.')=='discard':return None
        elif action=='reset':selected=set(original)
        elif action=='add':add(ui,rows,selected)
        elif action=='remove':
            while True:
                current=[r for r in rows if r['id'] in selected]
                picked=choose(ui,'➖ Убрать из плана',[(r['id'],brief(r)) for r in current],intro='Выберите одно подключение для удаления.\nСохранение — после проверки общего плана.')
                if picked is None:break
                selected.remove(picked)
        elif action=='save':
            if not added and not removed:ui.print('Изменений нет.');continue
            changes=[('detail:'+r['id'],('＋ ' if r['id'] in added else '− ')+brief(r)) for r in rows if r['id'] in added or r['id'] in removed]
            while True:
                pick=choose(ui,'✅ Проверка изменений',changes,
                    intro='Добавить '+str(len(added))+' · убрать '+str(len(removed))+'\nОстанется подключений: '+str(len(selected)),
                    footer=[('__apply__','Продолжить к подтверждению')])
                if pick is None:break
                if pick=='__apply__':return [r['id'] for r in rows if r['id'] in selected]
                item=next(r for r in rows if 'detail:'+r['id']==pick)
                ui.print(item['title'])
