"""Connection list -> selected card, following the original DKBOX workflow."""
from assignment_menu import choose


def technical(ui,node=None):
    while True:
        data=ui.read_payload('xray-settings',node=node)
        if data is None:return
        kind=choose(ui,'🔧 Техническая диагностика Xray',
            [('inbounds','Внутренние входы'),('outbounds','Выходы'),('balancers','AUTO-группы'),('dns','DNS ядра')],
            intro='Выберите объект. Полная конфигурация не выводится.')
        if kind is None:return
        rows=data[kind]
        while True:
            selected=choose(ui,'🔧 '+{'inbounds':'Входы','outbounds':'Выходы','balancers':'AUTO-группы','dns':'DNS'}[kind],[(str(i),r.get('tag',r.get('endpoint','Объект '+str(i+1)))) for i,r in enumerate(rows)])
            if selected is None:break
            from report_cards import xray
            xray(ui,kind,rows[int(selected)])


def catalog_rows(rows):
    """Compatibility for old peers labelling dedicated cascades as direct."""
    import re
    from node_identity import label
    for row in rows:
        info=row.get('menu') or {}
        match=re.fullmatch(r'cascade-ondemand-([a-z][a-z0-9]*)-([a-z][a-z0-9]*)-t([78])-client',row.get('id',''))
        if match and row.get('kind')=='direct' and info.get('test_number')==int(match[3]):
            row=dict(row,kind='cascade',menu=dict(info,direction=label(match[1])+' → '+label(match[2])))
        yield row


def cards(ui,node=None):
    while True:
        data=ui.read_payload('connections-list',node=node)
        if data is None:return
        rows=data.get('profiles')
        if rows is None:ui.print('Каталог подключений ноды требует обновления.');return
        rows=list(catalog_rows(rows))
        direct=[r for r in rows if r['kind']=='direct'];cascades=[r for r in rows if r['kind']=='cascade']
        picked=choose(ui,'🔌 Подключения VLESS · '+ui.console.node_label(node),
            [('direct','Прямые подключения · '+str(len(direct))),('cascade','Каскады · '+str(len(cascades))),
             ('create','➕ Создание и удаление подключений'),('diagnostics','🩺 Диагностика и настройки Xray')],
            intro='Выберите подключение, чтобы открыть его карточку.')
        if picked is None:return
        if picked=='create':ui.connections_menu(node);continue
        if picked=='diagnostics':ui.xray_settings_menu(node);continue
        subset=direct if picked=='direct' else cascades
        if picked=='cascade':
            from cascade_menu import select_profile
            identifier=select_profile(ui,subset)
            if identifier is not None:card(ui,identifier,node)
            continue
        while True:
            current=subset
            options=[(r['id'],('🟢 ' if r['configured'] else '⚠ ')+
                (r['menu']['transport'] if picked=='direct' else r['menu']['family'])+
                (' · 🧪 тест' if r['menu'].get('experimental') else '')+' · назначений '+str(len(r['assigned_users']))) for r in current]
            identifier=choose(ui,'🔌 Выберите подключение',options,intro='🟢 — запись есть в конфигурации; это не тест связи.')
            if identifier is None:
                if picked=='direct':break
                continue
            card(ui,identifier,node)
            break  # Reload after any action, never retain an old success state.


def card_actions(kind, separate=False):
    if separate:
        return [('trace','🔎 Проверить путь до сайта'),('users','👥 Пользователи'),('details','🔧 Технические сведения')]
    actions=[('warp','🧭 Схема трафика и WARP по ступеням' if kind=='cascade' else '☁ Настройки WARP'),
             ('reserve','🛟 Резервирование'),('routes','🧭 Маршрутизация'),
             ('users','👥 Пользователи')]
    if kind=='cascade':actions.append(('add-users','➕ Добавить пользователей'))
    return actions+[('check','🩺 Проверить подключение'),('details','🔧 Технические сведения')]


def reserve_menu(ui,identifier,node,heading):
    import warp_priority
    while True:
        picked=choose(ui,'🛟 Резервирование · '+heading,[
            ('video','▶ YouTube · порядок нод и текущий выход'),
            ('ordered','🛟 Сайты, сервисы и весь трафик · порядок выходов'),
            ('site','🌐 Сайт или категория · правило с WARP AUTO'),
            ('all','☁ Весь разрешённый трафик · режим WARP')],
            intro='Порядок выходов переключает ноды. WARP AUTO переключает IPv4 и IPv6 на входной ноде. Только для выбранного подключения.')
        if not picked:return
        if picked=='video':
            warp_priority.menu(ui,node,profile=identifier)
        elif picked=='ordered':
            import reserve_routes
            reserve_routes.menu(ui,node,identifier)
        elif picked=='site':
            import route_menu
            ui.print('Для выбранных адресов предложим WARP AUTO на входной ноде. Перед применением проверьте маршрут.')
            route_menu.server(ui,node,pinned=identifier,warp_auto=True)
        elif picked=='all':
            import warp_menu
            warp_menu.profiles(ui,node,profile=identifier,traffic='all')


def routing_card(ui,identifier,node,heading,cascade):
    import route_menu
    while True:
        actions=[('create','➕ Создать правило'),('rules','📋 Правила этого подключения'),
                 ('trace','🔎 Проверить путь до сайта')]
        if cascade:actions.append(('youtube','▶ Базовый маршрут YouTube'))
        picked=choose(ui,'🧭 Маршрутизация · '+heading,actions,
            intro='Серверные правила этого профиля действуют на всех его пользователей. Порядок выходов YouTube задаётся в резервировании и имеет приоритет.')
        if not picked:return
        if picked=='create':route_menu.server(ui,node,pinned=identifier)
        elif picked=='trace':route_menu.explain(ui,node,selected_profile=identifier)
        elif picked=='youtube':
            from cascade_menu import youtube
            youtube(ui,identifier,node)
        elif picked=='rules':
            data=ui.read_payload('routing-choices',node=node)
            if not data:continue
            tags={k for k,v in data.get('bindings',{}).items() if v==identifier}
            rules=ui.read_payload('routing-list',{'search':'dkbox-custom-scope-'},node=node) if tags else []
            if rules is None:continue
            rows={r['id']:r for r in rules if r.get('custom') and r.get('id') in tags}
            if not rows:
                ui.print('Отдельных правил для этого подключения нет. Общие правила ноды остаются в силе.')
                ui.prompt('Enter — назад: ')
                continue
            key=choose(ui,'📋 Мои правила · '+heading,[(k,route_menu.describe(r)) for k,r in rows.items()])
            if key not in rows:continue
            rule=rows[key]
            action=choose(ui,route_menu.describe(rule),[('edit','✏ Изменить правило'),('remove','🗑 Удалить правило')])
            if action=='edit':route_menu.server(ui,node,edit=rule,pinned=identifier)
            elif action=='remove':ui.rpc('routing-remove',{'id':key.removeprefix('dkbox-custom-')},node,True)


def card(ui,identifier,node=None):
    while True:
        data=ui.read_payload('connections-list',node=node)
        if data is None:return
        row=next((r for r in catalog_rows(data['profiles']) if r['id']==identifier),None)
        if row is None:ui.print('Подключение больше не существует.');return
        info=row['menu'];users=row['assigned_users']
        separate=info.get('test_number') and identifier.startswith(('cascade-ondemand-','cascade-warp-test-'))
        summary=['🧪 Отдельный тестовый каскад' if separate else 'Состояние: '+('настроено' if row['configured'] else 'запись не согласована с Xray'),
            'Маршрут: '+(info['direction'] if row['kind']=='cascade' else 'прямое подключение'),
            'Транспорт: '+info['transport'],'Защита входа: '+row['security'],
            'Адрес: '+row['address']+':'+str(row['port'])]
        if row['kind']=='cascade':
            if info['family']!='Один вариант':summary.append('Связь по настройкам · '+info['family'])
            summary.append('Другие ноды или транспорт → создайте новый каскад.')
        summary.append('Назначено пользователям · '+str(len(users)))
        if info.get('experimental') and not separate:summary.append('🧪 Испытательный профиль')
        if row.get('server_only'):summary.append('Есть на сервере. Выдачу пользователю проверяйте в его подписке.')
        heading='🧪 ТЕСТ '+str(info['test_number'])+' · '+info['direction'] if info.get('test_number') else row['title']
        actions=card_actions(row['kind'],separate)
        if separate:
            from route_menu import test_caption
            summary.append('Исходная схема · '+test_caption(info['test_number'],info['direction']))
            summary.append('Для этого теста доступны просмотр и диагностика. Назначения и правила меняются у обычных каскадов.')
        picked=choose(ui,'🔌 '+heading,actions,intro='\n'.join(summary))
        if picked is None:return
        if picked=='trace':
            from route_menu import explain
            explain(ui,node,selected_profile=identifier)
        elif picked=='check':
            result=ui.read_payload('connection-check',{'profile':identifier},node=node)
            if result is None:continue
            ui.title('🩺 Результат проверки')
            ui.print('Проверено: '+result['checked_at'])
            for check in result['checks']:ui.print(('✅ ' if check['ok'] else '❌ ')+check['label'])
            ui.print('Это проверка на сервере. VPN с устройства и выход каскада ещё нужно проверить отдельно.')
        elif picked=='warp':
            if row['kind']=='cascade' and managed_stage_menu(ui,identifier,node):continue
            from warp_menu import profiles
            profiles(ui,node,profile=identifier)
        elif picked=='reserve':reserve_menu(ui,identifier,node,heading)
        elif picked=='routes':routing_card(ui,identifier,node,heading,row['kind']=='cascade')
        elif picked=='add-users':
            add_users(ui,identifier,node)
        elif picked=='users':
            if not users:ui.print('Персональных назначений нет. Доступ владельца учитывается отдельно.');continue
            selected=choose(ui,'👥 Пользователи подключения',[(u['id'],('🟢 ' if u['enabled'] else '⚪ ')+u['name']) for u in users],intro='Личные назначения на этой ноде; владелец отдельно.')
            if selected is not None:
                if node is None:ui.user_card_menu(selected)
                else:ui.print('Для изменения назначений откройте «Пользователи и подписки» на координаторе.')
        elif picked=='details':
            ui.print('Профиль: '+row['id'])
            if row['listener']:
                ui.print('Вход Xray: '+row['listener']['tag'])
                ui.print('Внутренний порт: '+str(row['listener']['port']))
            else:ui.print('Связь с входом не подтверждена.')


def managed_stage_menu(ui,identifier,node=None):
    """Resolve the exact primary receipt, never guess from a visible title."""
    import json
    from pathlib import Path
    path=Path('/etc/dkbox2/management.json')
    if not path.exists():return False
    role=json.loads(path.read_text())
    if role.get('role')!='primary':return False
    data=ui.read_payload('chain-list',{'node':None})
    if data is None:return True
    pending=[r for r in data['operations'] if r.get('intent')=='adopt' and r.get('profile')==identifier and r['nodes'][0]==(node or role['node']) and r['state']=='awaiting_acceptance']
    if pending:
        ui.print('Настройки применены временно. Проверьте этот каскад на устройстве. Без подтверждения за 5 минут прежняя конфигурация восстановится.')
        selected=ui.select_items('Проверка результата',[{'id':'accept','label':'✅ Проверил — каскад работает, сохранить'},{'id':'recover','label':'↩ Вернуть прежние настройки'}])
        if selected in ('accept','recover'):
            ui.rpc('chain-'+selected,{'operation':pending[0]['operation'],**({'external_tested':True} if selected=='accept' else {})},mutation=True)
        return True
    from connection_policy import profile_id
    removed={r.get('chain_operation') for r in data['operations'] if r['state']=='removed'}
    rows=[r for r in data['operations'] if r.get('intent') in ('create','adopt') and r['state']=='committed'
          and r['nodes'][0]==(node or role['node']) and (r.get('profile') if r['intent']=='adopt' else profile_id(r['name']))==identifier
          and r['operation'] not in removed]
    adopted=[r for r in rows if r['intent']=='adopt']
    if adopted:rows=adopted
    if not rows:
        from cascade_menu import existing_stages
        existing_stages(ui,node or role['node'],identifier)
        return True
    if len(rows)!=1:
        ui.print('Найдены противоречивые записи каскада. Настройки не изменены.');return True
    from cascade_menu import stages
    stages(ui,rows[0]['operation'])
    return True


def add_users(ui,identifier,node=None):
    users=ui.read_payload('users-list',node=node)
    if users is None:return
    eligible=[u for u in users if u.get('role')!='owner' and identifier not in u['profiles']]
    if not eligible:
        ui.print('Нет личных пользователей без этого каскада. Новая учётная запись создаётся в разделе «Пользователи и подписки».');return
    selected=ui.select_items('Кому добавить выбранный каскад?',
        [{'id':u['id'],'label':u['name']+(' · VPN отключён' if not u['enabled'] else '')} for u in eligible],
        multiple=True,selected=(),intro='Прежние подключения сохранятся. Отключённые пользователи не будут включены автоматически.')
    if not selected:return
    params={'profile':identifier,'users':selected}
    plan=ui.read_payload('cascade-users-plan',params,node=node)
    if not plan:return
    if not plan['changed']:ui.print('Каскад уже назначен выбранным пользователям.');return
    ui.print(plan['scope'])
    ui.print('Добавить: '+', '.join(u['name'] for u in plan['users']))
    ui.print('⚠ '+plan['interruption'])
    ui.rpc('cascade-users-add',{**params,'expected':plan['expected']},node=node,mutation=True)
