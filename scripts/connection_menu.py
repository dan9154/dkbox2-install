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


def cards(ui,node=None):
    while True:
        data=ui.read_payload('connections-list',node=node)
        if data is None:return
        rows=data.get('profiles')
        if rows is None:ui.print('Каталог подключений ноды требует обновления.');return
        direct=[r for r in rows if r['kind']=='direct'];cascades=[r for r in rows if r['kind']=='cascade']
        picked=choose(ui,'🔌 Подключения VLESS · '+ui.console.node_label(node),
            [('direct','Прямые подключения · '+str(len(direct))),('cascade','Каскады · '+str(len(cascades))),
             ('create','➕ Создание и удаление подключений'),('diagnostics','🩺 Диагностика и настройки Xray')],
            intro='Выберите подключение, чтобы открыть его карточку.')
        if picked is None:return
        if picked=='create':ui.connections_menu(node);continue
        if picked=='diagnostics':ui.xray_settings_menu(node);continue
        subset=direct if picked=='direct' else cascades
        while True:
            current=subset
            if picked=='cascade':
                directions=list(dict.fromkeys(r['menu']['direction'] for r in subset))
                direction=choose(ui,'🔀 Направление каскада',[(d,d) for d in directions])
                if direction is None:break
                current=[r for r in subset if r['menu']['direction']==direction]
                types=list(dict.fromkeys(r['menu']['transport'] for r in current))
                transport=choose(ui,direction,[(t,t) for t in types],intro='Выберите транспорт',page_size=8)
                if transport is None:continue
                current=[r for r in current if r['menu']['transport']==transport]
            options=[(r['id'],('🟢 ' if r['configured'] else '⚠ ')+
                (r['menu']['transport'] if picked=='direct' else r['menu']['family'])+
                (' · 🧪 тест' if r['menu'].get('experimental') else '')+' · назначений '+str(len(r['assigned_users']))) for r in current]
            identifier=choose(ui,'🔌 Выберите подключение',options,intro='🟢 — запись есть в конфигурации; это не тест связи.')
            if identifier is None:
                if picked=='direct':break
                continue
            card(ui,identifier,node)
            break  # Reload after any action, never retain an old success state.


def card(ui,identifier,node=None):
    while True:
        data=ui.read_payload('connections-list',node=node)
        if data is None:return
        row=next((r for r in data['profiles'] if r['id']==identifier),None)
        if row is None:ui.print('Подключение больше не существует.');return
        info=row['menu'];users=row['assigned_users']
        summary=['Состояние: '+('настроено' if row['configured'] else 'запись не согласована с Xray'),
            'Маршрут: '+(info['direction'] if row['kind']=='cascade' else 'прямое подключение'),
            'Транспорт: '+info['transport'],'Защита входа: '+row['security'],
            'Адрес: '+row['address']+':'+str(row['port'])]
        if row['kind']=='cascade':
            summary.append('Между нодами: '+info['family'])
            summary.append('Смена нод и транспортов: через создание нового каскада.')
        summary.append('Персональных назначений: '+str(len(users)))
        if info.get('experimental'):summary.append('🧪 Испытательный профиль')
        picked=choose(ui,'🔌 '+row['title'],[('check','🩺 Проверить подключение'),
            ('users','👥 Пользователи подключения'),('warp','☁ WARP для этого подключения'),
            *([('add-users','➕ Добавить пользователей'),('youtube','▶ Маршрут YouTube этого каскада')] if row['kind']=='cascade' else []),
            ('details','🔧 Технические сведения')],intro='\n'.join(summary))
        if picked is None:return
        if picked=='check':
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
        elif picked=='youtube':
            from cascade_menu import youtube
            youtube(ui,identifier,node)
        elif picked=='add-users':
            add_users(ui,identifier,node)
        elif picked=='users':
            if not users:ui.print('Персональных назначений нет. Доступ владельца учитывается отдельно.');continue
            selected=choose(ui,'👥 Пользователи подключения',[(u['id'],('🟢 ' if u['enabled'] else '⚪ ')+u['name']) for u in users],intro='Личные назначения на этой ноде; владелец отдельно.')
            if selected is not None:
                if node is None:ui.user_card_menu(selected)
                else:ui.print('Изменение пользователей выполняется на главной ноде.')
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
