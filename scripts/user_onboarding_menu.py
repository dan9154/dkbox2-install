"""One user, selected services, one final confirmation. No technical ID input."""
from datetime import datetime,timedelta,timezone
import subprocess
import user_provisioning as provision

def service_status(row,kind):
    if kind in row.get('errors',[]):return 'статус не получен'
    if row[kind]:return 'готов к выдаче'
    return {'open':'открытая маскировка; личный код не требуется',
            'not_installed':'отдельный ТС не установлен',
            'stopped':'служба не работает',
            'unknown':'статус не получен'}.get(row.get('status',{}).get(kind),'личный доступ недоступен')

def service_nodes(ui,inventory,kind):
    name='Lampac' if kind=='lampac' else 'TorrServer'
    chosen=set()
    while True:
        rows=[{'id':r['node'],'label':('✅ ' if r['node'] in chosen else '＋ ' if r[kind] else '⚪ ')+ui.console.node_label(r['node'])+' · '+service_status(r,kind)} for r in inventory]
        picked=ui.select_items(name+' • ноды для доступа',rows,
            actions={'done':'▶ Продолжить с выбранными нодами'},
            intro='Можно выбрать несколько нод.\nНоды VPN и других услуг выбираются отдельно.')
        if picked is None:return None
        if picked=='@done':
            if chosen:return [r['node'] for r in inventory if r['node'] in chosen]
            ui.print('Выберите хотя бы одну доступную ноду.');continue
        row=next(r for r in inventory if r['node']==picked)
        if not row[kind]:
            ui.print(ui.console.node_label(picked)+': '+service_status(row,kind)+'. Выбор VPN этим не ограничивается.')
            continue
        chosen.symmetric_difference_update({picked})

def recover(ui):
    rows=provision.pending()
    if not rows:return True
    ui.title('⚠ Восстановление операций пользователей')
    for state in rows:
        if state.get('kind')=='removal':
            from user_removal import menu
            if not menu(ui,state['user_snapshot']):return False
            continue
        ui.print('Пользователь: '+state['spec']['name'])
        ui.print('Изменения ещё не начинались.' if state['state']=='prepared' else 'Нужно сверить ответы нод и убрать только доступы этой операции.')
        if not ui.confirm_operation('Отменить это создание и проверить восстановление'):return False
        if state['state']=='prepared':provision.cancel(state['operation'])
        else:ui.console.waiting_call(lambda:provision.rollback(state['operation']),'Проверяю восстановление')
        ui.print('✅ Создание отменено; новые доступы отозваны.')
    return True

def select_expiration(ui,current=None):
    duration=ui.select_items('Срок доступа Lampac',[{'id':'30','label':'30 дней'},{'id':'90','label':'90 дней'},
        {'id':'365','label':'1 год'},{'id':'unlimited','label':'Без ограничения срока'}])
    if duration is None:return None
    if duration=='unlimited':return '9999-12-31T23:59:59+00:00'
    base=datetime.now(timezone.utc)
    if current:
        old=datetime.fromisoformat(current.replace('Z','+00:00'))
        if old.tzinfo is None:old=old.replace(tzinfo=timezone.utc)
        if old.year==9999:raise ValueError('Уже выдан бессрочный доступ; продление не требуется')
        base=max(base,old)
    return (base+timedelta(days=int(duration))).isoformat()

def add_service(ui,user,node,kind):
    if kind not in ('lampac','torrserver'):raise ValueError('Мастер этой услуги ещё не подключён')
    if not recover(ui):return
    expires=select_expiration(ui) if kind=='lampac' else None
    if kind=='lampac' and expires is None:return
    state=ui.console.waiting_call(lambda:provision.prepare_services(user,[{'node':node,'kind':kind,'expires':expires}]),'Проверяю выдачу услуги')
    confirmed=False
    try:
        ui.title('Выдать '+('Lampac' if kind=='lampac' else 'TorrServer')+' • '+user['name'])
        ui.print('Нода: '+ui.console.node_label(node))
        if expires:ui.print('Срок: '+('без ограничения' if expires.startswith('9999') else expires[:10]))
        else:ui.print('Логин: '+provision.service_account(state,0))
        ui.print('Новый доступ будет создан и связан с карточкой. Коротко перезапустится только выбранный сервис. VPN и другие услуги не меняются.')
        confirmed=ui.confirm_operation('Выдать доступ')
    finally:
        if not confirmed:provision.cancel(state['operation'])
    if not confirmed:return
    try:ui.console.waiting_call(lambda:provision.apply(state['operation']),'Создаю и проверяю доступ')
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError):
        try:
            ui.console.waiting_call(lambda:provision.rollback(state['operation']),'Проверяю восстановление')
            ui.print('Выдача не завершена. Новые доступы отозваны; существующий пользователь сохранён.')
        except (ValueError,RuntimeError,OSError,subprocess.SubprocessError):ui.print('⚠ Результат требует сверки с нодой. Операция сохранена, повторная выдача заблокирована.')
        return
    from user_services_menu import access
    access(ui,user);ui.print('✅ Услуга выдана и проверена.')

def create(ui):
    import assignment_menu
    if not recover(ui):return
    ui.title('👤 Новый пользователь')
    while True:
        name=ui.prompt('Имя пользователя (0 — назад): ')
        if name=='0':return
        if 1<=len(name)<=80 and not any(ord(c)<32 for c in name):break
        ui.print('Введите имя от 1 до 80 символов.')
    choices=[('vpn','🔗 Только VPN'),('lampac','📺 Только Lampac'),('torrserver','🎬 Только TorrServer'),
             ('lampac,torrserver','📺🎬 Lampac + TorrServer'),('vpn,lampac','🔗📺 VPN + Lampac'),
             ('vpn,torrserver','🔗🎬 VPN + TorrServer'),('vpn,lampac,torrserver','🔗📺🎬 Все три услуги')]
    selected=ui.select_items('Что выдать • '+name,[{'id':k,'label':v} for k,v in choices])
    if selected is None:return
    kinds=selected.split(',');services=[];profiles=[]
    if any(k!='vpn' for k in kinds):
        inventory=ui.console.waiting_call(provision.inventory,'Проверяю доступные сервисы на нодах')
        wanted=[k for k in kinds if k!='vpn']
        if not inventory:
            ui.print('Не удалось получить список нод. Пользователь не создан.');return
        selections={}
        for kind in wanted:
            selected_nodes=service_nodes(ui,inventory,kind)
            if selected_nodes is None:return
            selections[kind]=selected_nodes
        expires=None
        if 'lampac' in wanted:
            duration=ui.select_items('Срок доступа Lampac',[{'id':'30','label':'30 дней'},{'id':'90','label':'90 дней'},
                {'id':'365','label':'1 год'},{'id':'unlimited','label':'Без ограничения срока'}])
            if duration is None:return
            expires=('9999-12-31T23:59:59+00:00' if duration=='unlimited' else (datetime.now(timezone.utc)+timedelta(days=int(duration))).isoformat())
        services=[{'kind':kind,'node':node,'expires':expires if kind=='lampac' else None}
                  for kind in wanted for node in selections[kind]]
    limits=None
    if 'vpn' in kinds:
        catalog=ui.read_payload('users-catalog')
        if catalog is None:return
        profiles=assignment_menu.edit(ui,name,catalog['profiles'],[])
        if not profiles:return
        import device_limits
        limits=device_limits.editor(ui)
        if limits is None:return
    spec={'id':provision.identifier(name),'name':name,'profiles':profiles,'services':services}
    state=ui.console.waiting_call(lambda:provision.prepare(spec,limits) if limits and any(limits.values()) else provision.prepare(spec),'Проверяю план создания')
    confirmed=False
    try:
        ui.title('✅ Проверить и создать • '+name)
        ui.print(f'Подключений VPN · {len(profiles)}. Доступ откроется после проверки.' if profiles else 'Пользователь без VPN.')
        if limits:
            for line in device_limits.summary(limits):ui.print(line)
        for index,service in enumerate(services):
            ui.print(('Lampac' if service['kind']=='lampac' else 'TorrServer')+' • '+ui.console.node_label(service['node']))
            if service['kind']=='torrserver':ui.print('  Логин: '+provision.service_account(state,index))
            if service['kind']=='lampac':ui.print('  Срок: '+('без ограничения' if service['expires'].startswith('9999') else service['expires'][:10]))
        if state['dns_nodes']:ui.print('DNS и правила подписки: действующая политика, личный ключ выдастся автоматически.')
        if services:ui.print('Личные коды и пароли будут созданы и привязаны автоматически. Сервисам потребуется короткий перезапуск.')
        if profiles:ui.print('VPN добавится без перезапуска Xray. Если вход не готов, создание остановится.')
        confirmed=ui.confirm_operation('Создать пользователя и выдать выбранное')
    finally:
        if not confirmed:provision.cancel(state['operation'])
    if not confirmed:return
    try:
        ui.console.waiting_call(lambda:provision.apply(state['operation']),'Создаю и проверяю личные доступы')
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError):
        ui.print('Создание не завершено. Проверяю ответы нод и восстановление.')
        try:
            ui.console.waiting_call(lambda:provision.rollback(state['operation']),'Отзываю только новые доступы этой операции')
            ui.print('Создание отменено, восстановление подтверждено.')
        except (ValueError,RuntimeError,OSError,subprocess.SubprocessError):
            ui.print('⚠ Нода не подтвердила восстановление. Операция сохранена; при следующем входе в создание будет доступна проверка. Новые доступы повторно не создаются.')
        return
    from user_services_menu import access
    created={'id':spec['id'],'name':name,'enabled':bool(profiles),'profiles':profiles}
    access(ui,created)
    if profiles:
        from reissue_pin import after_creation
        after_creation(ui,created)
    ui.print('✅ '+name+': выбранные доступы созданы и проверены.')
    ui.prompt('Enter — открыть карточку пользователя: ')
    return spec['id']
