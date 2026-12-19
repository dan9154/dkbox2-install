"""Per-user service cards backed by explicit central ownership records."""
import json
from pathlib import Path
from user_service_links import KINDS

def summary(ui,user):
    report=ui.read_payload('user-services-list',{'user':user})
    if not isinstance(report,dict) or not isinstance(report.get('links'),list):return ['Lampac / TorrServer / MTProto: не удалось прочитать связи']
    lines=[]
    for kind,name in KINDS.items():
        rows=[r for r in report['links'] if r['kind']==kind]
        if not rows:lines.append(name+': не назначен');continue
        for row in rows:
            data=ui.read_payload('user-services-catalog',{'user':user,'node':row['node'],'kind':kind})
            known=isinstance(data,dict) and isinstance(data.get('accounts'),list)
            account=next((a for a in data['accounts'] if a['id']==row['account']),None) if known else None
            status='⚠ состояние не получено' if not known else '⚠ доступ не найден' if not account else '🟢 действует' if account['enabled'] else '⚪ истёк / отключён'
            line=name+' • '+ui.console.node_label(row['node'])+': '+status
            if account and account.get('expires'):line+=' · '+('бессрочно' if account['expires'].startswith('9999') else 'до '+account['expires'][:10])
            if account and kind=='torrserver':line+=' · логин '+account['id']
            lines.append(line)
    return lines

def access(ui,user,*,shared=None):
    local=json.loads(Path('/etc/dkbox2/management.json').read_text())['node']
    ui.title('🔐 Данные пользователя • '+user['name'])
    if shared:
        ui.show_shared_subscription(user['id'],shared)
    elif user.get('enabled') or user.get('profiles'):
        ui.run_visible(['python3','/opt/dkbox2/scripts/manage-users.py','url','--id',user['id']])
    else:ui.print('VPN не выдан. Личная ссылка VPN не требуется.')
    state=ui.read_payload('user-services-list',{'user':user['id']})
    if state is None:return
    for kind,name in KINDS.items():
        rows=[r for r in state['links'] if r['kind']==kind]
        if not rows:ui.print(name+': личный доступ не связан с карточкой.');continue
        for row in rows:
            ui.print(name+' • '+ui.console.node_label(row['node']))
            current=ui.read_payload('user-services-catalog',{'user':user['id'],'node':row['node'],'kind':kind})
            if current is None:continue
            if not any(r['id']==row['account'] for r in current['accounts']):
                ui.print('⚠ Этот доступ больше не найден на ноде.');continue
            target=None if row['node']==local else row['node']
            if kind=='lampac':ui.reveal_lampac_code(row['account'],target)
            else:ui.reveal_service_access(kind,row['account'],target)

def menu(ui,user):
    local=json.loads(Path('/etc/dkbox2/management.json').read_text())['node']
    while True:
        ui.title('🎛 Сервисы • '+user['name'])
        for line in summary(ui,user['id']):ui.print(line)
        ui.print('Выберите услугу и ноду: выдача, продление и данные доступа находятся в её карточке.')
        kind=ui.select_items('Сервис пользователя',[{'id':k,'label':v} for k,v in KINDS.items()])
        if kind is None:return
        while True:
            state=ui.read_payload('user-services-list',{'user':user['id']})
            if state is None:return
            nodes=list(dict.fromkeys([local]+ui.peer_nodes()))
            node=ui.select_items(KINDS[kind]+' • '+user['name'],[{'id':n,'label':ui.console.node_label(n)+
                (' · доступ назначен' if any(r['node']==n and r['kind']==kind for r in state['links']) else ' · выдать / выбрать доступ')} for n in nodes])
            if node is None:break
            target=None if node==local else node
            card(ui,user,node,kind,target)

def card(ui,user,node,kind,target):
    while True:
        state=ui.read_payload('user-services-list',{'user':user['id']})
        catalog=ui.read_payload('user-services-catalog',{'user':user['id'],'node':node,'kind':kind})
        if state is None or catalog is None:return
        link=next((r for r in state['links'] if r['node']==node and r['kind']==kind),None)
        account=next((r for r in catalog['accounts'] if link and r['id']==link['account']),None)
        ui.title(KINDS[kind]+' • '+user['name']+' • '+ui.console.node_label(node))
        if account:
            ui.print('Доступ: '+('🟢 включён' if account['enabled'] else '🔴 отключён / истёк'))
            if account.get('expires'):ui.print('Срок: '+('без ограничения' if account['expires'].startswith('9999') else 'до '+account['expires'][:10]))
            if kind=='lampac':ui.print('Режим сайта: '+('вход по кодам' if account['access_control'] else 'открытая маскировка'))
        elif link:ui.print('⚠ Связанный доступ больше не найден на ноде. Старые данные не считаются актуальными.')
        else:ui.print('Личный доступ ещё не выбран. Существующие коды и пароли сохранены.')
        options=[]
        if account:options.append(('show','🔐 Показать данные доступа'))
        if not link and kind in ('lampac','torrserver'):options.append(('create','➕ Выдать новый доступ этому пользователю'))
        if account and kind=='lampac':options.append(('extend','📅 Продлить доступ'))
        options.extend([('link','🔗 Выбрать существующий доступ'),('manage','⚙ Управление сервисом на этой ноде')])
        if link:options.append(('unlink','➖ Убрать связь из карточки'))
        for index,(_,label) in enumerate(options,1):ui.menu(str(index)+'. '+label)
        ui.menu('0. Назад · M. Главное меню');choice=ui.prompt()
        if choice=='0':return
        if not choice.isdigit() or not 1<=int(choice)<=len(options):continue
        action=options[int(choice)-1][0]
        if action=='create':
            from user_onboarding_menu import add_service
            add_service(ui,user,node,kind)
        elif action=='extend':
            from user_onboarding_menu import select_expiration
            expires=select_expiration(ui,account.get('expires'))
            if expires:
                ui.print('Новый срок: '+('без ограничения' if expires.startswith('9999') else expires[:10])+'. Код останется прежним.')
                ui.rpc('lampac-account-expires',{'id':account['id'],'expires':expires},target,True)
        elif action=='show':
            if kind=='lampac':ui.reveal_lampac_code(account['id'],target)
            else:ui.reveal_service_access(kind,account['id'],target)
        elif action=='manage':
            {'lampac':ui.lampac_menu,'torrserver':ui.standalone_ts_menu,'mtproto':ui.mtproto_menu}[kind](target)
        elif action=='link':
            if not catalog['accounts']:ui.print('Доступов нет. Создайте доступ в управлении этим сервисом.');continue
            if kind=='lampac':
                from original_menu_bridge import select_lampac_account
                selected=select_lampac_account(target)
            else:selected=ui.select_items('Выберите личный доступ',[{'id':r['id'],'label':r['label']} for r in catalog['accounts']])
            if selected is None:continue
            ui.print('Сохранится принадлежность существующего доступа пользователю. Пароль, код и состояние сервиса не меняются.')
            ui.rpc('user-services-link',{'user':user['id'],'node':node,'kind':kind,'account':selected,'revision':state['revision']},mutation=True)
        else:
            ui.print('Убирается только связь из карточки. Сам код/пароль продолжит работать; отзыв выполняется в управлении сервисом.')
            ui.rpc('user-services-unlink',{'user':user['id'],'node':node,'kind':kind,'revision':state['revision']},mutation=True)
