"""Confirmed, resumable removal of a disabled user's explicitly owned access.

Each node keeps its native private backup and operation receipt. Successful
revocations are NOT automatically resurrected if a later node is unavailable.
The central record is removed last; ambiguous delivery is reconciled by token.
"""
import copy
import time
import secrets
import subprocess
import user_provisioning as p


def key(row):return (row['node'],row['kind'],row['account'])


def current_user(identifier):
    return next((u for u in p.read('users-list') if u['id']==identifier),None)


def check_user(user,expected):
    if not user or user.get('enabled') or user.get('role')=='owner' or p.user_snapshot(user)!=expected:
        raise ValueError('Карточка изменилась или VPN включён. Удаление остановлено; обновите карточку.')


def dns_records(identifier):
    records=p.read('subscriber-dns-status').get('subscriber_dns')
    if not isinstance(records,list):raise p.Uncertain('Состояние личного DNS не получено')
    return [r for r in records if r['user']==identifier and r['state'] not in ('revoked','rolled_back')]


def account(row,user):
    report=p.read('user-services-catalog',{'user':user,'node':row['node'],'kind':row['kind']})
    if not isinstance(report.get('accounts'),list):raise p.Uncertain('Состояние услуги не получено')
    return next((a for a in report['accounts'] if a['id']==row['account']),None)


def prepare(user):
    from user_access import assert_editable
    assert_editable(user['id'])
    with p.locked():
        if p.pending():raise ValueError('Сначала завершите операцию восстановления пользователей')
        expected=p.user_snapshot(user);check_user(current_user(user['id']),expected)
        links=p.read('user-services-list',{'user':user['id']})['links']
        selected=[]
        for row in links:
            if row['kind'] not in ('lampac','torrserver'):
                raise ValueError('Для удаления сначала отдельно отзовите связанный Telegram-доступ. Ничего не изменено.')
            value=account(row,user['id'])
            if not value:raise ValueError('Связанный доступ не найден. Сначала проверьте его карточку; ничего не изменено.')
            if value.get('owner'):raise ValueError('Доступ владельца защищён от удаления')
            if row['kind']=='lampac':
                status=p.read('lampac-accounts',node=row['node'])
                if status['closed'] and value['enabled'] and sum(bool(r['active']) for r in status['lampac_accounts'])<=1:
                    raise ValueError('Последний действующий код закрытого Lampac защищён. Ничего не изменено.')
            selected.append({**copy.deepcopy(row),'snapshot':value})
        dns=dns_records(user['id'])
        if any(r['state']!='committed' for r in dns):raise ValueError('Сначала завершите восстановление личного DNS; ничего не изменено')
        operation=secrets.token_hex(16);p.folder(operation).mkdir(mode=0o700)
        state={'operation':operation,'kind':'removal','created':time.time(),'state':'prepared',
               'spec':{'id':user['id'],'name':user['name']},'user_snapshot':expected,
               'services':selected,'dns':dns,'steps':[]}
        p.save(state);return state


def completed(state,name):
    return next((r for r in state['steps'] if r['key']==name and r['state']=='succeeded'),None)


def perform(state,name,action,params,node=None):
    old=next((r for r in state['steps'] if r['key']==name),None)
    if old:
        if old['state']=='succeeded':return old['result']
        if old['state']!='cancelled':raise p.Uncertain('Результат предыдущего шага ещё не подтверждён')
        state['steps'].remove(old);p.save(state)
    return p.step(state,name,action,params,node)


def apply(operation):
    with p.locked():
        state=p.load(operation)
        if state.get('kind')!='removal':raise ValueError('Операция не является удалением')
        if state['state']=='committed':return state
        if state['state']=='cancelled':raise ValueError('Удаление отменено до начала изменений')
        if state['state']=='prepared' and time.time()-state['created']>300:raise ValueError('План устарел; отмените и откройте удаление заново')
        state['state']='removing';p.save(state)
        try:
            p.reconcile(state)
            identifier=state['spec']['id'];user=current_user(identifier)
            if completed(state,'delete-user'):
                if user:raise p.Uncertain('После удаления появился пользователь с тем же ID; повтор запрещён')
            else:
                check_user(user,state['user_snapshot'])
                remaining={key(row) for i,row in enumerate(state['services']) if not completed(state,'unlink-'+str(i))}
                links=p.read('user-services-list',{'user':identifier})['links']
                if {key(r) for r in links}!=remaining:raise p.Uncertain('Связи услуг изменены извне; удаление остановлено')
                dns=dns_records(identifier)
                expected={r['operation'] for i,r in enumerate(state['dns']) if not completed(state,'dns-'+str(i))}
                if {r['operation'] for r in dns}!=expected or any(r['state']!='committed' for r in dns):
                    raise p.Uncertain('Личный DNS изменился или требует восстановления; удаление остановлено')
                # Check all remaining services before the next destructive step.
                for i,row in enumerate(state['services']):
                    found=account(row,identifier)
                    if completed(state,'revoke-'+str(i)):
                        if found:raise p.Uncertain('Удалённый доступ появился снова; повторный отзыв запрещён')
                    elif found!=row['snapshot']:raise p.Uncertain('Доступ услуги изменён извне; удаление остановлено')
                for i,row in enumerate(state['services']):
                    action='lampac-account-delete' if row['kind']=='lampac' else 'standalone-ts-delete'
                    params={'id':row['account']} if row['kind']=='lampac' else {'account':row['account']}
                    perform(state,'revoke-'+str(i),action,params,row['node'])
                    if account(row,identifier) is not None:raise p.Uncertain('Отзыв услуги не подтверждён')
                    if not completed(state,'unlink-'+str(i)):
                        current=p.read('user-services-list',{'user':identifier})
                        perform(state,'unlink-'+str(i),'user-services-unlink',{'user':identifier,'node':row['node'],
                            'kind':row['kind'],'revision':current['revision']})
                for i,row in enumerate(state['dns']):perform(state,'dns-'+str(i),'subscriber-dns-revoke',{'operation':row['operation']})
                if dns_records(identifier):raise p.Uncertain('Отзыв личного DNS не подтверждён')
                check_user(current_user(identifier),state['user_snapshot'])
                perform(state,'delete-user','users-delete',{'id':identifier})
                if current_user(identifier):raise p.Uncertain('Удаление записи не подтверждено')
            state.update(state='committed',finished=time.time());p.save(state);return state
        except BaseException:
            state['state']='recovery_required';p.save(state);raise


def menu(ui,user):
    state=next((s for s in p.pending() if s.get('kind')=='removal' and s['spec']['id']==user['id']),None)
    if state is not None and state['state']=='prepared' and time.time()-state['created']>300:
        p.cancel(state['operation']);state=None
    if state is None:state=ui.console.waiting_call(lambda:prepare(user),'Проверяю все личные доступы')
    ui.title('🗑 Удаление • '+state['spec']['name'])
    ui.print('VPN уже отключён. Будут удалены запись пользователя и его личная ссылка.')
    for row in state['services']:ui.print('• '+('Lampac' if row['kind']=='lampac' else 'TorrServer')+' · '+ui.console.node_label(row['node']))
    for row in state['dns']:ui.print('• Личный DNS · '+', '.join(row['nodes']))
    ui.print('Услуги сохраняют резервные копии перед изменением. Коротко перезапустятся только затронутые сервисы; VPN не перезапускается.')
    ui.print('При сбое уже отозванные доступы останутся отозванными. Удаление можно продолжить из журнала восстановления; повторные отзывы не отправляются вслепую.')
    confirmed=False
    try:confirmed=ui.confirm_operation('Удалить перечисленные доступы и пользователя')
    finally:
        if not confirmed and state['state']=='prepared':p.cancel(state['operation'])
    if not confirmed:return False
    try:ui.console.waiting_call(lambda:apply(state['operation']),'Удаляю и проверяю личные доступы')
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError) as error:
        ui.print('⚠ Удаление приостановлено: '+str(error))
        ui.print('Результаты шагов сохранены. Откройте «Пользователи» снова для сверки и продолжения.');return False
    ui.print('✅ Пользователь и перечисленные доступы удалены. Отсутствие записи проверено на главной ноде.')
    ui.prompt('Enter — вернуться к списку пользователей: ');return True
