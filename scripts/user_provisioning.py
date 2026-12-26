"""Durable, terminal-only onboarding composed from audited native operations.

Each node's confirmation token is saved BEFORE delivery. Recovery consults that
exact token, never repeats an uncertain create or guesses a Lampac code. No
password, subscription URL or service code is stored in this journal.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

BASE=Path('/var/lib/dkbox2/onboarding')
ROLE=Path('/etc/dkbox2/management.json')
TERMINAL={'committed','rolled_back','cancelled'}

class Uncertain(RuntimeError):pass

CYRILLIC_LOGIN=str.maketrans(dict(zip(
    'абвгдеёжзийклмнопрстуфхцчшщъыьэюя',
    ['a','b','v','g','d','e','e','zh','z','i','y','k','l','m','n','o','p','r','s','t','u','f','h','ts','ch','sh','sch','','y','','e','yu','ya'])))

def friendly_login(name,used):
    base=re.sub(r'[^a-z0-9]+','-',name.casefold().translate(CYRILLIC_LOGIN)).strip('-')[:32]
    if not base:base='dkbox-'+secrets.token_hex(5)
    used={str(v).casefold() for v in used}|{'dkbox_admin','owner'}
    candidate=base;index=2
    while candidate in used:
        suffix='-'+str(index);candidate=base[:32-len(suffix)].rstrip('-')+suffix;index+=1
    return candidate

def service_account(state,index):
    return state.get('service_accounts',{}).get(str(index),state['spec']['id'])

def identifier(name):
    # Human names are independent of unique machine identities.
    return 'u'+secrets.token_hex(8)

def validate(spec,existing=False):
    if not isinstance(spec,dict) or set(spec)!={'id','name','profiles','services'}:raise ValueError('Некорректный план пользователя')
    if not isinstance(spec['id'],str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}' if existing else r'u[a-f0-9]{16}',spec['id']):raise ValueError('Некорректный внутренний ID')
    if not isinstance(spec['name'],str) or not 1<=len(spec['name'])<=80 or any(ord(c)<32 for c in spec['name']):raise ValueError('Имя должно содержать от 1 до 80 символов')
    profiles=spec['profiles'];services=spec['services']
    if not isinstance(profiles,list) or len(profiles)>256 or any(not isinstance(p,str) or not re.fullmatch('[a-z0-9-]+',p) for p in profiles) or len(set(profiles))!=len(profiles):raise ValueError('Некорректные подключения')
    if not isinstance(services,list) or len(services)>16:raise ValueError('Некорректные сервисы')
    seen=set()
    for service in services:
        if not isinstance(service,dict) or set(service)!={'node','kind','expires'}:raise ValueError('Некорректный сервис')
        if not isinstance(service['node'],str) or not re.fullmatch('[a-z][a-z0-9-]{0,20}',service['node']):raise ValueError('Некорректная нода')
        if service['kind'] not in ('lampac','torrserver'):raise ValueError('Неизвестный сервис')
        key=(service['node'],service['kind'])
        if key in seen:raise ValueError('Повторяющийся сервис')
        seen.add(key)
        if service['kind']=='lampac':
            from lampac_accounts import expiration
            if expiration(service['expires'])<=datetime.now(timezone.utc):raise ValueError('Срок Lampac уже истёк')
        elif service['expires'] is not None:raise ValueError('Срок TorrServer пока не поддерживается')
    if not profiles and not services:raise ValueError('Выберите хотя бы одну услугу')
    return spec

def nodes():
    role=json.loads(ROLE.read_text(encoding='utf-8'))
    if role.get('role')!='primary':raise ValueError('Создание доступно на главной ноде')
    from management_ui import peer_nodes
    return [role['node'],*peer_nodes()]

def call(node,request):
    local=json.loads(ROLE.read_text(encoding='utf-8'))['node']
    if node is None or node==local:
        from management_control import execute
        return execute(request)
    if node not in nodes():raise ValueError('Нода не зарегистрирована')
    result=subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=8','-F','/etc/dkbox2/peers/ssh_config','dkbox2-'+node,'control'],
                          input=json.dumps(request),text=True,capture_output=True,timeout=390)
    if result.returncode:raise Uncertain('Нет ответа от '+node.upper())
    return json.loads(result.stdout)

def read(action,params=None,node=None):
    result=call(node,{'action':action,'params':params or {}})
    if not result.get('ok'):raise Uncertain('Не удалось прочитать '+action)
    return json.loads(result['output'])

def folder(operation):
    if not isinstance(operation,str) or not re.fullmatch('[a-f0-9]{32}',operation):raise ValueError('Некорректная операция')
    return BASE/operation

def load(operation):return json.loads((folder(operation)/'state.json').read_text(encoding='utf-8'))
def save(state):
    from native_transaction import atomic
    atomic(folder(state['operation'])/'state.json',json.dumps(state,ensure_ascii=False).encode())

@contextmanager
def locked():
    import fcntl
    nodes();BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (BASE/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        yield

def pending():
    return [json.loads(p.read_text(encoding='utf-8')) for p in sorted(BASE.glob('*/state.json')) if json.loads(p.read_text(encoding='utf-8'))['state'] not in TERMINAL]

def inventory():
    result=[]
    for node in nodes():
        row={'node':node,'lampac':False,'torrserver':False,'errors':[],'status':{}}
        for kind,action in [('lampac','lampac-accounts'),('torrserver','standalone-ts-status')]:
            try:
                value=read(action,node=node)
                row[kind]=bool(value.get('closed')) if kind=='lampac' else bool(value.get('installed') and value.get('active'))
                row['status'][kind]=('closed' if value.get('closed') else 'open') if kind=='lampac' else ('not_installed' if not value.get('installed') else 'active' if value.get('active') else 'stopped')
            except (ValueError,RuntimeError,OSError,subprocess.SubprocessError):
                row['errors'].append(kind);row['status'][kind]='unknown'
        result.append(row)
    return result

def user_snapshot(user):
    return {key:user.get(key) for key in ('id','name','enabled','profiles','role')}

def preflight(spec,existing=None):
    validate(spec,existing=existing is not None);allowed=nodes()
    current=next((u for u in read('users-list') if u['id']==spec['id']),None)
    if existing is None:
        if current:raise ValueError('Запись уже существует; чужие доступы не изменены')
    else:
        if not current or user_snapshot(current)!=existing:raise ValueError('Карточка пользователя изменилась; повторите выбор')
        if spec['profiles']:raise ValueError('Выдача услуг не меняет VPN')
        links=read('user-services-list',{'user':spec['id']})['links']
        if any((r['node'],r['kind']) in {(s['node'],s['kind']) for s in spec['services']} for r in links):
            raise ValueError('Эта услуга уже связана с пользователем')
    if spec['profiles']:
        catalog=read('users-catalog')
        if not set(spec['profiles'])<={p['id'] for p in catalog['profiles']}:raise ValueError('Выбранные подключения уже изменились')
    for service in spec['services']:
        if service['node'] not in allowed:raise ValueError('Нода больше не зарегистрирована')
        value=read('lampac-accounts' if service['kind']=='lampac' else 'standalone-ts-status',node=service['node'])
        if service['kind']=='lampac':
            if not value.get('closed'):raise ValueError('Lampac на '+service['node'].upper()+' открыт; личный закрытый доступ не выдаётся')
        elif not value.get('installed') or not value.get('active') or any(r['id']==spec['id'] for r in value['accounts']):raise ValueError('TorrServer недоступен или логин занят')
    dns=[]
    if spec['profiles'] and read('subscriber-dns-status')['requires_legacy_four_nodes']:
        if not {'ru','fi','de','nl'}<=set(allowed):raise ValueError('Для действующей DNS-политики нужны все четыре ноды')
        dns=['ru','fi','de','nl']
    return dns

def prepare_services(user,services):
    from user_access import assert_editable
    assert_editable(user['id'])
    with locked():
        if pending():raise ValueError('Сначала завершите восстановление предыдущей операции')
        spec={'id':user['id'],'name':user['name'],'profiles':[],'services':services}
        existing=user_snapshot(user);preflight(spec,existing)
        operation=secrets.token_hex(16);folder(operation).mkdir(mode=0o700)
        logins={}
        for index,service in enumerate(services):
            if service['kind']=='torrserver':
                used={r['id'] for r in read('standalone-ts-status',node=service['node'])['accounts']}
                logins[str(index)]=friendly_login(user['name'],used)
        state={'operation':operation,'created':time.time(),'state':'prepared','spec':spec,'existing_user':existing,'dns_nodes':[],'steps':[],'service_accounts':logins}
        save(state);return state

def prepare(spec,limits=None):
    with locked():
        if pending():raise ValueError('Сначала завершите восстановление предыдущего создания')
        if limits:
            import device_limits as dl
            if not spec['profiles']:raise ValueError('VPN required')
            dl.request(dl.settings(),'0'*64,limits['devices'],dl.network(limits,spec))
        dns=preflight(spec);operation=secrets.token_hex(16)
        logins={}
        for index,service in enumerate(spec['services']):
            if service['kind']=='torrserver':
                used={r['id'] for r in read('standalone-ts-status',node=service['node'])['accounts']}
                logins[str(index)]=friendly_login(spec['name'],used)
        folder(operation).mkdir(mode=0o700)
        state={'operation':operation,'created':time.time(),'state':'prepared','spec':spec,'dns_nodes':dns,'steps':[],'service_accounts':logins}
        if limits:state['limits']=limits
        save(state);return state

def cancel(operation):
    with locked():
        state=load(operation)
        if state['state']!='prepared' or state['steps']:raise ValueError('Операция уже запущена; используйте восстановление')
        state['state']='cancelled';save(state)

def step(state,key,action,params,node=None):
    previous=next((r for r in state['steps'] if r['key']==key),None)
    if previous is not None:raise Uncertain('Повтор шага запрещён; используйте восстановление')
    row={'key':key,'node':node,'action':action,'params':params,'token':None,'state':'preparing'}
    state['steps'].append(row);save(state)
    prepared=call(node,{'action':action,'params':params,'phase':'preview'})
    if not prepared.get('token'):raise Uncertain('Подготовка не подтверждена')
    row.update(token=prepared['token'],state='prepared');save(state)
    # Persist token before the first potentially mutating packet.
    result=call(node,{'action':action,'params':params,'phase':'apply','token':row['token']})
    if not result.get('ok'):raise Uncertain('Результат изменения требует проверки на ноде')
    row.update(state='succeeded',result=json.loads(result['output']));save(state)
    return row['result']

def link(state,key,node,kind,account):
    current=read('user-services-list',{'user':state['spec']['id']})
    return step(state,key,'user-services-link',{'user':state['spec']['id'],'node':node,'kind':kind,'account':account,'revision':current['revision']})

def verify(state):
    spec=state['spec'];user=next((u for u in read('users-list') if u['id']==spec['id']),None)
    if 'existing_user' in state:
        if not user or user_snapshot(user)!=state['existing_user']:raise Uncertain('Существующий пользователь изменился')
    elif not user or user['name']!=spec['name'] or user['enabled']!=bool(spec['profiles']) or set(user['profiles'])!=set(spec['profiles']):raise Uncertain('Карточка пользователя не совпала с планом')
    links=read('user-services-list',{'user':spec['id']})['links']
    for index,service in enumerate(spec['services']):
        created=next(r for r in state['steps'] if r['key']=='service-'+str(index))
        account=created['result']['id'] if service['kind']=='lampac' else service_account(state,index)
        if not any(r['node']==service['node'] and r['kind']==service['kind'] and r['account']==account for r in links):raise Uncertain('Личный доступ не привязан')
        value=read('user-services-catalog',{'user':spec['id'],'node':service['node'],'kind':service['kind']})
        if not any(r['id']==account and r['enabled'] for r in value['accounts']):raise Uncertain('Выданный доступ не подтверждён')
    if spec['profiles']:
        report=read('users-check-subscriptions')
        if not any(r['id']==spec['id'] and r['status']=='ok' for r in report['results']):raise Uncertain('Личная подписка не прошла HTTPS-проверку')

def apply(operation):
    with locked():
        state=load(operation)
        if state.get('kind')=='removal':raise ValueError('Откройте восстановление удаления пользователя')
        if state['state']=='committed':return state
        if state['state']!='prepared' or state['steps']:raise ValueError('Повтор создания запрещён; откройте восстановление')
        if time.time()-state['created']>300:raise ValueError('План устарел. Отмените его и создайте новый')
        spec=validate(state['spec'],existing='existing_user' in state);state['dns_nodes']=preflight(spec,state.get('existing_user'))
        for index,service in enumerate(spec['services']):
            if service['kind']=='torrserver':
                login=service_account(state,index)
                from torrserver_native import identifier as validate_login
                validate_login(login)
                if any(r['id'].casefold()==login.casefold() for r in read('standalone-ts-status',node=service['node'])['accounts']):
                    raise ValueError('Логин занят после подготовки. Создайте новый план; чужой доступ не изменён.')
        state['state']='applying';save(state)
        try:
            if 'existing_user' not in state:step(state,'user','users-create',{'id':spec['id'],'name':spec['name']})
            for index,service in enumerate(spec['services']):
                kind=service['kind'];node=service['node']
                action='lampac-account-create' if kind=='lampac' else 'standalone-ts-create'
                params={'expires':service['expires']} if kind=='lampac' else {'account':service_account(state,index)}
                result=step(state,'service-'+str(index),action,params,node)
                link(state,'link-'+str(index),node,kind,result['id'] if kind=='lampac' else service_account(state,index))
            if spec['profiles']:
                step(state,'assign','users-assign',{'id':spec['id'],'profiles':spec['profiles']})
                if state['dns_nodes']:
                    step(state,'dns','subscriber-dns-issue',{'user':spec['id'],'nodes':state['dns_nodes']})
                if state.get('limits'):
                    from device_limits import provision_new
                    def persist(plan):
                        state['limit_transaction']=plan
                        save(state)
                    provision_new(spec,state['limits'],persist)
                step(state,'enable','users-enable',{'id':spec['id']})
            verify(state);state['state']='committed';state['finished']=time.time();save(state)
            return state
        except BaseException:
            state['state']='recovery_required';save(state)
            # Acknowledgement can be lost AFTER success. Preserve the exact
            # operation tokens; never issue another account on a blind retry.
            raise

def confirmed_enable_rollback(row, result):
    # Only trust the local cluster's terminal receipt for this exact step.
    if (row['key']!='enable' or row['action']!='users-enable' or row.get('node')
            or result.get('action')!='users-enable' or result.get('state')!='failed'):
        return False
    from cluster_users import management_outcome
    outcome=management_outcome(row['token'])
    return bool(outcome and outcome==result.get('result') and outcome['pending'] is False
                and outcome['ok'] is False and json.loads(outcome['output'])['state']=='rolled_back')


def reconcile(state):
    for row in state['steps']:
        if row['state'] in ('succeeded','cancelled'):continue
        if row['token'] is None:row['state']='cancelled';save(state);continue
        result=call(row['node'],{'action':'operation-status','token':row['token']})
        if result.get('state')=='prepared':
            result=call(row['node'],{'action':'operation-cancel','token':row['token']})
        if result.get('state')=='cancelled':row['state']='cancelled'
        elif confirmed_enable_rollback(row,result):
            row.update(state='cancelled',recovery='cluster-confirmed-enable-rollback')
        elif result.get('state')=='failed' and row['action'] in ('lampac-account-create','lampac-account-delete') and result.get('result',{}).get('restored') is True:
            row.update(state='cancelled',recovery='node-confirmed-original-files-and-health')
        elif result.get('state')=='succeeded' and result.get('result',{}).get('ok'):
            row.update(state='succeeded',result=json.loads(result['result']['output']))
        else:raise Uncertain('Нода ещё не подтвердила состояние '+row['action']+'. Автоматический повтор запрещён.')
        save(state)

def undo(state,key,action,params,node=None):
    name='undo-'+key
    old=next((r for r in state['steps'] if r['key']==name),None)
    if old:
        if old['state']=='succeeded':return
        if old['state']=='cancelled':
            state['steps'].remove(old);save(state)
        else:raise Uncertain('Откат ожидает подтверждения ноды')
    step(state,name,action,params,node)

def rollback(operation):
    with locked():
        state=load(operation)
        if state.get('kind')=='removal':raise ValueError('Подтверждённое удаление продолжается; отозванные доступы не восстанавливаются автоматически')
        if state['state']=='rolled_back':return state
        if state['state'] in ('committed','cancelled'):raise ValueError('Завершённое создание не откатывается; управляйте пользователем через карточку')
        state['state']='rolling_back';save(state)
        try:
            reconcile(state);spec=state['spec'];created=next((r for r in state['steps'] if r['key']=='user' and r['state']=='succeeded'),None)
            if 'existing_user' in state:
                current=next((u for u in read('users-list') if u['id']==spec['id']),None)
                if not current or user_snapshot(current)!=state['existing_user']:raise Uncertain('Пользователь изменён извне; откат услуг остановлен')
                for index,service in reversed(list(enumerate(spec['services']))):
                    made=next((r for r in state['steps'] if r['key']=='service-'+str(index) and r['state']=='succeeded'),None)
                    if not made:continue
                    kind=service['kind'];node=service['node'];account=made['result']['id'] if kind=='lampac' else service_account(state,index)
                    links=read('user-services-list',{'user':spec['id']})
                    linked=next((r for r in links['links'] if r['node']==node and r['kind']==kind),None)
                    if linked and linked['account']!=account:raise Uncertain('Связь услуги изменена извне')
                    undo(state,'service-'+str(index),'lampac-account-delete' if kind=='lampac' else 'standalone-ts-delete',{'id':account} if kind=='lampac' else {'account':account},node)
                    if linked:undo(state,'link-'+str(index),'user-services-unlink',{'user':spec['id'],'node':node,'kind':kind,'revision':links['revision']})
                state.update(state='rolled_back',finished=time.time());save(state);return state
            if created:
                user=next((u for u in read('users-list') if u['id']==spec['id']),None)
                if user is None and not any(r['key']=='undo-user' and r['state']=='succeeded' for r in state['steps']):
                    raise Uncertain('Запись удалена извне; нужно отдельно сверить созданные сервисные доступы')
                if user:
                    # Do not destroy changes made independently after this wizard.
                    if user['name']!=spec['name'] or not set(user['profiles'])<=set(spec['profiles']):raise Uncertain('Пользователь изменён извне; откат остановлен')
                    if user['enabled']:
                        if not any(r['key']=='enable' and r['state']=='succeeded' for r in state['steps']):raise Uncertain('Пользователь включён извне')
                        undo(state,'enable','users-disable',{'id':spec['id']})
                    dns=next((r for r in state['steps'] if r['key']=='dns' and r['state']=='succeeded'),None)
                    if dns:undo(state,'dns','subscriber-dns-revoke',{'operation':dns['result']['operation']})
                    for index,service in reversed(list(enumerate(spec['services']))):
                        made=next((r for r in state['steps'] if r['key']=='service-'+str(index) and r['state']=='succeeded'),None)
                        if not made:continue
                        kind=service['kind'];node=service['node'];account=made['result']['id'] if kind=='lampac' else service_account(state,index)
                        current=read('user-services-list',{'user':spec['id']})
                        linked=next((r for r in current['links'] if r['node']==node and r['kind']==kind),None)
                        if linked and linked['account']!=account:raise Uncertain('Связь сервиса изменена извне')
                        # Revoke first, then remove the directory link.
                        undo(state,'service-'+str(index),'lampac-account-delete' if kind=='lampac' else 'standalone-ts-delete',{'id':account} if kind=='lampac' else {'account':account},node)
                        if linked:undo(state,'link-'+str(index),'user-services-unlink',{'user':spec['id'],'node':node,'kind':kind,'revision':current['revision']})
                    undo(state,'user','users-delete',{'id':spec['id']})
                if any(u['id']==spec['id'] for u in read('users-list')):raise Uncertain('Удаление новой записи не подтверждено')
            if state.get('limit_transaction'):
                from device_limits import undo_new
                undo_new(state['limit_transaction'])
            state['state']='rolled_back';state['finished']=time.time();save(state);return state
        except BaseException:
            state['state']='recovery_required';save(state);raise
