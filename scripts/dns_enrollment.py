"""Primary-only DNS enrollment; private bounded transport and durable decision."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
import uuid
import native_transaction as tx
import dns_enrollment_policy as policy

BASE=Path('/var/lib/dkbox2/dns-enrollment')
USERS=Path('/var/lib/dkbox2/users')
SSH=Path('/etc/dkbox2/peers/ssh_config')


def local():return json.loads(Path('/etc/dkbox2/management.json').read_text())
def peers():
    from management_ui import peer_nodes
    return [local()['node'],*peer_nodes(SSH)]
def folder(op):
    from dns_enrollment_node import token
    return BASE/token(op)
def read(op):return json.loads((folder(op)/'state.json').read_text())
def save(op,s):tx.atomic(folder(op)/'state.json',json.dumps(s).encode())


def call(node,request):
    if node not in peers():raise ValueError('Unregistered node')
    args=['python3',str(Path(__file__).with_name('dns_enrollment_node.py'))] if node==local()['node'] else ['ssh','-o','BatchMode=yes','-o','ConnectTimeout=8','-F',str(SSH),'dkbox2-'+node,'dns-enrollment']
    result=subprocess.run(args,input=json.dumps(request),text=True,capture_output=True,timeout=390)
    if result.returncode:raise ValueError('DNS: нода '+node+' не подтвердила операцию')
    value=json.loads(result.stdout)
    if value.get('ok') is not True:raise ValueError('DNS: отказ ноды '+node)
    return value['result']


def source():
    from dns_policy import nodes
    from coordinator_dns import path as coordinator_path
    keys=json.loads(coordinator_path(USERS/'dns-keys.json').read_text())
    registry=json.loads((USERS/'registry.json').read_text())
    enrolled=list(nodes()) or [local()['node']]
    if not set(enrolled)<=set(peers()):raise ValueError('DNS-инвентарь содержит незарегистрированную ноду')
    observations={n:call(n,{'operation':'authorization'}) for n in enrolled}
    active=authorized_map(keys,registry,observations)
    receipts=[]
    for p in Path('/var/lib/dkbox2/subscriber-dns').glob('*/state.json'):
        state=json.loads(p.read_text())
        if state['state'] not in ('committed','rolled_back','revoked'):raise ValueError('Сначала завершите операцию личного DNS')
        if state['state']=='committed':receipts.append({'operation':p.parent.name,**state})
    credentials=policy.credentials(keys,active,registry,receipts)
    stamp=tx.digest(json.dumps([keys,active,registry,receipts,observations],sort_keys=True).encode())
    return credentials,stamp


def authorized_map(keys,registry,observations):
    """Use agreement of enrolled resolvers, never revive a partially revoked key."""
    import re
    enabled={'owner'}|{u['id'] for u in registry.get('users',[]) if u.get('enabled')}
    result={}
    if not observations:raise ValueError('Нет подтверждённых источников DNS-ключей')
    for rows in observations.values():
        if not isinstance(rows,list) or len(rows)>8192:raise ValueError('Invalid DNS authorization response')
        if any(not isinstance(r,dict) or set(r)!={'identity','fingerprint'} or not re.fullmatch('[a-z][a-z0-9_-]{0,63}',r['identity']) or not re.fullmatch('[a-f0-9]{64}',r['fingerprint']) for r in rows):raise ValueError('Invalid DNS authorization response')
    for user,value in keys.items():
        if user not in enabled:continue
        fingerprint=tx.digest(policy.key(value).encode())
        names=[[r['identity'] for r in rows if r['fingerprint']==fingerprint] for rows in observations.values()]
        if not any(names):continue
        if any(len(n)!=1 for n in names):raise ValueError('DNS-ключ принят не всеми текущими резолверами; сначала согласуйте доступы')
        identity='owner' if user=='owner' else names[0][0]
        if user!='owner' and any(n!=[identity] for n in names):raise ValueError('Разные владельцы DNS-ключа на нодах')
        if identity in result and result[identity]!=value:raise ValueError('DNS identity collision')
        result[identity]=value
    return result


def prepare(node):
    from dns_policy import nodes
    if local()['role']!='primary':raise ValueError('Use primary node')
    if any(json.loads(p.read_text())['state'] not in ('complete','rolled_back','preparation_failed') for p in BASE.glob('*/state.json')):raise ValueError('Завершите предыдущую синхронизацию DNS')
    registered=peers();selected=list(dict.fromkeys(node if isinstance(node,list) else [node]))
    if not selected or not set(selected)<=set(registered):raise ValueError('Choose registered DNS nodes')
    existing=nodes()
    if not set(existing)<=set(registered):raise ValueError('DNS-инвентарь содержит незарегистрированную ноду')
    # A transferred coordinator may not yet serve the fleet keys itself.
    if local()['node'] not in existing and local()['node'] not in selected:selected.insert(0,local()['node'])
    names=[n for n in registered if n in existing or n in selected]
    members=[call(n,{'operation':'identity'}) for n in names]
    if [m['id'] for m in members]!=names:raise ValueError('Identity mismatch')
    new=[n for n in members if n['id'] in selected]
    credentials,stamp=source();op=uuid.uuid4().hex;folder(op).mkdir(parents=True,mode=0o700)
    state={'state':'preparing','node':', '.join(selected),'additions':selected,'members':members,'plans':{},'source':stamp,'created':time.time()};save(op,state)
    system_key=secrets.token_hex(32)
    try:
        for n in names:
            request={'operation':'prepare','id':op,'new':new,'members':members,'system_key':system_key,'credentials':credentials,'receipts':[c['receipt'] for c in credentials if c['receipt']] if n==local()['node'] else []}
            state['plans'][n]=call(n,request);save(op,state)
        state['state']='prepared';save(op,state);return op,state
    except BaseException:state['state']='preparation_failed';save(op,state);raise


def rollback(op):
    state=read(op)
    if state['state']=='committing':raise ValueError('Durable commit must finish')
    unresolved=[]
    # Publish rollback before withdrawing destination keys.
    additions=state.get('additions',[state['node']])
    order=[n for n in state['plans'] if n not in additions]+additions
    for n in dict.fromkeys(order):
        if n in additions and unresolved:
            unresolved.append(n);continue
        try:call(n,{'operation':'rollback','id':op})
        except Exception:unresolved.append(n)
    state.update(state='needs_recovery' if unresolved else 'rolled_back',unresolved=unresolved);save(op,state)
    return state


def finish(op):
    state=read(op)
    if state['state']=='complete':return state
    if state['state']!='committing':raise ValueError('No commit decision')
    for n in state['plans']:call(n,{'operation':'accept','id':op})
    state.update(state='complete',subscription_state='pending');save(op,state);return state


def refresh_subscriptions(op):
    """Run outside the users lock: exporter takes that lock itself."""
    import cluster_menu
    state=read(op)
    if state['state']!='complete':raise ValueError('DNS not committed')
    if state.get('subscription_state')=='complete':return state
    if not cluster_menu.CONFIG.exists():
        state['subscription_state']='complete';save(op,state);return state
    try:
        c=cluster_menu.settings();cluster_menu.publish(c)
        results=cluster_menu.sync(c)
        state['subscription_replicas']={n:ok for n,ok in results}
        state['subscription_state']='complete' if all(ok for _,ok in results) else 'pending'
    except Exception:
        state['subscription_state']='pending'
    save(op,state);return state


def apply(op):
    state=read(op)
    if state['state']!='prepared' or source()[1]!=state['source']:raise ValueError('Данные DNS изменились. Отмените сохранённый план и подготовьте новый.')
    tx.run(['systemctl','is-active','--quiet','dkbox2-dns-enrollment-recovery.timer'])
    state['state']='applying';save(op,state)
    try:
        additions=state.get('additions',[state['node']])
        order=list(dict.fromkeys(additions+[n for n in state['plans'] if n not in additions and n!=local()['node']]+[local()['node']]))
        for n in order:
            call(n,{'operation':'apply','id':op,'fingerprint':state['plans'][n]['fingerprint']})
        for n in order:
            call(n,{'operation':'verify','id':op})
            call(n,{'operation':'verify-remote','id':op})
        for n in order:call(n,{'operation':'hold','id':op})
        state['state']='committing';save(op,state)
    except BaseException:rollback(op);raise
    return finish(op)


def recover():
    for p in BASE.glob('*/state.json'):
        state=json.loads(p.read_text())
        if state['state']=='committing':finish(p.parent.name)
        elif state['state'] in ('applying','needs_recovery'):rollback(p.parent.name)


def menu(ui,node=None):
    op=_menu(ui,node)
    if not op:return
    state=refresh_subscriptions(op)
    if state['subscription_state']=='complete':ui.print('DNS добавлен, подписки обновлены на всех адаптерах. На устройствах обновите подписку; ручной DoH/DoT не меняется.')
    else:ui.print('DNS применён. Не все адаптеры подтвердили подписки; повтор передачи выполнит восстановление. Статус можно проверить в этом меню.')


def _menu(ui,node=None):
    import fcntl
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (USERS/'.lock').open('a') as lock,(BASE/'.lock').open('a') as own:
        fcntl.flock(lock,fcntl.LOCK_EX);fcntl.flock(own,fcntl.LOCK_EX)
        pending=[p for p in BASE.glob('*/state.json') if json.loads(p.read_text())['state'] not in ('complete','rolled_back','preparation_failed') or json.loads(p.read_text()).get('subscription_state')=='pending']
        if pending:
            op=ui.select_items('Незавершённое подключение DNS',[{'id':p.parent.name,'label':json.loads(p.read_text())['node']} for p in pending])
            if not op:return
            state=read(op)
            phase=state['state']
            if phase!='prepared':ui.print('DNS · '+state['node'].upper())
            if phase=='complete':
                ui.print('Настройки уже применены. Осталось передать подписки.')
                if ui.confirm_operation('Повторить отправку подписок на ноды'):return op
                return
            if phase=='committing':
                ui.print('Решение о применении записано. Можно только завершить синхронизацию.')
                if not ui.confirm_operation('Завершить применение DNS и обновить подписки'):return
                finish(op)
                return op
            if phase in ('applying','needs_recovery'):
                ui.print('Применение не завершилось. Возврат прежних настроек может прервать соединения.')
                if not ui.confirm_operation('Вернуть предыдущие настройки DNS на нодах'):return
                restored=rollback(op)
                if restored['state']=='rolled_back':ui.print('Прежние настройки DNS восстановлены.')
                else:ui.print('Откат не подтверждён на нодах · '+', '.join(restored['unresolved']))
                return
            if phase not in ('prepared','preparing'):
                raise ValueError('Неизвестный этап синхронизации DNS. Проверьте журнал.')
            # Neither state can have issued an apply. Leave the node snapshots
            # untouched and retire only the local plan under both locks.
            if phase=='preparing':
                ui.print('Подготовка была прервана до применения настроек.')
                action='discard'
            else:
                action=ui.select_items('План DNS · '+state['node'].upper(),[
                    {'id':'review','label':'📋 Проверить подготовленный план'},
                    {'id':'discard','label':'↩ Отменить план DNS'}])
            if action=='discard':
                ui.print('DNS и подписки останутся без изменений.')
                if ui.confirm_operation('Удалить сохранённый план DNS'):
                    state.update(state='rolled_back',cancelled_before_apply=True)
                    save(op,state)
                    ui.print('План отменён. Можно подготовить новый.')
                return
            if action!='review':return
        else:
            node=node or ui.select_items('Подключить DNS ноды',[{'id':n,'label':n.upper()} for n in peers()])
            if not node:return
            ui.print('Проверяю DNS нод и готовлю резервные копии. Настройки пока не меняются.')
            op,state=prepare(node)
        restarts=[n.upper() for n,p in state['plans'].items() if p['xray_restart']]
        ui.print('Добавить DNS '+state['node'].upper()+' в резервы нод и подписки.')
        ui.print('Ноды · '+', '.join(n.upper() for n in state['plans']))
        ui.print('Сохранятся ключи, прямые маршруты и публичные резервы.')
        ui.print('Обновятся настройки Nginx. Адаптеры подписок перезапустятся.')
        if restarts:
            ui.print('⚠ Перезапуск Xray · '+', '.join(restarts))
            ui.print('Возможен короткий обрыв VPN.')
        else:ui.print('Xray продолжит работу без перезапуска.')
        if not ui.confirm_operation('Применить резервы DNS'):
            ui.print('DNS не изменён. План сохранён. Откройте этот пункт снова для проверки или отмены плана.')
            return
        apply(op);return op


if __name__=='__main__':
    import sys,fcntl
    if os.geteuid()!=0 or os.environ.get('SSH_ORIGINAL_COMMAND'):raise SystemExit('Local administrator required')
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (USERS/'.lock').open('a') as lock,(BASE/'.lock').open('a') as own:
        fcntl.flock(lock,fcntl.LOCK_EX);fcntl.flock(own,fcntl.LOCK_EX)
        if sys.argv[1:]==['recover']:recover()
        else:raise SystemExit('Unsupported action')
    for p in BASE.glob('*/state.json'):
        state=json.loads(p.read_text())
        if state['state']=='complete' and state.get('subscription_state')=='pending':refresh_subscriptions(p.parent.name)
