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
    from doh_devices import parse
    keys=json.loads((USERS/'dns-keys.json').read_text())
    active,_=parse(Path('/etc/nginx/conf.d/00-dkbox2-dns.conf').read_text())
    registry=json.loads((USERS/'registry.json').read_text())
    receipts=[]
    for p in Path('/var/lib/dkbox2/subscriber-dns').glob('*/state.json'):
        state=json.loads(p.read_text())
        if state['state'] not in ('committed','rolled_back','revoked'):raise ValueError('Сначала завершите операцию личного DNS')
        if state['state']=='committed':receipts.append({'operation':p.parent.name,**state})
    credentials=policy.credentials(keys,active,registry,receipts)
    stamp=tx.digest(json.dumps([keys,active,registry,receipts],sort_keys=True).encode())
    return credentials,stamp


def prepare(node):
    if local()['role']!='primary':raise ValueError('Use primary node')
    if any(json.loads(p.read_text())['state'] not in ('complete','rolled_back','preparation_failed') for p in BASE.glob('*/state.json')):raise ValueError('Завершите предыдущую синхронизацию DNS')
    names=peers()
    if node not in names or node==local()['node']:raise ValueError('Choose registered secondary')
    members=[call(n,{'operation':'identity'}) for n in names]
    if [m['id'] for m in members]!=names:raise ValueError('Identity mismatch')
    new=next(n for n in members if n['id']==node)
    credentials,stamp=source();op=uuid.uuid4().hex;folder(op).mkdir(parents=True,mode=0o700)
    state={'state':'preparing','node':node,'members':members,'plans':{},'source':stamp,'created':time.time()};save(op,state)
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
    order=[local()['node']]+[n for n in state['plans'] if n not in (local()['node'],state['node'])]+[state['node']]
    for n in dict.fromkeys(order):
        if n==state['node'] and unresolved:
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
    state['state']='complete';save(op,state);return state


def apply(op):
    state=read(op)
    if state['state']!='prepared' or source()[1]!=state['source']:raise ValueError('DNS-пользователи изменились; повторите предпросмотр')
    tx.run(['systemctl','is-active','--quiet','dkbox2-dns-enrollment-recovery.timer'])
    state['state']='applying';save(op,state)
    try:
        order=[state['node']]+[n for n in state['plans'] if n not in (state['node'],local()['node'])]+[local()['node']]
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
    import fcntl
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (USERS/'.lock').open('a') as lock,(BASE/'.lock').open('a') as own:
        fcntl.flock(lock,fcntl.LOCK_EX);fcntl.flock(own,fcntl.LOCK_EX)
        pending=[p for p in BASE.glob('*/state.json') if json.loads(p.read_text())['state'] not in ('complete','rolled_back','preparation_failed')]
        if pending:
            op=ui.select_items('Незавершённое подключение DNS',[{'id':p.parent.name,'label':json.loads(p.read_text())['node']} for p in pending])
            if not op:return
            state=read(op)
            if state['state']=='committing':finish(op);return
            if state['state']!='prepared':rollback(op);return
        else:
            node=node or ui.select_items('Новая DNS-нода',[{'id':n,'label':n.upper()} for n in peers() if n!=local()['node']])
            if not node:return
            ui.print('Проверяю DNS нод и готовлю резервные копии. Настройки пока не меняются.')
            op,state=prepare(node)
        ui.print('Добавить DNS '+state['node'].upper()+' в резервы серверов и подписки. Действующие ключи, Direct-правила и публичные резервы сохраняются.')
        ui.print('Будут перезагружены настройки Nginx и подписок. Перезапуск Xray: '+', '.join(n.upper() for n,p in state['plans'].items() if p['xray_restart']))
        if not ui.confirm_operation('Применить DNS-резервы; возможны короткие переподключения VPN'):return
        apply(op);ui.print('DNS добавлен. На устройствах обновите подписку; ручной DoH/DoT не меняется.')


if __name__=='__main__':
    import sys,fcntl
    if os.geteuid()!=0 or os.environ.get('SSH_ORIGINAL_COMMAND'):raise SystemExit('Local administrator required')
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (USERS/'.lock').open('a') as lock,(BASE/'.lock').open('a') as own:
        fcntl.flock(lock,fcntl.LOCK_EX);fcntl.flock(own,fcntl.LOCK_EX)
        if sys.argv[1:]==['recover']:recover()
        else:raise SystemExit('Unsupported action')
