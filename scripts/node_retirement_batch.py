"""Primary-node retirement orchestration over the bounded control protocol.

No credentials leave their node. Every surviving node must prepare; an offline
survivor blocks application. Per-node watchdogs remain armed until acceptance.
"""
import json
import os
from pathlib import Path
import subprocess
import time
import uuid
import node_retirement as retirement
import native_transaction as tx

BASE=Path('/var/lib/dkbox2/node-retirement-batches')


def call(node,request,action='node-cleanup'):
    from node_config import load_node
    local=load_node(required=True)['node']
    args={'action':action,'params':{'request':request}}
    def execute(value):
        if node==local:
            import management_control
            return management_control.execute(value)
        p=subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=8','-F',str(retirement.peer.SSH_CONFIG),
            'dkbox2-'+node,'control'],input=json.dumps(value),capture_output=True,text=True,timeout=390)
        if p.returncode:raise ValueError('Нет ответа '+node.upper()+'; проверьте состояние операции')
        return json.loads(p.stdout)
    if request['operation'] in ('apply','accept','rollback','fence','restore','hold') or action=='node-retirement-target' and request['operation']=='prepare':
        preview=execute({**args,'phase':'preview'})
        if not preview.get('token'):raise ValueError('Не удалось подготовить действие '+node.upper())
        args.update(phase='apply',token=preview['token'])
    result=execute(args)
    if not result.get('ok'):raise ValueError('Нода '+node.upper()+' не подтвердила действие; проверьте её журнал')
    return json.loads(result['output'])


def folder(operation):
    import re
    if not re.fullmatch('[a-f0-9]{32}',operation):raise ValueError('Invalid batch ID')
    return BASE/operation
def read(operation):return json.loads((folder(operation)/'state.json').read_text())
def save(operation,state):tx.atomic(folder(operation)/'state.json',json.dumps(state,ensure_ascii=False).encode())
def history():return [json.loads(p.read_text()) for p in sorted(BASE.glob('*/state.json'))]


def replica_config(target):
    import cluster_menu as cluster
    if not cluster.CONFIG.exists():
        return None
    cfg=cluster.settings()
    status=cluster.local(cfg,'status')
    if status['frozen'] or status['state']['primary']!=cfg['node']:
        raise ValueError('Нужен действующий координатор без незавершённого переноса')
    if target in status['state']['members']:
        raise ValueError('Нода ещё участвует в обмене подписками и голосовании. '
                         'Сначала требуется согласованное изменение состава кластера.')
    return cfg


def refresh_subscriptions(target):
    import cluster_menu as cluster
    cfg=replica_config(target)
    if cfg is None:
        raise ValueError('Не найдена конфигурация реплик подписок')
    cluster.publish(cfg)
    results=cluster.sync(cfg)
    if not all(ok for _,ok in results):
        raise ValueError('Не все реплики подтвердили обновление подписок')


def prepare(node,service_retirement=False):
    from node_config import load_node
    local=load_node(required=True)['node']
    role=json.loads(retirement.ROLE.read_text())
    if role['role']!='primary' or node in (local,role['primary']):raise ValueError('Нельзя вывести главную ноду этим мастером')
    if any(s['state'] in ('applying','awaiting_acceptance','needs_recovery') for s in history()):
        raise ValueError('Сначала завершите предыдущий вывод ноды')
    report=retirement.plan(node,retiring=True)
    identity=json.loads((retirement.ARCHIVE/'identities'/(node+'.json')).read_text())['identity']
    peers=retirement.aliases(retirement.peer.SSH_CONFIG.read_bytes())
    nodes=sorted(set(peers)-{node,local})+[local]  # publish primary subscriptions last
    chains=[]
    for peer in nodes:
        chains+=call(peer,{'operation':'dependencies','identity':identity})['chains']
    dns_path=Path('/etc/dkbox2/dns-hosts.json')
    inventory=json.loads(dns_path.read_text()) if dns_path.exists() else {}
    inventory.pop(node,None)
    operation=uuid.uuid4().hex;folder(operation).mkdir(parents=True,mode=0o700)
    state={'id':operation,'node':node,'created':time.time(),'state':'preparing','plans':{},'identity':identity}
    save(operation,state)
    try:
        for peer in nodes:
            request={'identity':identity,'dns_inventory':inventory,'chain_names':sorted({c['id'] for c in chains}),
                'relay_operations':sorted({h['operation'] for c in chains for h in c['hops'] if h['node']==peer})}
            if service_retirement:request['service_retirement']=True
            state['plans'][peer]=call(peer,{'operation':'prepare','request':request});save(operation,state)
        state['state']='prepared';save(operation,state)
    except BaseException:
        state['state']='preparation_failed';save(operation,state);raise
    return state


def apply(operation,services_stopped=False,pair=None):
    state=read(operation)
    if state['state']!='prepared':raise ValueError('Повторите подготовку')
    if pair:
        import cluster_membership as membership
        if (not services_stopped or pair['batch']!=operation or pair['node']!=state['node']
                or pair['pair']!=membership.plan(state['node']) or not pair['pair']):
            raise ValueError('Не подтверждён вывод второй ноды')
        membership.compare(pair,pair['held'])
        # The new subscription bundle must be published with the new roster.
        replicas=None
    else:
        replicas=replica_config(state['node'])
    state['state']='applying';state['started']=[];save(operation,state)
    try:
        for node,plan in state['plans'].items():
            state['started'].append(node);save(operation,state)
            request={'operation':'apply','id':plan['operation'],'fingerprint':plan['fingerprint']}
            if services_stopped:request['services_stopped']=True
            result=call(node,request)
            if result['state']!='awaiting_acceptance':raise ValueError('Изменение не ожидает проверки')
        if replicas:
            # Record the intent before publishing. A lost reply can still mean
            # that the remote copy was replaced and needs compensation.
            state['sync_requested']=True
            save(operation,state)
            refresh_subscriptions(state['node'])
        state['state']='awaiting_acceptance';save(operation,state)
    except BaseException:
        state['state']='needs_recovery';save(operation,state)
        try:rollback(operation)
        except Exception:pass
        raise
    return state


def rollback(operation):
    state=read(operation)
    errors=[]
    for node in reversed(state.get('started',[])):
        try:
            result=call(node,{'operation':'rollback','id':state['plans'][node]['operation']})
            if result['state'] not in ('rolled_back','prepared'):errors.append(node)
        except Exception:errors.append(node)
    if not errors and state.get('sync_requested'):
        try:refresh_subscriptions(state['node'])
        except Exception:errors.append('подписки')
    state['state']='needs_recovery' if errors else 'rolled_back';state['recovery_nodes']=errors;save(operation,state)
    if errors:raise ValueError('Нужна проверка восстановления: '+', '.join(errors))
    return state


def accept(operation):
    state=read(operation)
    if state['state']!='awaiting_acceptance':raise ValueError('Сначала примените и проверьте трафик')
    # Preflight all watchdogs before accepting any one node.
    for node,plan in state['plans'].items():
        result=call(node,{'operation':'status','id':plan['operation']})
        if result['state'] not in ('awaiting_acceptance','held','accepted'):raise ValueError('Нода уже откатила изменение: '+node)
        if result['state'] not in ('held','accepted') and (not result.get('deadline') or result['deadline']-time.time()<30):
            raise ValueError('Слишком мало времени до автоотката '+node.upper()+'; повторите операцию после восстановления')
    for node,plan in state['plans'].items():
        result=call(node,{'operation':'status','id':plan['operation']})
        if result['state']!='accepted':call(node,{'operation':'accept','id':plan['operation']})
    state['state']='accepted';save(operation,state)
    return state


def verify(operation):
    state=read(operation)
    if state['state']!='awaiting_acceptance':raise ValueError('Нет применённой очистки для проверки')
    results={}
    for node,plan in state['plans'].items():
        result=call(node,{'operation':'verify','id':plan['operation']})
        if result.get('verified') is not True or result.get('node')!=node:
            raise ValueError('Неполное подтверждение проверки '+node.upper())
        if not 0 <= time.time()-result.get('at',0) < 120:
            raise ValueError('Устаревшая проверка '+node.upper())
        results[node]=result
    state['verification']=results;save(operation,state)
    return state


def apply_checked(operation):
    """Apply, check actual delivery, then leave watchdog armed for user review.

    Never accept a dead or stale subscription merely because systemd is active.
    A failed automatic check compensates every started node.
    """
    apply(operation)
    try:return verify(operation)
    except Exception:
        rollback(operation)
        raise
