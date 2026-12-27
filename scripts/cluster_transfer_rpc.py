"""Bounded handover RPC and local driver; dedicated pinned SSH aliases only."""
import base64
from contextlib import contextmanager
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import urllib.request
import cluster_menu as menu
from cluster_participant import Participant
from cluster_handover import Journal,resume,abort
import cluster_native as native

METHODS={'status','preflight','freeze','export_native','stage_native','decision','decide','adopt','apply_native','ready','activate','finish','cancel','resume_driver'}
USER_METHODS={'user_rekey_policy','user_inventory','user_prepare','user_apply','user_rollback','user_commit'}
METHODS |= USER_METHODS | {'self_reissue','ssh_route_port'}


def describe_error(error):
    text=str(error).lower()
    if any(w in text for w in ('conflict','unmerged','конфликт')):
        return 'Обнаружен конфликт данных. Существующие доступы не перезаписаны; проверьте целевую ноду и отмените перенос до решения, если нужно.'
    if any(w in text for w in ('not enabled','not prepared','preflight','not ready','не готова','не подготовлена','не подтверждён канал')):
        return 'Нода не готова: проверьте адаптер подписок, ограниченные каналы и службы управления. VPN не перезапускался.'
    if any(w in text for w in ('cannot cancel','decision possible','отмена запрещена')):
        return 'Решение уже могло быть записано. Отмена запрещена; продолжите ту же операцию через пункт 9.'
    return 'Шаг переноса не подтверждён. Проверьте связь и продолжите ту же операцию через пункт 9; не создавайте новый перенос.'


def adapter(c,status):
    try:
        token=(Path('/etc/dkbox2/cluster-health.key')).read_text().strip()
        req=urllib.request.Request('http://127.0.0.1:2098/_dkbox/replica-health',headers={'Authorization':'Bearer '+token})
        # No proxy/environment or redirects for a loopback health credential.
        from cloudflare_dns import NoRedirect
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        with opener.open(req,timeout=5) as r:data=json.loads(r.read(32768))
        return data['node']==c['node'] and data['state']==status['state']
    except Exception:return False


class Remote:
    def __init__(self,c,node):self.c=c;self.node=node
    def __getattr__(self,method):
        if method not in METHODS:raise AttributeError(method)
        def call(*args,**kwargs):
            if method=='stage_native':args=(args[0],base64.b64encode(args[1]).decode(),args[2])
            request={'method':method,'args':list(args),'kwargs':kwargs}
            p=subprocess.run(menu.remote_args(self.c,self.node,'handover'),input=json.dumps(request),text=True,encoding='utf-8',capture_output=True,timeout=300)
            if p.returncode:raise ValueError('Нода '+self.node+' не подтвердила '+('операцию пользователей; восстановление — пункт 10' if method in USER_METHODS else 'шаг переноса; повторите ту же операцию'))
            reply=json.loads(p.stdout)
            if 'error' in reply:raise ValueError('Нода '+self.node+': '+reply['error'])
            result=reply['result']
            return base64.b64decode(result,validate=True) if method=='export_native' else result
        return call


def local_participant(c,sender):
    def check_channel(node,purpose):
        args=menu.remote_args(c,node,purpose)
        args[-1]=purpose+'-check'
        result=subprocess.run(args,capture_output=True,text=True,encoding='utf-8',timeout=20)
        if result.returncode or json.loads(result.stdout)!={'node':node,'purpose':purpose}:raise ValueError('Future role channel not ready')
    def channels(previous,target):
        for n in previous['members']:
            if n==c['node']:continue
            data=Remote(c,n).status()
            if data['node']!=n or data['state']!=previous:raise ValueError('Канал управления не совпадает с составом схемы')
            if Remote(c,n).user_inventory().get('protocol')!=1:raise ValueError('User entry protocol not ready')
        if c['node']==target:
            from management_jobs import nodes,remote
            if not set(previous['members'])-{target}<=nodes():raise ValueError('У будущей главной нет всех ограниченных каналов управления')
            for n in set(previous['members'])-{target}:
                check_channel(n,'replica')
                result=remote(n,{'action':'node-identity','params':{}})
                if not result.get('ok') or json.loads(result['output']).get('node')!=n:raise ValueError('Не подтверждён канал будущей главной')
        else:check_channel(target,'console')
    return Participant(c,sender,channels,adapter)


def dispatch(c,sender,request):
    from node_retirement_target import MARKER
    if os.path.lexists(MARKER) and request.get('method')!='user_rekey_policy':
        raise ValueError('The retired node only accepts subscription key updates')
    if set(request)!={'method','args','kwargs'} or request['method'] not in METHODS:raise ValueError('Unknown handover request')
    method=request['method'];args=request['args'];kwargs=request['kwargs']
    if not isinstance(args,list) or not isinstance(kwargs,dict):raise ValueError('Invalid arguments')
    p=local_participant(c,sender);state=menu.local(c,'status')['state']
    if sender not in state['members']:raise ValueError('Unknown peer')
    if method=='ssh_route_port':
        if len(args)!=1 or kwargs or sender==c['node']:raise ValueError('Invalid port announcement')
        from ssh_routes_manager import receive
        return receive(sender,args[0])
    if method=='self_reissue':
        from reissue_gateway import coordinate
        if kwargs or len(args)!=2:raise ValueError('Invalid self-service request')
        return coordinate(c,sender,*args)
    if method in USER_METHODS:
        from cluster_users import Entry
        from cluster_fence import access
        if kwargs or len(args)!=({'user_inventory':0,'user_prepare':3,'user_rekey_policy':4}.get(method,2)):raise ValueError('Invalid user RPC arguments')
        if method=='user_inventory':return Entry().user_inventory()
        with access():
            live=menu.local(c,'status')['state']
            if sender!=live['primary'] or type(args[1]) is not int or args[1]!=live['epoch']:raise ValueError('Stale user coordinator')
            from cluster_election import enabled,tx
            if enabled(c):
                with tx(c) as (_,s,record,frozen,_bundle):
                    if frozen or record['vote'] or live!=s or not record['holds']:
                        raise ValueError('Не подтверждено право записи')
            if method=='user_rekey_policy':
                from subscription_reissue import peer
                return peer(c,args[0],args[2],args[3])
            return getattr(Entry(),method)(*args)
    if method=='resume_driver':
        if kwargs or len(args)!=2 or not isinstance(args[0],str) or not re.fullmatch('[a-f0-9]{32}',args[0]) or type(args[1]) is not bool:raise ValueError('Invalid resume request')
        # A registered management peer may resume a known operation, but cannot
        # supply its decision, target, archive or commands through this endpoint.
        return run(c,ident=args[0],cancel=args[1])
    if method=='status':
        if args or kwargs:raise ValueError('Status takes no arguments')
        return p.status()
    # Bind every resumable mutation to the previous coordinator recorded locally.
    def saved_previous(ident):
        if not isinstance(ident,str) or not re.fullmatch('[a-f0-9]{32}',ident):raise ValueError('Invalid transfer ID')
        # Authentication must not create attacker-selected directories.
        return json.loads((Path('/var/lib/dkbox2/cluster-handover')/ident/'previous.json').read_text())
    if method=='preflight':
        previous=args[0]
        if previous!=state:raise ValueError('Stale preflight')
    elif method=='freeze':
        previous=args[1]
        if previous!=state:raise ValueError('Stale freeze')
    elif method in ('decide','adopt','apply_native','ready','activate','finish'):
        cert=args[0];previous=saved_previous(cert['id'])
        if cert['previous']!=previous:raise ValueError('Certificate previous state differs')
    else:previous=saved_previous(args[0])
    if method=='cancel' and args[1]!=previous:raise ValueError('Cannot cancel a different epoch')
    if sender!=previous['primary']:raise ValueError('Not transfer coordinator')
    if method=='stage_native':args[1]=base64.b64decode(args[1],validate=True)
    from cluster_fence import access
    with access(exclusive=True):result=getattr(p,method)(*args,**kwargs)
    return base64.b64encode(result).decode() if method=='export_native' else result


@contextmanager
def driver_lock(c):
    import fcntl
    fd=os.open(Path(c['database']).parent/'handover-driver.lock',os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally:os.close(fd)


class LocalProxy:
    def __init__(self,c,sender):self.c=c;self.sender=sender
    def __getattr__(self,method):
        if method not in METHODS:raise AttributeError(method)
        def call(*args,**kwargs):
            if method=='stage_native':args=(args[0],base64.b64encode(args[1]).decode(),args[2])
            result=dispatch(self.c,self.sender,{'method':method,'args':list(args),'kwargs':kwargs})
            return base64.b64decode(result,validate=True) if method=='export_native' else result
        return call


def journal(c):return Journal(Path(c['database']).parent/'handover-journal.db')


def _run(c,target=None,ident=None,cancel=False):
    with driver_lock(c):
        j=journal(c)
        if ident is None:
            from cluster_fence import access
            with access(coordinator=True,exclusive=True):
                status=menu.local(c,'status')
                if status['frozen']:raise ValueError('Есть незавершённый перенос')
                menu.publish.__wrapped__(c)
                if not all(ok for _,ok in menu.sync.__wrapped__(c)):raise ValueError('Не все реплики подтверждены')
                previous=menu.local(c,'status')['state']
                ident=j.create(previous,target)
                # Close the publication/freeze race while the source write lock
                # is still exclusive. Other members are frozen by the driver.
                local_participant(c,c['node']).freeze(ident,previous)
        request,phase,cert=j.read(ident)
        if c['node']!=request['previous']['primary']:raise ValueError('Продолжение выполняется на исходной главной')
        members={n:LocalProxy(c,c['node']) if n==c['node'] else Remote(c,n) for n in request['previous']['members']}
        return abort(j,ident,members) if cancel else resume(j,ident,members)


def run(c,target=None,ident=None,cancel=False):
    try:return _run(c,target,ident,cancel)
    except Exception as error:raise ValueError(describe_error(error)) from None


def rekey_error(error):
    # Return only fixed descriptions. Database paths and request values are private.
    import sqlite3
    if isinstance(error,sqlite3.Error):return 'Не удалось прочитать состояние реплики.'
    if isinstance(error,subprocess.TimeoutExpired):return 'Истекло время проверки реплики.'
    if isinstance(error,OSError):return 'Не удалось открыть файлы проверки.'
    return {
        'Не подтверждено право записи':'Нет действующей блокировки записи на этой ноде.',
        'Stale user coordinator':'Изменился координатор или срок его полномочий.',
        'Replica has not acknowledged the expected subscription':'Реплика ещё не подтвердила ссылку.',
        'Registration policy changed':'Изменились ограничения подписок.',
        'Different policy generation':'Различаются версии ограничений.',
        'Conflicting rotation':'Обнаружено параллельное изменение ключей.',
        'Операция кластера не выполнена; состояние не подтверждено':'Не удалось прочитать состояние кластера.',
        'Есть выполняющаяся операция или открытый раздел управления; вернитесь в главное меню':'Нода занята другой операцией управления.',
    }.get(str(error),'Нода не подтвердила замену ключей.')


def serve(sender):
    raw=sys.stdin.buffer.read(200*1024*1024+1)
    if len(raw)>200*1024*1024:raise ValueError('Payload limit')
    request=None
    try:
        request=json.loads(raw);reply={'result':dispatch(menu.settings(),sender,request)}
    except Exception as error:
        user_request=isinstance(request,dict) and request.get('method') in USER_METHODS
        reply={'error':'Операция пользователей не подтверждена; журнал и восстановление — пункт 10 управления схемой.' if user_request else describe_error(error)}
        if isinstance(request,dict) and request.get('method')=='self_reissue':
            reply={'error':'Не удалось проверить замену ключей.'}
        if user_request and request.get('method')=='user_rekey_policy':
            reply={'error':rekey_error(error)}
    print(json.dumps(reply))
