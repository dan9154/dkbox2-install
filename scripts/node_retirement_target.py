"""Bounded retiring-node endpoint: archive export and reversible service fence.

Never deletes files, changes SSH keys, firewall, or the operating system.
Only a secondary may be fenced. Recovery runs independently of the caller.
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid
import native_transaction as tx

BASE=Path('/var/lib/dkbox2/node-retirement-target')
MARKER=BASE/'retired'
ROLE=Path('/etc/dkbox2/management.json')
RECOVERY_UNIT='dkbox2-node-retirement-recovery'


def backup_module():
    path=Path(__file__).with_name('manage-native-backups.py')
    spec=importlib.util.spec_from_file_location('retirement_backup',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def folder(operation):
    if not isinstance(operation,str) or not re.fullmatch('[a-f0-9]{32}',operation):raise ValueError('Invalid retirement ID')
    return BASE/operation


def read(operation):return json.loads((folder(operation)/'state.json').read_text())
def save(operation,state):tx.atomic(folder(operation)/'state.json',json.dumps(state).encode())


def secondary():
    role=json.loads(ROLE.read_text())
    if role.get('role')!='secondary' or role.get('node')==role.get('primary'):raise ValueError('Перенесите главную роль до удаления')
    return role['node']


def units():
    data=json.loads(subprocess.run(['systemctl','list-unit-files','--type=service','--output=json','--no-pager'],check=True,capture_output=True,text=True,timeout=20).stdout)
    names=[]
    for row in data:
        name=row['unit_file']
        if (re.fullmatch(r'(?:dkbox[-a-zA-Z0-9@_.]*|lampac|torrserver[-a-zA-Z0-9@_.]*|nginx)\.service',name)
                and 'retirement' not in name and 'node-cleanup' not in name):names.append(name)
    return sorted(names)


def stop_order(names):
    # IP seats releases account rules through the still running Xray API in
    # ExecStopPost. Keep the archived unit inventory stable for older journals.
    return sorted(names,key=lambda unit:unit=='dkbox-xray.service')


def prepare():
    node=secondary();BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    if MARKER.exists():raise ValueError('Нода уже выводится; продолжите сохранённую операцию')
    module=backup_module();archive=module.create();path=module.archive_path(archive['id'])
    with path.open('rb') as stream:digest=hashlib.file_digest(stream,'sha256').hexdigest()
    operation=uuid.uuid4().hex;folder(operation).mkdir(mode=0o700)
    active=[u for u in units() if subprocess.run(['systemctl','is-active','--quiet',u],timeout=10).returncode==0]
    receipt=Path('/var/lib/dkbox2/install/cloudflare-receipt.json')
    state={'id':operation,'node':node,'state':'prepared','archive':archive['id'],
           'sha256':digest,'bytes':path.stat().st_size,'units':units(),'active':active,
           'dns_receipt':json.loads(receipt.read_text()) if receipt.exists() else None}
    state['zones']=json.loads(Path('/opt/dkbox2/config/node.json').read_text()).get('own_zones',[])
    save(operation,state);return state


def chunk(operation,offset):
    state=read(operation)
    if type(offset) is not int or not 0<=offset<state['bytes']:raise ValueError('Invalid archive offset')
    path=backup_module().archive_path(state['archive'])
    with path.open('rb') as f:f.seek(offset);data=f.read(262144)
    return {'offset':offset,'data':base64.b64encode(data).decode(),'total':state['bytes']}


def fence(operation):
    secondary();state=read(operation)
    if state['state'] in ('fenced','accepted'):
        verify(operation);return state
    if state['state']!='prepared':raise ValueError('Повторите подготовку вывода')
    if units()!=state['units']:raise ValueError('Состав служб изменился')
    if any(read(p.parent.name)['state'] in ('fencing','fenced','accepted') for p in BASE.glob('*/state.json') if p.parent.name!=operation):raise ValueError('Уже есть операция вывода')
    # Persistent recovery survives reboot; service Conditions preserve their
    # enabled state and prevent timers from resurrecting an archived access.
    service='[Unit]\nDescription=Recover unfinished DKBOX node retirement\nAfter=network.target\n[Service]\nType=oneshot\nTimeoutStartSec=1800\nExecStart=/usr/bin/python3 '+str(Path(__file__).resolve())+' recover\n'
    timer='[Timer]\nOnBootSec=45s\nOnUnitInactiveSec=30s\n[Install]\nWantedBy=timers.target\n'
    for ext,text in [('service',service),('timer',timer)]:
        p=Path('/etc/systemd/system')/(RECOVERY_UNIT+'.'+ext);tx.atomic(p,text.encode());p.chmod(0o644)
    tx.run(['systemctl','daemon-reload']);tx.run(['systemctl','enable','--now',RECOVERY_UNIT+'.timer'])
    state.update(state='fencing',deadline=time.time()+1800);save(operation,state)
    try:
        for unit in state['units']:
            path=Path('/etc/systemd/system')/(unit+'.d')/'99-dkbox-retirement.conf'
            content=('[Unit]\nConditionPathExists=!'+str(MARKER)+'\n').encode()
            if path.exists() and path.read_bytes()!=content:raise ValueError('Конфликт защитного drop-in')
            path.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
            tx.atomic(path,content);path.chmod(0o644)
        tx.atomic(MARKER,operation.encode());tx.run(['systemctl','daemon-reload'])
        for unit in stop_order(state['units']):tx.run(['systemctl','stop',unit])
        state['state']='fenced';save(operation,state);verify(operation)
    except BaseException:
        restore(operation);raise
    return state


def verify(operation):
    state=read(operation)
    if state['state'] not in ('fenced','held','accepted') or not MARKER.exists() or MARKER.read_text()!=operation:raise ValueError('Остановка сервисных доступов не подтверждена')
    if units()!=state['units']:raise ValueError('На ноде появились новые службы')
    for unit in state['units']:
        status=subprocess.run(['systemctl','show',unit,'--property=ActiveState','--value'],check=True,capture_output=True,text=True,timeout=10).stdout.strip()
        if status not in ('inactive','failed'):raise ValueError('Служба ещё работает: '+unit)
    return {'stopped':True,'node':state['node'],'at':time.time()}


def restore(operation):
    state=read(operation)
    if state['state'] in ('prepared','restored'):return state
    if state['state']=='accepted':raise ValueError('Принятый вывод требует отдельного восстановления')
    if MARKER.exists():
        if MARKER.read_text()!=operation:raise ValueError('Другая операция вывода')
        MARKER.unlink()
    tx.run(['systemctl','daemon-reload'])
    for unit in sorted(state['active'],key=lambda name:name!='dkbox-xray.service'):
        tx.run(['systemctl','start',unit])
    state['state']='restored';save(operation,state);return state


def control(request):
    op=request.get('operation')
    if op=='prepare' and set(request)=={'operation'}:return prepare()
    if op=='chunk' and set(request)=={'operation','id','offset'}:return chunk(request['id'],request['offset'])
    if op=='hold' and set(request)=={'operation','id','pair'} and request['pair'] is True:
        from cluster_membership import held
        state=control({'operation':'hold','id':request['id']})
        state['pair']=held(state['node'])
        return state
    if set(request)!={'operation','id'}:raise ValueError('Invalid retirement request')
    identifier=request['id'];folder(identifier)
    if op=='fence':return fence(identifier)
    if op=='verify':return verify(identifier)
    if op=='restore':return restore(identifier)
    if op=='status':return read(identifier)
    if op=='hold':
        state=read(identifier);verify(identifier)
        if state['state'] not in ('fenced','held') or time.time()>=state['deadline']:raise ValueError('Срок подтверждения истёк')
        state['state']='held';save(identifier,state);return state
    if op=='accept':
        state=read(identifier);verify(identifier)
        if state['state'] not in ('accepted','held') and time.time()>=state['deadline']:raise ValueError('Срок подтверждения истёк')
        state['state']='accepted';save(identifier,state);return state
    raise ValueError('Unknown retirement action')


if __name__=='__main__':
    import fcntl,sys
    if os.geteuid()!=0:raise PermissionError('root required')
    if os.environ.get('SSH_ORIGINAL_COMMAND') and sys.argv[1:2]!=['control']:raise PermissionError('Fixed dispatcher required')
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (BASE/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if sys.argv[1]=='recover':
            result=[restore(p.parent.name) for p in BASE.glob('*/state.json') if read(p.parent.name)['state'] in ('fencing','fenced') and time.time()>=read(p.parent.name)['deadline']]
        else:result=control(json.loads(sys.argv[2]))
    print(json.dumps(result))
