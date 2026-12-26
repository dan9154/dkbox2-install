"""Verified native Xray binary updates with explicit external acceptance.

No configuration migration, credentials, unit replacement or x-ui dependency.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import uuid
import native_transaction as tx
import xray_release as release

BASE=Path('/var/lib/dkbox2/core-updates')
BINARY=Path('/usr/local/lib/dkbox-xray/xray')
CONFIG=Path('/etc/dkbox-xray/server.json')


def run(*args):return subprocess.run(args,check=True,capture_output=True,timeout=60,env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))


def check(binary):run(str(binary),'run','-test','-c',str(CONFIG))


def activate():
    run('systemctl','restart','dkbox-xray');run('systemctl','is-active','--quiet','dkbox-xray')


def folder(identifier):
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{32}',identifier):raise ValueError('Invalid update ID')
    return BASE/identifier


def read(identifier):return json.loads((folder(identifier)/'state.json').read_text())
def save(identifier,state):tx.atomic(folder(identifier)/'state.json',json.dumps(state).encode())
def digest(path):return tx.digest(path.read_bytes())


def recover_due():
    """Persistent recovery complements transient timers lost across reboot."""
    results=[]
    with config_lock():
        for path in sorted(BASE.glob('*/state.json')):
            state=json.loads(path.read_text())
            if state['state'] not in ('applying','awaiting_acceptance'):continue
            identifier=path.parent.name
            if 'deadline' not in state:
                results.append({'id':identifier,'state':'recovery_needed'});continue
            if state['deadline']>time.time():continue
            try:results.append({'id':identifier,'state':rollback(identifier)['state']})
            except Exception:results.append({'id':identifier,'state':'recovery_needed'})
    return results


class RuntimeUpdatePending(ValueError):
    """Publishing this snapshot must wait for the installer to finish."""


def ensure_idle(check_cluster_users=True):
    if check_cluster_users:
        from cluster_users import pending,ENTRY,TERMINAL
        if pending():raise ValueError('Межнодовая операция пользователя ожидает восстановления')
        for path in ENTRY.glob('*/state.json'):
            if json.loads(path.read_text())['state'] not in TERMINAL:raise ValueError('Изменение пользователей на входной ноде ожидает завершения')
    for path in Path('/var/lib/dkbox2/dns-enrollment-node').glob('*/state.json'):
        if json.loads(path.read_text())['state'] in ('applying','applied','held'):
            raise ValueError('Подключение DNS-ноды ожидает завершения или восстановления')
    for path in Path('/var/lib/dkbox2/runtime-updates').glob('*/state.json'):
        state=json.loads(path.read_text())['state']
        if state=='recovery_needed':
            raise ValueError('Обновление DKBOX требует восстановления')
        if state in ('applying','awaiting_acceptance','rolling_back'):
            raise RuntimeUpdatePending('Обновление DKBOX ожидает подтверждения или восстановления')
    for path in Path('/var/lib/dkbox2/warp-existing-entry/transactions').glob('*/state.json'):
        if json.loads(path.read_text())['state'] not in ('accepted','restored'):
            raise ValueError('Перевод каскада под управление WARP ожидает проверки или восстановления')
    if tx.pending():raise ValueError('A configuration operation needs recovery before another change')
    for path in Path('/var/lib/dkbox2/torrserver-transactions').glob('*/state.json'):
        if json.loads(path.read_text())['state']=='prepared':raise ValueError('Standalone TorrServer needs recovery before another change')
    for path in Path('/var/lib/dkbox2/mtproto-ingress').glob('*/state.json'):
        if json.loads(path.read_text())['state'] in ('applying','awaiting_acceptance'):raise ValueError('MTProto ingress needs acceptance/recovery before another configuration change')
    for path in Path('/var/lib/dkbox2/mtproto-transactions').glob('*/state.json'):
        if json.loads(path.read_text())['state']=='prepared':raise ValueError('MTProto operation needs recovery; finish it before another change')
    for path in Path('/var/lib/dkbox2/lampac-transactions').glob('*/state.json'):
        if json.loads(path.read_text())['state']=='prepared':raise ValueError('Lampac operation needs recovery; finish it before another change')
    for path in Path('/var/lib/dkbox2/geodata-transactions').glob('*/state.json'):
        if json.loads(path.read_text())['state']=='applying':raise ValueError('Geodata selection needs recovery; finish it before another change')
    for folder,states in [(Path('/var/lib/dkbox2/connection-transactions'),('applying','awaiting_acceptance')),(Path('/var/lib/dkbox2/system-dns'),('prepared',)),(Path('/var/lib/dkbox2/dns-rule-transactions'),('prepared',)),(Path('/var/lib/dkbox2/client-dns-transactions'),('applying','awaiting_acceptance'))]:
        for path in folder.glob('*/state.json'):
            if json.loads(path.read_text())['state'] in states:raise ValueError('A configuration operation awaits acceptance/recovery; finish it first')
    for path in BASE.glob('*/state.json'):
        if json.loads(path.read_text())['state'] in ('applying','awaiting_acceptance'):
            raise ValueError('Core update awaits acceptance/recovery; finish it before another configuration change')


def prepare(version):
    version=release.normalize_version(version)
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    identifier=uuid.uuid4().hex;path=folder(identifier);path.mkdir(mode=0o700)
    candidate=release.prepare_candidate(version,path)
    actual=release.current_version(candidate)
    if release.normalize_version(actual)!=version:raise ValueError('Downloaded binary reports another version')
    with config_lock():
        ensure_idle();check(candidate)
        shutil.copy2(candidate,path/'candidate');(path/'candidate').chmod(0o755)
        state={'state':'prepared','version':version,'created':time.time(),'config_sha256':digest(CONFIG),
               'before_sha256':digest(BINARY),'after_sha256':digest(path/'candidate')}
        save(identifier,state)
    return {'id':identifier,**state,'running_binary_unchanged':True}


def rollback(identifier):
    state=read(identifier)
    if state['state'] in ('committed','rolled_back','prepared','unchanged'):return state
    if digest(BINARY) not in (state['before_sha256'],state['after_sha256']):raise RuntimeError('Binary changed externally; refusing stale restore')
    old=folder(identifier)/'before';check(old)
    tx.atomic(BINARY,old.read_bytes(),BINARY.stat());activate()
    if digest(BINARY)!=state['before_sha256']:raise RuntimeError('Binary restoration mismatch')
    state.update(state='rolled_back',restored=time.time());save(identifier,state);return state


def apply(identifier):
    ensure_idle();state=read(identifier);path=folder(identifier)
    if state['state']!='prepared' or state['created']+86400<time.time():raise ValueError('Update stage expired or already used')
    if digest(BINARY)!=state['before_sha256'] or digest(CONFIG)!=state['config_sha256'] or digest(path/'candidate')!=state['after_sha256']:raise ValueError('Binary/configuration changed; prepare again')
    check(path/'candidate')
    if state['before_sha256']==state['after_sha256']:
        state['state']='unchanged';save(identifier,state);return {'id':identifier,'state':'unchanged','restarted':False}
    shutil.copy2(BINARY,path/'before');state.update(state='applying',deadline=time.time()+300);save(identifier,state)
    unit='dkbox2-core-'+identifier
    run('systemd-run','--unit='+unit,'--on-active=5m','/usr/bin/python3',str(Path(__file__).with_name('manage-core-update.py')),'rollback','--id',identifier)
    try:
        tx.atomic(BINARY,(path/'candidate').read_bytes(),BINARY.stat());activate()
        if digest(CONFIG)!=state['config_sha256']:raise RuntimeError('Configuration changed during update')
        state['state']='awaiting_acceptance';save(identifier,state)
    except BaseException:
        rollback(identifier);raise
    return {'id':identifier,'state':state['state'],'deadline':state['deadline'],'external_test_required':True,'configuration_unchanged':True}


def accept(identifier,external_tested):
    state=read(identifier)
    if not external_tested or state['state']!='awaiting_acceptance' or state['deadline']<=time.time():raise ValueError('Current update needs explicit external test confirmation before its deadline')
    if digest(CONFIG)!=state['config_sha256'] or digest(BINARY)!=state['after_sha256']:raise ValueError('State changed after update')
    check(BINARY);run('systemctl','is-active','--quiet','dkbox-xray')
    state.update(state='committed',accepted=time.time(),external_test='operator_attested');save(identifier,state)
    run('systemctl','stop','dkbox2-core-'+identifier+'.timer')
    return {'id':identifier,'state':'committed','external_test':'operator_attested'}


def config_lock():
    from contextlib import contextmanager
    @contextmanager
    def held():
        import fcntl
        tx.BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
        with (tx.BASE/'.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX);yield
    return held()
