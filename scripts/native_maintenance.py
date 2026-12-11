"""Bounded service maintenance. No caller-supplied units, commands or paths."""
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import time
import uuid
import native_transaction as tx
from native_core_update import config_lock,ensure_idle

BASE=Path('/var/lib/dkbox2/maintenance')
ROOT=Path(__file__).resolve().parent
ACTIONS={
 'nginx-reload':('nginx','reload','Проверить и перечитать Nginx'),
 'xray-restart':('dkbox-xray','restart','Проверить и перезапустить Xray'),
 'dns-restart':('dkbox2-dns','restart','Проверить и перезапустить OxiDNS'),
 'subscription-restart':('dkbox2-subscription','restart','Проверить и перезапустить выдачу подписок'),
}
PATHS=(Path('/etc/dkbox-xray'),Path('/etc/dkbox2-dns'),Path('/etc/nginx'),Path('/var/lib/dkbox2/users'),
       Path('/etc/systemd/system'),ROOT/'subscription.py')


def run(args):return subprocess.run(args,check=True,capture_output=True,timeout=60,env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))


def snapshot():
    digest=hashlib.sha256()
    link=Path('/var/lib/dkbox2/geo/current')
    digest.update(os.readlink(link).encode() if link.is_symlink() else b'no-managed-geodata')
    for root in PATHS:
        for path in sorted(root.rglob('*')) if root.is_dir() else [root]:
            if not path.is_file() or path.name.endswith(('.lock','.pyc')):continue
            # Unit symlinks are hashed by target, not dereferenced into arbitrary trees.
            digest.update(str(path).encode());digest.update(os.readlink(path).encode() if path.is_symlink() else path.read_bytes())
    return digest.hexdigest()


def runtime(unit):
    data=run(['systemctl','show',unit,'--property=LoadState,ActiveState,SubState,InvocationID']).stdout.decode()
    result=dict(line.split('=',1) for line in data.splitlines() if '=' in line)
    if result.get('LoadState')!='loaded':raise ValueError('Service is not installed')
    return result


def validate(action):
    if action=='nginx-reload':run(['nginx','-t'])
    elif action=='xray-restart':tx.validate('xray',Path(tx.TARGETS['xray'][0]))
    elif action=='dns-restart':tx.validate('dns',Path(tx.TARGETS['dns'][0]))
    elif action=='subscription-restart':
        compile((ROOT/'subscription.py').read_bytes(),'<subscription>','exec')
        data=json.loads(Path('/etc/dkbox-xray/subscription.json').read_text())
        if not isinstance(data.get('path'),str) or not data['path'].startswith('/'):raise ValueError('Invalid subscription configuration')
    else:raise ValueError('Unsupported maintenance action')


def health(action):
    unit=ACTIONS[action][0];run(['systemctl','is-active','--quiet',unit])
    if action=='dns-restart':
        report=json.loads(run(['python3',str(ROOT/'dns-health.py')]).stdout)
        if not report.get('ok'):raise RuntimeError('DNS application health failed')
    if action=='subscription-restart':
        spec=importlib.util.spec_from_file_location('maintenance_health',ROOT/'node-health.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        path=json.loads(Path('/etc/dkbox-xray/subscription.json').read_text())['path']
        if any(c in path for c in ('?','#','\r','\n')):raise ValueError('Invalid subscription path')
        deadline=time.monotonic()+8
        while True:
            try:module.subscription('http://127.0.0.1:2097'+path+'?format=json');break
            except Exception:
                if time.monotonic()>=deadline:raise
                time.sleep(.2)


def plan(action):
    if action not in ACTIONS:raise ValueError('Unsupported maintenance action')
    unit,verb,label=ACTIONS[action];state=runtime(unit);validate(action)
    fingerprint=tx.digest(json.dumps({'files':snapshot(),'unit':state,'action':action},sort_keys=True).encode())
    return {'action':action,'label':label,'service':unit,'operation':verb,'active_before':state['ActiveState'],
            'stamp':fingerprint,'configuration_modified':False,'short_interruption':verb=='restart',
            'backup_before_action':True,'recovery':'same unchanged configuration; no rollback to an older configuration'}


def backup():
    spec=importlib.util.spec_from_file_location('maintenance_backup',ROOT/'manage-native-backups.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module.create()['id']


def save(identifier,state):tx.atomic(BASE/(identifier+'.json'),json.dumps(state).encode())


def apply(action,stamp):
    if plan(action)['stamp']!=stamp:raise ValueError('Maintenance preview changed; repeat it')
    ensure_idle();backup_id=backup()
    with config_lock():
        ensure_idle();before=plan(action)
        if before['stamp']!=stamp:raise ValueError('Service/configuration changed while backing up; repeat preview')
        baseline=snapshot();identifier=uuid.uuid4().hex;BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
        unit,verb,_=ACTIONS[action]
        state={'id':identifier,'action':action,'service':unit,'created':datetime.datetime.now(datetime.timezone.utc).isoformat(),
               'state':'running','backup':backup_id,'configuration_modified':False,'completed':False}
        save(identifier,state)
        try:
            run(['systemctl',verb,unit]);health(action)
            if snapshot()!=baseline:raise RuntimeError('Configuration changed during maintenance')
            state.update(state='verified',completed=True)
        except Exception as error:
            state.update(state='failed',error_type=type(error).__name__,service_recovered=False)
            # Never restore files or overwrite a concurrent administrator's changes.
            if snapshot()==baseline and before['active_before']=='active':
                try:
                    validate(action)
                    if verb=='restart':
                        run(['systemctl','reset-failed',unit]);run(['systemctl','restart',unit])
                    health(action);state.update(state='failed_service_recovered',service_recovered=True)
                except Exception:pass
            save(identifier,state);return state
        save(identifier,state);return state


def status():
    return {'operations':[json.loads(p.read_text()) for p in sorted(BASE.glob('*.json'),key=lambda p:p.stat().st_mtime,reverse=True)[:20]],
            'interrupted_policy':'running after process loss means unknown; inspect health, never replay automatically'}


def geodata_status():
    import geodata_transaction as geo
    name=geo.current();directory=geo.version_path(name) if name else None
    sources=json.loads((directory/'sources.json').read_text()) if directory and (directory/'sources.json').is_file() else []
    return {'version':name,'sha256':geo.hashes(name),'sources':sources,
            'loaded_after_next_restart':True,'note':'Version on disk; an already running core may retain the prior data',
            'pending':[{'id':p.parent.name,**json.loads(p.read_text())} for p in geo.BASE.glob('*/state.json') if json.loads(p.read_text())['state']=='applying']}
