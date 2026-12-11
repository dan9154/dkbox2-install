"""Subscription-only DNS publication; no Xray, credential or registry writes."""
import json
import os
from pathlib import Path
import time
from types import SimpleNamespace
import uuid
import native_transaction as tx
import client_dns_settings as policy

BASE = Path('/var/lib/dkbox2/client-dns-transactions')
SUBSCRIPTION = Path('/opt/dkbox2/scripts/subscription.py')


def paths():return {'policy': policy.POLICY, 'subscription': SUBSCRIPTION}
def snapshot():return {k: tx.digest(p.read_bytes()) if p.exists() else None for k,p in paths().items()}
def lock():
    from native_core_update import config_lock
    return config_lock()
def read(token):
    if not isinstance(token,str) or len(token)!=32 or any(c not in 'abcdef0123456789' for c in token):raise ValueError('Invalid client DNS transaction')
    return json.loads((BASE/token/'state.json').read_text())
def save(token,state):tx.atomic(BASE/token/'state.json',json.dumps(state).encode())
def activate():
    tx.run(['systemctl','restart','dkbox2-subscription'])
    tx.run(['systemctl','is-active','--quiet','dkbox2-subscription'])
def pending():
    return [{'id':p.parent.name,**{k:v for k,v in json.loads(p.read_text()).items() if k in ('user','state','deadline')}}
            for p in BASE.glob('*/state.json') if json.loads(p.read_text())['state']=='awaiting_acceptance' or json.loads(p.read_text())['state']=='applying']


def _rollback(token):
    state=read(token)
    if state['state'] in ('committed','rolled_back'):return {'id':token,'state':state['state']}
    now=snapshot()
    if any(now[k] not in (state['before'][k],state['after'][k]) for k in now):raise RuntimeError('Subscription files changed externally; refusing stale restore')
    if not state.get('files_started'):
        state['state']='rolled_back';save(token,state);return {'state':'rolled_back'}
    for key,path in paths().items():
        if state['before'][key] is None:path.unlink(missing_ok=True)
        else:
            metadata=state['metadata'][key]
            tx.atomic(path,(BASE/token/(key+'.before')).read_bytes(),SimpleNamespace(st_mode=metadata[0],st_uid=metadata[1],st_gid=metadata[2]))
    activate()
    if snapshot()!=state['before']:raise RuntimeError('Client DNS restore mismatch')
    state['state']='rolled_back';save(token,state);return {'id':token,'state':'rolled_back','verified':True}


def rollback(token):
    with lock():return _rollback(token)


def apply(document,user,expected,group,verify):
    policy.document(document)
    with lock():
        from native_core_update import ensure_idle
        ensure_idle()
        if pending():raise ValueError('Finish the pending client DNS operation')
        if snapshot()!=expected:raise ValueError('Subscription state changed; repeat preview')
        source=policy.extend_subscription(SUBSCRIPTION.read_text())
        files={'policy':(json.dumps(document,ensure_ascii=False,indent=2)+'\n').encode(),'subscription':source.encode()}
        if all(paths()[k].exists() and paths()[k].read_bytes()==v for k,v in files.items()):return {'changed':False}
        BASE.mkdir(parents=True,exist_ok=True,mode=0o700);token=uuid.uuid4().hex;(BASE/token).mkdir(mode=0o700)
        state={'user':user,'state':'applying','before':expected,'after':{k:tx.digest(v) for k,v in files.items()},'metadata':{},'deadline':time.time()+300}
        for key,path in paths().items():
            if path.exists():
                tx.atomic(BASE/token/(key+'.before'),path.read_bytes());st=path.stat();state['metadata'][key]=[st.st_mode&0o777,st.st_uid,st.st_gid]
        save(token,state);unit='dkbox2-client-dns-'+token
        try:
            tx.run(['systemd-run','--unit='+unit,'--on-active=5m','--timer-property=AccuracySec=1s','/usr/bin/python3',str(Path(__file__).resolve()),'rollback',token])
            state['files_started']=True;save(token,state)
            for key,path in paths().items():
                metadata=SimpleNamespace(st_mode=0o640,st_uid=0,st_gid=group) if key=='policy' else path.stat()
                tx.atomic(path,files[key],metadata)
            activate();verification=verify()
            if snapshot()!=state['after']:raise RuntimeError('Published client DNS changed unexpectedly')
            state.update(state='awaiting_acceptance',verification=verification);save(token,state)
        except BaseException:
            _rollback(token);raise
        return {'id':token,'user':user,'state':'awaiting_acceptance','deadline':state['deadline'],
                'xray_restarted':False,'user_credentials_changed':False,'verification':verification}


def accept(token,external_tested):
    if external_tested is not True:raise ValueError('External subscription update and DNS test required')
    with lock():
        state=read(token)
        if state['state']!='awaiting_acceptance' or time.time()>=state['deadline']:raise ValueError('Client DNS acceptance window closed')
        if snapshot()!=state['after']:raise ValueError('Client DNS files changed')
        tx.run(['systemctl','is-active','--quiet','dkbox2-subscription'])
        state['state']='committed';save(token,state)
        tx.run(['systemctl','stop','dkbox2-client-dns-'+token+'.timer'])
        return {'id':token,'state':'committed','external_test':'operator attestation'}


if __name__=='__main__':
    import sys
    if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1]!='rollback':raise SystemExit('Root rollback ID required')
    print(json.dumps(rollback(sys.argv[2])))
