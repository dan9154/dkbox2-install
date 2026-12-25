"""Managed profile publication with explicit acceptance and full file recovery."""
import json
import os
from pathlib import Path
import time
import uuid
import native_transaction as tx
from connection_policy import identifier,profile_id,extend_subscription

BASE=Path('/var/lib/dkbox2/connection-transactions')
CONFIG=Path('/etc/dkbox-xray')
DROPINS=Path('/etc/systemd/system/dkbox2-subscription.service.d')
SUBSCRIPTION=Path('/opt/dkbox2/scripts/subscription.py')


def paths(name):return {'server':CONFIG/'server.json','profile':CONFIG/(profile_id(name)+'.json'),'dropin':DROPINS/('managed-'+identifier(name)+'.conf'),'subscription':SUBSCRIPTION}
def digest(path):return tx.digest(path.read_bytes()) if path.exists() else None
def snapshot(name):return {key:digest(path) for key,path in paths(name).items()}
def read(token):
    if not isinstance(token,str) or len(token)!=32 or any(c not in 'abcdef0123456789' for c in token):raise ValueError('Invalid transaction ID')
    return json.loads((BASE/token/'state.json').read_text())
def save(token,state):tx.atomic(BASE/token/'state.json',json.dumps(state).encode())


def activate():
    from warp_link_bridge import sync
    sync()
    private=SUBSCRIPTION.parent.parent/'config/private-routing-policy.json'
    if private.exists():
        DROPINS.mkdir(parents=True,exist_ok=True)
        tx.atomic(DROPINS/'routing-policy.conf',('[Service]\nLoadCredential=routing-policy.json:'+str(private)+'\n').encode())
    tx.run(['systemctl','daemon-reload'])
    tx.run(['systemctl','restart','dkbox-xray','dkbox2-subscription'])
    tx.run(['systemctl','is-active','--quiet','dkbox-xray','dkbox2-subscription'])


def pending():
    return [{'id':p.parent.name,**{k:v for k,v in json.loads(p.read_text()).items() if k in ('name','action','state','deadline')}} for p in sorted(BASE.glob('*/state.json')) if json.loads(p.read_text())['state'] in ('applying','awaiting_acceptance')]


def _rollback(token):
    state=read(token)
    if state['state'] in ('committed','rolled_back'):return {'id':token,'state':state['state']}
    now=snapshot(state['name'])
    if any(now[k] not in (state['before'][k],state['after'][k]) for k in now):raise RuntimeError('Connection files changed outside transaction; refusing stale restore')
    if now==state['before'] and not state.get('files_started'):
        state['state']='rolled_back';save(token,state);return {'id':token,'state':'rolled_back','verified':True,'files_unchanged':True}
    originals={}
    # Validate every backup before changing any publication file. A damaged
    # second backup must not leave the first file partially restored.
    for key,path in paths(state['name']).items():
        if state['before'][key] is not None:
            data=(BASE/token/(key+'.before')).read_bytes()
            if tx.digest(data)!=state['before'][key]:raise RuntimeError('Damaged connection backup; refusing restoration')
            originals[key]=data
    for key,path in paths(state['name']).items():
        if state['before'][key] is None:path.unlink(missing_ok=True)
        else:
            tx.atomic(path,originals[key]);path.chmod(state['modes'][key])
            os.chown(path,*state['owners'][key])
    tx.validate('xray',CONFIG/'server.json');activate()
    if snapshot(state['name'])!=state['before']:raise RuntimeError('Connection rollback verification failed')
    state['state']='rolled_back';save(token,state);return {'id':token,'state':'rolled_back','verified':True}


def lock():
    from contextlib import contextmanager
    import fcntl
    @contextmanager
    def held():
        tx.BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
        with (tx.BASE/'.lock').open('a') as f:
            fcntl.flock(f,fcntl.LOCK_EX);yield
    return held()


def rollback(token):
    with lock():return _rollback(token)


def apply(name,config,profile,expected,*,update_link=False):
    identifier(name)
    with lock():
        from native_core_update import ensure_idle
        ensure_idle()
        if pending():raise ValueError('Finish the pending connection operation first')
        if snapshot(name)!=expected:raise ValueError('Connection files changed; repeat preview')
        # Legacy publication uses a separate codec only for newly managed
        # profiles. Import it before changing files or restarting any service.
        if 'def profile_order(' not in SUBSCRIPTION.read_text():
            import connection_codec
            if profile is not None:connection_codec.vless(profile);connection_codec.full_config(profile)
        BASE.mkdir(parents=True,exist_ok=True,mode=0o700);DROPINS.mkdir(parents=True,exist_ok=True)
        token=uuid.uuid4().hex;folder=BASE/token;folder.mkdir(mode=0o700)
        action='create' if profile is not None else 'remove'
        if update_link:
            if profile is None or not expected['profile'] or not expected['dropin']:
                raise ValueError('Нужен существующий профиль каскада')
            import warp_slot_model
            files_before=paths(name)
            old=json.loads(files_before['profile'].read_bytes())
            family=profile['managed_route']['chain']['hops'][0]['via_warp']
            server,allowed,_=warp_slot_model.switch_link(json.loads(files_before['server'].read_bytes()),old,family)
            if profile!=allowed or config!=server:raise ValueError('Изменения выходят за пределы одного канала')
            action='link'
        if action=='create' and (expected['profile'] or expected['dropin']):raise ValueError('Refusing to overwrite an existing profile/drop-in')
        if action=='remove' and (not expected['profile'] or not expected['dropin']):raise ValueError('Managed publication is incomplete; manual reconciliation required')
        files={'server':(json.dumps(config,ensure_ascii=False,indent=2)+'\n').encode(),
               'subscription':extend_subscription(SUBSCRIPTION.read_text()).encode(),
               'profile':json.dumps(profile,ensure_ascii=False).encode() if profile is not None else None,
               'dropin':('[Service]\nLoadCredential='+profile_id(name)+'.json:'+str(paths(name)['profile'])+'\n').encode() if profile is not None else None}
        if update_link:
            # Do not rewrite subscription logic or change credentials in this transaction.
            for k in ('dropin','subscription'):files[k]=paths(name)[k].read_bytes()
        modes={};owners={}
        for key,path in paths(name).items():
            if path.exists():
                tx.atomic(folder/(key+'.before'),path.read_bytes());st=path.stat();modes[key]=st.st_mode & 0o777;owners[key]=[st.st_uid,st.st_gid]
            if files[key] is not None:
                # Xray detects the config format from its file extension.
                suffix='.after.json' if key=='server' else '.after'
                tx.atomic(folder/(key+suffix),files[key])
        state={'name':name,'action':action,'state':'applying','before':expected,'after':{k:tx.digest(v) if v is not None else None for k,v in files.items()},'modes':modes,'owners':owners,'deadline':time.time()+300}
        if action=='create' and profile.get('managed_route',{}).get('chain'):
            state['staged']={**state['after'],'profile':None,'dropin':None}
        save(token,state);unit='dkbox2-connection-'+token
        try:
            tx.validate('xray',folder/'server.after.json')
            tx.run(['systemd-run','--unit='+unit,'--on-active=5m','--timer-property=AccuracySec=1s','/usr/bin/python3',str(Path(__file__).resolve()),'rollback',token])
            tx.run(['systemctl','is-active','--quiet',unit+'.timer'])
            state['files_started']=True;save(token,state)
            for key,path in paths(name).items():
                if 'staged' in state and key in ('profile','dropin'):continue
                if files[key] is None:path.unlink(missing_ok=True)
                else:
                    tx.atomic(path,files[key],path.stat() if path.exists() else None)
                    if key=='dropin':path.chmod(0o644)
            activate()
            if snapshot(name)!=state.get('staged',state['after']):raise RuntimeError('Published connection checksum mismatch')
            state['state']='awaiting_acceptance';save(token,state)
        except BaseException:
            _rollback(token);raise
        return {'id':token,'state':'awaiting_acceptance','name':name,'deadline':state['deadline'],'external_test_required':True,'existing_users_unchanged':True}


def accept(token,external_tested):
    if external_tested is not True:raise ValueError('Verify the new connection and existing subscription externally first')
    with lock():
        state=read(token)
        if state['state']!='awaiting_acceptance' or state['deadline']<=time.time():raise ValueError('Acceptance window closed')
        if snapshot(state['name'])!=state.get('staged',state['after']):raise ValueError('Connection files changed before acceptance')
        tx.validate('xray',CONFIG/'server.json');tx.run(['systemctl','is-active','--quiet','dkbox-xray','dkbox2-subscription'])
        if state['deadline']<=time.time():raise ValueError('Acceptance expired during service checks')
        if snapshot(state['name'])!=state.get('staged',state['after']):raise ValueError('Connection files changed during service checks')
        if 'staged' in state:
            destinations=paths(state['name'])
            pending_files={key:(BASE/token/(key+'.after')).read_bytes() for key in ('profile','dropin')}
            if any(tx.digest(data)!=state['after'][key] for key,data in pending_files.items()):
                raise ValueError('Damaged staged profile')
            for key,data in pending_files.items():
                tx.atomic(destinations[key],data)
            destinations['dropin'].chmod(0o644)
            tx.run(['systemctl','daemon-reload'])
            tx.run(['systemctl','restart','dkbox2-subscription'])
            tx.run(['systemctl','is-active','--quiet','dkbox2-subscription'])
            if snapshot(state['name'])!=state['after']:raise RuntimeError('Publication checksum mismatch')
        state['state']='committed';save(token,state);tx.run(['systemctl','stop','dkbox2-connection-'+token+'.timer'])
        return {'id':token,'state':'committed','external_test':'isolated relay HTTPS/UDP' if state.get('action')=='link' else 'operator attestation','verified_files':True}


def recover_due():
    result=[]
    for state in pending():
        if state['deadline']>time.time():continue
        try:result.append(rollback(state['id']))
        except Exception:result.append({'id':state['id'],'state':'recovery_needed'})
    return result


if __name__=='__main__':
    import sys
    if os.geteuid()!=0:raise SystemExit('Root recovery required')
    if sys.argv[1:]==['recover-due']:result=recover_due()
    elif len(sys.argv)==3 and sys.argv[1]=='rollback':result=rollback(sys.argv[2])
    else:raise SystemExit('Recovery ID or recover-due required')
    print(json.dumps(result))
