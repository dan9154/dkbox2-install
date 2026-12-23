"""Checked single-service configuration transaction with persistent rollback."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

BASE=Path('/var/lib/dkbox2/transactions')
TARGETS={'dns':('/etc/dkbox2-dns/config.json','dkbox2-dns'),
         'xray':('/etc/dkbox-xray/server.json','dkbox-xray')}


def digest(data):return hashlib.sha256(data).hexdigest()


def atomic(path,data,stat=None):
    fd,name=tempfile.mkstemp(dir=path.parent,prefix='.dkbox-')
    try:
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        os.chmod(name,stat.st_mode & 0o777 if stat else 0o600)
        if stat and hasattr(os,'chown'):os.chown(name,stat.st_uid,stat.st_gid)
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)


def run(args):
    return subprocess.run(args,check=True,capture_output=True,timeout=60,
        env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))


def validate(kind,path):
    if kind=='dns':run(['/opt/dkbox2-dns/oxidns','check','-c',str(path),'-d','/var/lib/dkbox2-dns'])
    else:run(['/usr/local/lib/dkbox-xray/xray','run','-test','-c',str(path)])


def activate(kind):
    service=TARGETS[kind][1]
    run(['systemctl','restart',service]);run(['systemctl','is-active',service])
    if kind=='dns':
        # systemd reports the process active before its DoH listener is ready.
        # A failed first probe is transient; a persistent failure still rolls back.
        for attempt in range(8):
            try:
                run(['systemctl','start','dkbox2-dns-health.service'])
                break
            except subprocess.CalledProcessError:
                if attempt==7:raise
                time.sleep(2)


def _rollback(identifier):
    if len(identifier)!=32 or any(c not in '0123456789abcdef' for c in identifier):raise ValueError('Invalid transaction ID')
    folder=BASE/identifier;meta=json.loads((folder/'state.json').read_text())
    if meta['state'] in ('committed','rolled_back'):return meta
    target=Path(TARGETS[meta['kind']][0]);current=digest(target.read_bytes())
    if current not in (meta['before'],meta['after']):raise RuntimeError('Configuration changed outside transaction; refusing stale rollback')
    original=(folder/'before.json').read_bytes()
    if digest(original)!=meta['before']:raise RuntimeError('Damaged configuration backup; refusing restoration')
    if not meta.get('files_started',True):
        meta['state']='rolled_back';atomic(folder/'state.json',json.dumps(meta).encode());return meta
    receipt=meta.get('meter')
    if receipt:
        import ingress_transition as accounting
    if not meta.get('service_restored'):
        validate(meta['kind'],folder/'before.json')
        if receipt and current==meta['after']:
            accounting.close_candidate(receipt)
            if digest(target.read_bytes())!=current:raise RevisionConflict('Configuration changed during recovery')
        atomic(target,original,target.stat());validate(meta['kind'],target);activate(meta['kind'])
        if receipt:
            # A broken recorder must never cause a restart loop during recovery.
            meta['service_restored']=True
            atomic(folder/'state.json',json.dumps(meta).encode())
    if digest(target.read_bytes())!=meta['before']:raise RuntimeError('Rollback verification failed')
    if receipt:
        accounting.verify(folder,receipt,'before')
    meta['state']='rolled_back';atomic(folder/'state.json',json.dumps(meta).encode())
    return meta


def rollback(identifier):
    import fcntl
    with (BASE/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        return _rollback(identifier)


def pending():
    return [{'id':p.parent.name,**json.loads(p.read_text())} for p in sorted(BASE.glob('*/state.json')) if json.loads(p.read_text())['state']=='prepared']


def history():
    rows=[]
    for path in sorted(BASE.glob('*/state.json'),key=lambda p:p.stat().st_mtime,reverse=True)[:100]:
        value=json.loads(path.read_text())
        rows.append({'id':path.parent.name,**{k:value[k] for k in ('kind','state','deadline') if k in value}})
    return rows


def recover_due():
    results=[]
    for meta in pending():
        # Old receipts without a deadline need an operator review. Never invent
        # a deadline that might unexpectedly restart a working service.
        if 'deadline' not in meta:
            results.append({'id':meta['id'],'state':'recovery_needed','reason':'legacy receipt has no deadline'});continue
        if meta['deadline']>time.time():continue
        try:
            result=rollback(meta['id']);results.append({'id':meta['id'],'state':result['state']})
        except Exception:results.append({'id':meta['id'],'state':'recovery_needed'})
    return results


class RevisionConflict(ValueError):
    """The target changed before this transaction could publish anything."""


def apply(kind,candidate,expected_hash):
    if kind not in TARGETS:raise ValueError('Unsupported configuration kind')
    import fcntl
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (BASE/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        from native_core_update import ensure_idle
        ensure_idle()
        if pending():raise ValueError('A configuration operation needs recovery before another change')
        target=Path(TARGETS[kind][0]);original=target.read_bytes()
        if digest(original)!=expected_hash:raise RevisionConflict('Configuration changed; repeat preview')
        if json.loads(original)==candidate:return {'changed':False,'verified':True}
        identifier=uuid.uuid4().hex;folder=BASE/identifier;folder.mkdir(mode=0o700)
        data=(json.dumps(candidate,ensure_ascii=False,indent=2)+'\n').encode()
        atomic(folder/'before.json',original);atomic(folder/'candidate.json',data)
        validate(kind,folder/'candidate.json')
        meta={'kind':kind,'before':digest(original),'after':digest(data),'state':'prepared','deadline':time.time()+300,'files_started':False}
        if kind=='xray':
            import ingress_transition as accounting
            receipt=accounting.stage(folder,json.loads(original),candidate)
            if receipt:meta['meter']=receipt
        atomic(folder/'state.json',json.dumps(meta).encode())
        unit='dkbox2-config-'+identifier
        try:
            run(['systemd-run','--unit='+unit,'--on-active=5m','--timer-property=AccuracySec=1s','/usr/bin/python3',str(Path(__file__).resolve()),'rollback',identifier])
            run(['systemctl','is-active','--quiet',unit+'.timer'])
            if meta.get('meter'):
                accounting.sample(receipt,'before',receipt['epoch'])
            if digest(target.read_bytes())!=meta['before']:
                raise RevisionConflict('Configuration changed during verification')
            if meta.get('meter'):
                accounting.check_ready(receipt)
            meta['files_started']=True;atomic(folder/'state.json',json.dumps(meta).encode())
            atomic(target,data,target.stat());activate(kind)
            if meta.get('meter'):
                accounting.verify(folder,receipt,'after')
            if digest(target.read_bytes())!=meta['after']:raise RuntimeError('Applied file changed unexpectedly')
            if time.time()>=meta['deadline']:raise RuntimeError('Configuration verification exceeded recovery deadline')
            meta['state']='committed';atomic(folder/'state.json',json.dumps(meta).encode())
            run(['systemctl','stop',unit+'.timer'])
        except BaseException:
            # A committed marker is written only after health checks. If stopping
            # the already-safe timer fails, don't undo an accepted configuration.
            if meta['state']!='committed':_rollback(identifier)
            raise
        return {'changed':True,'transaction':identifier,'backup':str(folder),'verified':True}


if __name__=='__main__':
    import sys
    if os.geteuid()!=0:raise SystemExit('Root recovery required')
    if sys.argv[1:]==['history']:result=history()
    elif sys.argv[1:]==['recover-due']:result=recover_due()
    elif len(sys.argv)==3 and sys.argv[1]=='rollback':result=rollback(sys.argv[2])
    else:raise SystemExit('Recovery ID or recover-due required')
    print(json.dumps(result))
