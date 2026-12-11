"""Lampac-only file transactions; no VPN restart, durable checked recovery."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess
import time
from types import SimpleNamespace
import urllib.request
import uuid
import native_transaction as tx

BASE=Path('/var/lib/dkbox2/lampac-transactions')
LOCK=Path('/run/dkbox2-lampac.lock')
CONFIG=Path('/opt/lampac/init.conf')
USERS=Path('/opt/lampac/users.json')
SERVICE='lampac'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,fp,code,msg,headers,newurl):
        raise RuntimeError('Local Lampac checks must not redirect')


def opener():return urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())


def run(*args):return subprocess.run(args,check=True,capture_output=True,timeout=60)


def allowed(path):
    path=Path(path)
    if path not in (CONFIG,USERS) or path.is_symlink():raise ValueError('Unmanaged Lampac file or symbolic link')
    return path


def snapshot():
    return {str(p):tx.digest(p.read_bytes()) if p.is_file() else None for p in (CONFIG,USERS)}


@contextmanager
def locked():
    import fcntl
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    BASE.chmod(0o700)
    tx.BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (tx.BASE/'.lock').open('a') as configuration,LOCK.open('a') as lampac:
        fcntl.flock(configuration,fcntl.LOCK_EX);fcntl.flock(lampac,fcntl.LOCK_EX)
        yield


def health():
    run('systemctl','is-active','--quiet',SERVICE)
    with opener().open('http://127.0.0.1:9118/version?type=hash',timeout=3) as response:
        if response.status!=200:raise RuntimeError('Lampac HTTP health failed')


def activate():
    run('systemctl','reset-failed',SERVICE);run('systemctl','restart',SERVICE)
    for _ in range(30):
        try:health();return
        except Exception:time.sleep(1)
    raise RuntimeError('Lampac did not become ready')


def folder(identifier):
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{32}',identifier):raise ValueError('Invalid Lampac transaction ID')
    return BASE/identifier


def save(path,state):tx.atomic(path/'state.json',json.dumps(state).encode())


def restore(identifier):
    path=folder(identifier);state=json.loads((path/'state.json').read_text())
    if state['state'] in ('committed','rolled_back'):return state
    # Check every file before restoring any, including unchanged user storage.
    current=snapshot()
    for name,before in state['before'].items():
        allowed(name)
        if current[name] not in (before,state['after'][name]):raise ValueError('Lampac changed outside transaction; refusing stale restore')
    originals={}
    for entry in state['files']:
        if entry['before'] is not None:
            data=(path/entry['backup']).read_bytes()
            if tx.digest(data)!=entry['before']:raise ValueError('Damaged Lampac backup')
            originals[entry['path']]=data
    for entry in state['files']:
        target=allowed(entry['path'])
        if entry['before'] is None:target.unlink(missing_ok=True)
        else:
            tx.atomic(target,originals[entry['path']],SimpleNamespace(st_mode=entry['mode'],st_uid=entry['uid'],st_gid=entry['gid']))
    activate()
    if snapshot()!=state['before']:raise RuntimeError('Lampac restoration checksum mismatch')
    state.update(state='rolled_back',restored=time.time());save(path,state)
    return state


def rollback(identifier):
    with locked():return restore(identifier)


def apply(changes,expected,verify):
    if not changes or any(not isinstance(data,bytes) or len(data)>4*1024*1024 for data in changes.values()):raise ValueError('Invalid Lampac candidate')
    for p,data in changes.items():allowed(p);json.loads(data)
    with locked():
        from native_core_update import ensure_idle
        ensure_idle()
        if snapshot()!=expected:raise ValueError('Lampac changed; repeat preview')
        health()
        if all(p.is_file() and p.read_bytes()==data for p,data in changes.items()):return {'changed':False,'verified':True}
        path=BASE/uuid.uuid4().hex;path.mkdir(mode=0o700)
        state={'state':'prepared','created':time.time(),'before':expected,'after':dict(expected),'files':[]}
        for index,(p,data) in enumerate(changes.items()):
            previous=p.stat() if p.exists() else None
            backup=str(index)+'.before'
            if previous:tx.atomic(path/backup,p.read_bytes())
            state['files'].append({'path':str(p),'backup':backup,'before':expected[str(p)],'mode':previous.st_mode if previous else 0o600,'uid':previous.st_uid if previous else 0,'gid':previous.st_gid if previous else 0})
            state['after'][str(p)]=tx.digest(data)
        save(path,state);unit='dkbox2-lampac-'+path.name
        try:
            run('systemd-run','--unit='+unit,'--on-active=3m','--timer-property=AccuracySec=1s','/usr/bin/python3',str(Path(__file__).resolve()),path.name)
            run('systemctl','is-active','--quiet',unit+'.timer')
        except BaseException:
            state.update(state='rolled_back',reason='recovery-not-armed-no-files-changed');save(path,state)
            raise
        try:
            for p,data in changes.items():tx.atomic(p,data,p.stat() if p.exists() else None)
            activate();verify()
            if snapshot()!=state['after']:raise RuntimeError('Lampac configuration changed during verification')
            state.update(state='committed',completed=time.time());save(path,state)
            run('systemctl','stop',unit+'.timer')
        except BaseException:
            if state['state']!='committed':restore(path.name)
            raise
        return {'changed':True,'transaction':path.name,'backup':str(path),'verified':True,'vpn_restarted':False}


if __name__=='__main__':
    import sys
    if os.geteuid()!=0 or len(sys.argv)!=2:raise SystemExit('Root recovery transaction ID required')
    result=rollback(sys.argv[1]);print(json.dumps({'state':result['state']}))
