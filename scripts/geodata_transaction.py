"""Atomic geodata selection with a durable, hash-guarded recovery timer."""
import json
import os
from pathlib import Path
import re
import time
import uuid
import native_transaction as tx

ROOT=Path('/var/lib/dkbox2/geo')
BASE=Path('/var/lib/dkbox2/geodata-transactions')
CONFIG=Path('/etc/dkbox-xray/server.json')
SERVICE='dkbox-xray'
FILES=('geosite.dat','geoip.dat')


def version_path(name):
    if not isinstance(name,str) or not re.fullmatch(r'\d{8}T\d{6}(?:-[a-f0-9]{8})?',name):raise ValueError('Invalid geodata version')
    path=ROOT/name
    if path.is_symlink() or path.resolve().parent!=ROOT.resolve() or not path.is_dir():raise ValueError('Geodata version is outside managed storage')
    return path


def current():
    link=ROOT/'current'
    if not link.is_symlink():
        if link.exists():raise ValueError('Current geodata must be a managed symlink')
        return None
    name=os.readlink(link);version_path(name);return name


def hashes(name):
    if name is None:return None
    directory=version_path(name);result={}
    for filename in FILES:
        path=directory/filename
        if path.is_symlink() or not path.is_file():raise ValueError('Invalid geodata file')
        result[filename]=tx.digest(path.read_bytes())
    return result


def config_hash():return tx.digest(CONFIG.read_bytes()) if CONFIG.exists() else None
def active():
    import subprocess
    return subprocess.run(['systemctl','is-active','--quiet',SERVICE],capture_output=True,timeout=10).returncode==0


def check(name):
    if not CONFIG.exists():return
    import subprocess
    subprocess.run(['/usr/local/lib/dkbox-xray/xray','run','-test','-c',str(CONFIG)],check=True,capture_output=True,timeout=60,
                   env=dict(os.environ,XRAY_LOCATION_ASSET=str(version_path(name))))


def activate():
    tx.run(['systemctl','restart',SERVICE]);tx.run(['systemctl','is-active','--quiet',SERVICE])


def select(name):
    link=ROOT/'current'
    if name is None:link.unlink(missing_ok=True);return
    version_path(name);stage=ROOT/('.select-'+uuid.uuid4().hex)
    try:stage.symlink_to(name);stage.replace(link)
    finally:stage.unlink(missing_ok=True)


def folder(identifier):
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{32}',identifier):raise ValueError('Invalid geodata transaction')
    return BASE/identifier


def save(identifier,state):tx.atomic(folder(identifier)/'state.json',json.dumps(state).encode())


def rollback(identifier):
    path=folder(identifier);state=json.loads((path/'state.json').read_text())
    if state['state'] in ('committed','rolled_back'):return state
    if current() not in (state['before'],state['after']) or config_hash()!=state['config_sha256']:
        raise RuntimeError('Configuration changed externally; refusing stale geodata recovery')
    if hashes(state['before'])!=state['before_hashes'] or hashes(state['after'])!=state['after_hashes']:
        raise RuntimeError('Geodata changed externally; refusing stale recovery')
    if state['before'] is not None:check(state['before'])
    select(state['before'])
    if state['was_active']:
        # A failed candidate may exhaust systemd's restart burst. Clear only the
        # selected unit's failed counter before recovering its known old pair.
        tx.run(['systemctl','reset-failed',SERVICE]);activate()
    state.update(state='rolled_back',restored=time.time());save(identifier,state);return state


def apply(name):
    """Caller holds the shared configuration lock; preparation does not restart."""
    from native_core_update import ensure_idle
    ensure_idle();version_path(name);before=current()
    if hashes(before)==hashes(name):return {'changed':False,'service_restarted':False}
    check(name);was_active=active()
    if was_active and before is None:raise ValueError('Active Xray has no recoverable previous geodata')
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    identifier=uuid.uuid4().hex;folder(identifier).mkdir(mode=0o700)
    state={'state':'applying','before':before,'after':name,'before_hashes':hashes(before),'after_hashes':hashes(name),
           'config_sha256':config_hash(),'was_active':was_active,'created':time.time()}
    save(identifier,state);unit='dkbox2-geodata-recover-'+identifier
    tx.run(['systemd-run','--unit='+unit,'--on-active=5m','--timer-property=AccuracySec=1s','/usr/bin/python3',str(Path(__file__).resolve()),'rollback',identifier])
    try:
        select(name)
        if was_active:activate()
        if current()!=name or hashes(name)!=state['after_hashes'] or config_hash()!=state['config_sha256']:raise RuntimeError('Applied geodata changed unexpectedly')
        state.update(state='committed',committed=time.time());save(identifier,state)
        tx.run(['systemctl','stop',unit+'.timer'])
    except BaseException:
        if state['state']!='committed':rollback(identifier)
        raise
    return {'changed':True,'transaction':identifier,'version':name,'previous':before,'service_restarted':was_active,'verified':True}


if __name__=='__main__':
    import sys
    if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1]!='rollback':raise SystemExit('root rollback ID required')
    from native_core_update import config_lock
    with config_lock():result=rollback(sys.argv[2])
    print(json.dumps(result))
