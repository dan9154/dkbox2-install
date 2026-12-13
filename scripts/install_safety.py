"""Fresh installation journal and coordinated recovery deadlines.

This module is never used by management-only upgrades. Standalone stages retain
their original short rollback windows. Only a matching, root-owned active fresh
receipt extends them while other installation stages are still running.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from native_transaction import atomic

RECEIPT=Path('/var/lib/dkbox2/install/transaction.json')
GATE=Path('/etc/dkbox2/install-gate.json')
PROTECTED=('/etc/dkbox-xray/server.json','/etc/dkbox-xray/pilot-client.json','/etc/dkbox-xray/subscription.json','/etc/nginx/conf.d/dkbox-local-cover.conf',
           '/etc/dkbox-guard/policy.json','/var/lib/dkbox-guard/rule-settings.json','/opt/lampac/init.conf','/etc/dkbox2-dns/config.json','/etc/resolv.conf',
           '/var/lib/dkbox2/users/registry.json','/var/lib/dkbox2/users/dns-keys.json','/var/lib/dkbox2/users/client-dns.json',
           '/etc/dkbox2/client-dns-base.json','/opt/dkbox2/scripts/subscription.py','/etc/systemd/system/dkbox2-subscription.service.d/data-group.conf',
           '/etc/dkbox2-mtproto/registry.json','/etc/dkbox2-mtproto/config.toml',
           '/etc/nginx/conf.d/23-dkbox2-mtproto-acme.conf','/etc/nginx/conf.d/24-dkbox2-mtproto-cover.conf',
           '/etc/nginx/modules-enabled/99-dkbox2-mtproto.conf',
           '/etc/dkbox2-torrserver/registry.json','/var/lib/dkbox2-torrserver/accs.db',
           '/etc/nginx/conf.d/25-dkbox2-torrserver.conf','/var/www/dkbox2-cover/index.html')


def begin(commands,node=None):
    if RECEIPT.exists():raise ValueError('Previous fresh installation receipt exists; inspect it instead of reinstalling')
    RECEIPT.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    # Services traverse this shared parent to reach public geodata. Private
    # receipts/logs stay in the 0700 install subdirectory.
    if RECEIPT.parent.name=='install':RECEIPT.parent.parent.chmod(0o751)
    commands=[list(c) for c in commands]
    if node is not None:
        # The interactive wizard removes its temporary directory on exit. Keep
        # the reviewed public node parameters with the private installation log.
        config=RECEIPT.parent/'node.json'
        if config.exists():raise ValueError('Previous installer parameters exist; inspect before continuing')
        atomic(config,json.dumps(node,ensure_ascii=False).encode())
        for command in commands:
            if '--config' in command:command[command.index('--config')+1]=str(config)
    state={'version':1,'token':secrets.token_hex(24),'state':'installing','started':time.time(),
           'deadline':time.time()+7200,'acceptance_seconds':3600,'boot_id':boot_id(),'ssh_session':os.environ.get('SSH_CONNECTION',''),
           'stages':[{'script':Path(c[1]).name,'state':'pending','command':c,
                      'script_sha256':hashlib.sha256(Path(c[1]).read_bytes()).hexdigest() if Path(c[1]).is_file() else None} for c in commands],'timers':[]}
    save(state);return state['token']


def boot_id():return Path('/proc/sys/kernel/random/boot_id').read_text().strip() if os.name!='nt' else 'test-windows'


def save(state):
    # Separate from acceptance.lock: acceptance/rollback dispatchers already
    # hold that lock. Serialize all writers, including a late stage process.
    with (RECEIPT.parent/'state.lock').open('a') as lock:
        if os.name=='posix':
            import fcntl
            fcntl.flock(lock,fcntl.LOCK_EX)
        if RECEIPT.exists():
            current=json.loads(RECEIPT.read_text())
            if current.get('token')!=state.get('token'):raise ValueError('Another installation receipt already exists')
            if current['state'] in ('expired','accepted') and state['state']!=current['state']:
                raise ValueError('Installation state changed; late writer refused')
            if current['state']=='failed' and state['state'] not in ('failed','expired'):
                raise ValueError('Failed installation requires recovery; late writer refused')
        _save(state)


def _save(state):
    atomic(RECEIPT,json.dumps(state).encode())
    GATE.parent.mkdir(parents=True,exist_ok=True)
    GATE.parent.chmod(0o751)
    deadline=acceptance_deadline(state) if state['state']=='awaiting_external_acceptance' else state['deadline']
    atomic(GATE,json.dumps({'state':state['state'],'boot_id':state.get('boot_id'),'deadline':deadline}).encode());GATE.chmod(0o644)


def acceptance_deadline(state):
    seconds=state.get('acceptance_seconds',900)
    if type(seconds) is not int or not 900<=seconds<=3600:raise ValueError('Invalid acceptance window')
    return min(state['deadline'],state.get('finished',state['deadline'])+seconds)


def may_start(gate,current_boot,now):
    return gate.get('state')=='accepted' or (gate.get('state') in ('installing','awaiting_external_acceptance') and gate.get('boot_id')==current_boot and gate.get('deadline',0)>now)


def active():
    token=os.environ.get('DKBOX_FRESH_TRANSACTION')
    if not token:return None
    st=RECEIPT.stat()
    if st.st_uid!=0 or st.st_mode & 0o077:raise ValueError('Unsafe installer receipt permissions')
    state=json.loads(RECEIPT.read_text())
    if state['token']!=token or state['state']!='installing' or state['deadline']<=time.time() or state.get('boot_id')!=boot_id():raise ValueError('Fresh installation transaction expired, rebooted or changed')
    return state


def rollback_window(unit,normal='15m'):
    state=active()
    if state is None:return normal
    if unit not in state['timers']:state['timers'].append(unit)
    save(state)
    return str(max(60,int(state['deadline']-time.time())))+'s'


def timer_command(unit,command):
    state=active()
    if state is None:return command
    state.setdefault('rollback_commands',{})[unit]=command
    save(state)
    return ['/usr/bin/python3',str(Path(__file__).resolve()),unit,state['token']]


def dispatch(unit,token):
    import fcntl
    with (RECEIPT.parent/'acceptance.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        state=json.loads(RECEIPT.read_text())
        if token!=state['token']:raise ValueError('Stale installer recovery token')
        if state['state']=='accepted':return
        command=state.get('rollback_commands',{}).get(unit)
        if not command:raise ValueError('Unregistered recovery command')
        subprocess.run(command,check=True,capture_output=True,timeout=180)


def record_stage(index,status):
    state=json.loads(RECEIPT.read_text());state['stages'][index].update(state=status,updated=time.time())
    save(state)


def fingerprint():
    return {p:hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in PROTECTED if Path(p).exists()}


def finish():
    state=active()
    if not state or any(s['state']!='complete' for s in state['stages']):raise ValueError('Installation stages are incomplete')
    state.update(state='awaiting_external_acceptance',finished=time.time(),fingerprint=fingerprint())
    save(state)


def failure(index):
    state=json.loads(RECEIPT.read_text())
    if state['state']=='accepted':raise ValueError('Accepted installation cannot be marked failed')
    # A late child failure must not undo the watchdog's durable expired state.
    state.update(state='expired' if state['state']=='expired' else 'failed',failed_stage=index,finished=time.time())
    state['stages'][index].update(state='failed',updated=time.time())
    save(state)


def run_stage(index):
    """Run one recorded stage with durable private output and a bounded lifetime."""
    state=active()
    if not state or not 0<=index<len(state['stages']):raise ValueError('No matching fresh installation stage')
    stage=state['stages'][index]
    if stage['state']!='pending' or any(s['state']!='complete' for s in state['stages'][:index]):raise ValueError('Stage order/replay refused')
    command=stage['command'];script=Path(command[1])
    if not stage.get('script_sha256') or hashlib.sha256(script.read_bytes()).hexdigest()!=stage['script_sha256']:raise ValueError('Installer script changed after plan was recorded')
    logs=RECEIPT.parent/'logs';logs.mkdir(mode=0o700,exist_ok=True);logs.chmod(0o700)
    attempt=stage.get('recovery_attempt',0)
    if type(attempt) is not int or not 0<=attempt<=10:raise ValueError('Invalid recovery log attempt')
    suffix=('.retry-'+str(attempt)) if attempt else ''
    logfile=logs/(str(index).zfill(2)+'-'+stage['script']+suffix+'.log')
    if logfile.exists():raise ValueError('Existing stage log protected; no automatic replay')
    record_stage(index,'running')
    progress=RECEIPT.parent/'progress.json';progress.unlink(missing_ok=True)
    child=None;code=None;error_type=None
    try:
        with logfile.open('xb') as output:
            logfile.chmod(0o600)
            child=subprocess.Popen(command,stdout=output,stderr=subprocess.STDOUT,start_new_session=os.name=='posix',env=dict(os.environ,DKBOX_INSTALL_PROGRESS=str(progress)))
            code=child.wait(timeout=max(1,state['deadline']-time.time()))
            if code:raise subprocess.CalledProcessError(code,command)
    except BaseException as error:
        error_type=type(error).__name__
        if child is not None:
            if os.name=='posix':
                import signal
                try:os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            elif child.poll() is None:child.kill()
            child.wait(timeout=10)
        failure(index)
        raise RuntimeError('Fresh stage failed; inspect its root-only log and recovery state') from None
    finally:
        current=json.loads(RECEIPT.read_text());current['stages'][index].update(exit_code=code,error_type=error_type,log=str(logfile),updated=time.time())
        save(current)
    record_stage(index,'complete')


def status():
    if not RECEIPT.exists():return {'installed_through_coordinator':False,'state':'no_receipt','stages':[]}
    state=json.loads(RECEIPT.read_text())
    # Never export tokens, SSH session, raw arguments or private log contents.
    return {'installed_through_coordinator':True,**{k:state[k] for k in ('state','started','finished','accepted','failed_stage','deadline','acceptance_seconds') if k in state},
            'stages':[{k:s[k] for k in ('script','state','updated','exit_code','error_type') if k in s} for s in state['stages']],
            'logs':'root-only on node; not exposed over management RPC','automatic_resume':False}


if __name__=='__main__':
    if sys.argv[1:]==['check-start']:
        if not may_start(json.loads(GATE.read_text()),boot_id(),time.time()):raise SystemExit('Fresh installation not accepted for this boot; review installer receipt')
        raise SystemExit(0)
    if os.geteuid()!=0 or len(sys.argv)!=3:raise SystemExit('Root recovery unit/token required')
    dispatch(sys.argv[1],sys.argv[2])
