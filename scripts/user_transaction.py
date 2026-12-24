"""Atomic publication of native user registry plus its Xray credentials.

Caller holds the users lock. All Xray writers also take the shared configuration
lock. A durable commit marker makes delayed recovery harmless after acceptance.
"""
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import uuid
from types import SimpleNamespace
import native_transaction as tx

BASE=Path('/var/lib/dkbox2/user-transactions')
REGISTRY=Path('/var/lib/dkbox2/users/registry.json')
SERVER=Path('/etc/dkbox-xray/server.json')


def run(*args):return subprocess.run(args,check=True,capture_output=True,timeout=60,env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))


def snapshot():return {'server':tx.digest(SERVER.read_bytes()),'registry':tx.digest(REGISTRY.read_bytes()) if REGISTRY.exists() else None}


def registry_write(data,group):
    tx.atomic(REGISTRY,data,SimpleNamespace(st_mode=0o640,st_uid=0,st_gid=group))


def activate():
    run('systemctl','restart','dkbox-xray');wait_ready()


def owned_ports(pid):
    """Only sockets owned by this process; another daemon on a port is not health."""
    proc=Path('/proc')/str(pid)
    inodes=set()
    for path in (proc/'fd').iterdir():
        try:link=os.readlink(path)
        except FileNotFoundError:continue
        if link.startswith('socket:['):inodes.add(link[8:-1])
    found=set()
    for proto in ('tcp','udp'):
        for suffix in ('','6'):
            path=proc/'net'/(proto+suffix)
            if not path.exists():continue
            for line in path.read_text().splitlines()[1:]:
                fields=line.split()
                if len(fields)>9 and fields[9] in inodes and fields[3] == ('0A' if proto=='tcp' else '07'):
                    found.add((proto,int(fields[1].rsplit(':',1)[1],16)))
    return found


def wait_ready():
    expected=set()
    for inbound in json.loads(SERVER.read_text())['inbounds']:
        port=inbound.get('port')
        if port is None:continue  # Unix sockets do not claim TCP/UDP readiness.
        parts=str(port).split('-');low=int(parts[0]);high=int(parts[-1])
        if len(parts)>2 or not 1<=low<=high<=65535 or high-low>128:raise ValueError('Unbounded inbound port range')
        stream=inbound.get('streamSettings',{}).get('network','raw')
        proto='udp' if stream in ('kcp','quic','hysteria') else 'tcp'
        expected.update((proto,p) for p in range(low,high+1))
    if not expected:raise RuntimeError('No bounded network listener to verify')
    deadline=time.monotonic()+8;stable=None
    while time.monotonic()<deadline:
        run('systemctl','is-active','--quiet','dkbox-xray')
        pid=int(run('systemctl','show','dkbox-xray','--property=MainPID','--value').stdout.strip())
        if pid<=1:raise RuntimeError('Xray main process is absent')
        try:ready=expected <= owned_ports(pid)
        except FileNotFoundError:ready=False
        if ready and stable==pid:return
        stable=pid if ready else None
        time.sleep(.2)
    raise RuntimeError('Xray process did not own all configured listeners')


def restore(identifier):
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{32}',identifier):raise ValueError('Invalid user transaction')
    folder=BASE/identifier;state=json.loads((folder/'state.json').read_text())
    if state['state'] in ('committed','rolled_back'):return state
    current=snapshot()
    for key in current:
        if current[key] not in {state['before'][key],state['after'][key],state['hidden'].get(key)}:raise RuntimeError('User configuration changed externally; refusing stale restore')
    # Verify both private backups before touching either live file.
    original_server=(folder/'server.before').read_bytes()
    original_registry=(folder/'registry.before').read_bytes() if state['before']['registry'] is not None else None
    if tx.digest(original_server)!=state['before']['server'] or (original_registry is not None and tx.digest(original_registry)!=state['before']['registry']):
        raise RuntimeError('Damaged user backup; restoration refused')
    # Older transactions also use server.before. Feed Xray the exact verified
    # bytes with a recognised suffix, without renaming or changing the backup.
    with tempfile.NamedTemporaryFile(dir=folder, suffix='.json', prefix='.restore-') as trial:
        trial.write(original_server)
        trial.flush()
        run('/usr/local/lib/dkbox-xray/xray','run','-test','-c',trial.name)
    # Keep the new record hidden while the previous credentials are restored.
    if state.get('enrollment'):
        from live_enrollment import sync
        from live_rekey import LiveUsers
        sync(LiveUsers(),state['enrollment'],reverse=True)
    tx.atomic(SERVER,original_server,SERVER.stat())
    if not state.get('enrollment'):activate()
    if state['before']['registry'] is None:REGISTRY.unlink(missing_ok=True)
    else:registry_write(original_registry,state['group'])
    if snapshot()!=state['before']:raise RuntimeError('User rollback checksum mismatch')
    state['state']='rolled_back';tx.atomic(folder/'state.json',json.dumps(state).encode());return state


def publish(old,new,configured,user_id,group,expected_server,transaction_id=None,*,enrollment=None):
    import fcntl
    if transaction_id is not None and (not isinstance(transaction_id,str) or not re.fullmatch('[a-f0-9]{32}',transaction_id)):raise ValueError('Invalid transaction ID')
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700);tx.BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (tx.BASE/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        from native_core_update import ensure_idle
        ensure_idle()
        if (json.loads(REGISTRY.read_text()) if REGISTRY.exists() else {'version':1,'users':[]})!=old:raise ValueError('Registry changed before publication')
        previous=SERVER.read_bytes();before=snapshot();folder=BASE/(transaction_id or uuid.uuid4().hex);folder.mkdir(mode=0o700)
        if json.loads(previous)!=expected_server:raise ValueError('Xray changed before publication; repeat preview')
        tx.atomic(folder/'server.before',previous)
        if REGISTRY.exists():tx.atomic(folder/'registry.before',REGISTRY.read_bytes())
        data=json.dumps(new,ensure_ascii=False).encode()
        if json.loads(previous)==configured:
            registry_write(data,group)
            tx.atomic(folder/'state.json',json.dumps({'state':'committed','metadata_only':True,'before':before,'after':snapshot()}).encode())
            return {'transaction':folder.name,'xray_restarted':False}
        candidate=json.dumps(configured,ensure_ascii=False).encode();tx.atomic(folder/'candidate.json',candidate)
        run('/usr/local/lib/dkbox-xray/xray','run','-test','-c',str(folder/'candidate.json'))
        hidden=copy.deepcopy(new)
        affected=set(user_id if isinstance(user_id,list) else [user_id])
        for target in hidden['users']:
            if target['id'] in affected:target['enabled']=False
        hidden_data=json.dumps(hidden,ensure_ascii=False).encode()
        state={'state':'prepared','group':group,'before':before,'after':{'server':tx.digest(candidate),'registry':tx.digest(data)},'hidden':{'registry':tx.digest(hidden_data)}}
        if enrollment:
            from live_enrollment import sync
            from live_rekey import LiveUsers
            live=LiveUsers()
            sync(live,enrollment,prepare=True)
            state['enrollment']=enrollment
        tx.atomic(folder/'state.json',json.dumps(state).encode());unit='dkbox2-users-'+folder.name
        run('systemd-run','--unit='+unit,'--on-active=3m','/usr/bin/python3',str(Path(__file__).resolve()),folder.name)
        try:
            registry_write(hidden_data,group)
            if enrollment:sync(live,enrollment)
            tx.atomic(SERVER,candidate,SERVER.stat())
            if not enrollment:activate()
            registry_write(data,group)
            if snapshot()!=state['after']:raise RuntimeError('User apply checksum mismatch')
            state['state']='committed';tx.atomic(folder/'state.json',json.dumps(state).encode())
            run('systemctl','stop',unit+'.timer')
        except BaseException:
            if state['state']!='committed':restore(folder.name)
            raise
        return {'transaction':folder.name,'xray_restarted':not bool(enrollment)}


if __name__=='__main__':
    import fcntl,sys
    if os.geteuid()!=0 or len(sys.argv)!=2:raise SystemExit('Root recovery transaction ID required')
    # Consistent lock order with user commands and snapshots: users -> Xray.
    with (REGISTRY.parent/'.lock').open('a') as users,(tx.BASE/'.lock').open('a') as configuration:
        fcntl.flock(users,fcntl.LOCK_EX);fcntl.flock(configuration,fcntl.LOCK_EX)
        print(json.dumps(restore(sys.argv[1])))
