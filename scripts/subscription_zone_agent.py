"""Supervised NSD for an isolated subscription zone. No provider API."""
import json
import os
from pathlib import Path
import signal
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from subscription_failover import probe
from subscription_zone import render


def fresh(data, now, max_age):
    stamp = data.get('published_at')
    return (data.get('stale') is False and type(stamp) is int
            and -5 <= now - stamp <= max_age)


def archived(config, data, now):
    # Only an adapter explicitly serving last-accepted can return HTTP 200
    # after its own deadline. Never refresh the publication timestamp here.
    t = data.get('published_at')
    return (config.get('offline_policy') == 'last-accepted'
            and data.get('stale') is True and type(t) is int and t > 0
            and now - t > config['max_age'])


def read_credential(path):
    # systemd uses POSIX ACLs with mode 0440 for DynamicUser credentials.
    directory=Path(os.environ['CREDENTIALS_DIRECTORY'])
    p=Path(path)
    if not directory.is_absolute() or p.parent!=directory or p.is_symlink() or not p.is_file():
        raise ValueError('Invalid credential location')
    token=p.read_text().strip()
    if not 32 <= len(token) <= 128 or not token.isprintable():
        raise ValueError('Invalid health credential')
    return token


def sample(config, endpoint, family):
    result = {'version': None, 'reason': 'unreachable'}
    def received(version, data):
        result.update(version=version, published_at=data.get('published_at'),
                      stale=data.get('stale'), reason='stale')
        now = int(time.time())
        if not (fresh(data, now, config['max_age']) or archived(config, data, now)):
            raise ValueError('Expired replica')
        result['reason'] = 'assets'
    single = dict(endpoint, addresses={family:endpoint['addresses'][family]})
    try:
        probe(config, single, on_health=received, read_key=read_credential)
        result['reason'] = 'ok'
    except Exception:
        # Never log HTTP headers, credentials or subscription content.
        pass
    return result


def decide(config, prior, readings, now):
    last = prior.get('floor', config['seed'])
    versions = [tuple(last), tuple(config['seed'])]
    versions.extend(tuple(r['version']) for r in readings.values() if r['version'])
    floor = max(versions)
    conflict = (prior.get('conflict',False) and tuple(last[:2]) == floor[:2])
    conflict |= any(v[:2] == floor[:2] and v != floor for v in versions)
    # Pin a checkpoint only after matching observations from distinct servers.
    # An isolated host cannot promote a new expired snapshot on its own.
    members = sorted(e['node'] for e in config['endpoints'])
    checkpoint = [*floor, members]
    votes = {node for (node, family), r in readings.items()
             if node in members and r.get('reason') == 'ok'
             and tuple(r.get('version') or ()) == floor
             and (fresh(r, now, config['max_age']) or archived(config, r, now))}
    accepted = not conflict and (len(votes) > len(members)//2
                or prior.get('checkpoint') == checkpoint)
    continuous = 0 < now - prior.get('at',0) <= config['interval'] * 2 + 5
    streaks, samples, reasons, cached = {}, {}, {}, []
    for key, r in readings.items():
        name = '/'.join(key)
        reason = r['reason']
        if reason == 'ok':
            if conflict:
                reason = 'conflict'
            elif tuple(r['version']) != floor:
                reason = 'behind'
            elif not fresh(r, now, config['max_age']):
                if accepted and archived(config, r, now):
                    cached.append(name)
                else:
                    reason = 'stale'
        reasons[name] = reason
        if reason == 'ok':
            # Count consecutive healthy samples, not repetitions of one revision.
            # Every sample must still match the highest version seen in its round.
            previous = prior.get('streaks',{}).get(name,0) if continuous else 0
            streaks[name] = min(3, previous+1)
            samples[key] = [floor]*streaks[name]
    serial = max(now, prior.get('serial',0)+1)
    body, targets = render(config['zone'],config['ns'],serial,config['endpoints'],floor,samples)
    state = dict(floor=floor,conflict=conflict,at=now,serial=serial,targets=targets,
                 streaks=streaks,reasons=reasons)
    if accepted:
        state['checkpoint'] = checkpoint
    state['cached'] = cached
    state['witnesses'] = sorted(votes)
    return state,body


def save(path,data):
    temp=path.with_suffix('.next')
    with temp.open('w') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    temp.replace(path)


def confirm(config, serial):
    for attempt in range(8):
        time.sleep(0.25)
        try:
            r=subprocess.run(['dig','@'+config['check_ip'],'-p',str(config['check_port']),
                              config['zone'],'SOA','+short','+tries=1','+time=1'],
                             capture_output=True,text=True,timeout=2)
            fields=r.stdout.split()
            if r.returncode==0 and len(fields)==7 and fields[2]==str(serial):
                return
        except subprocess.TimeoutExpired:
            pass
    raise RuntimeError('NSD did not load expected serial')


def run(config, work, binary, conf, drill=None):
    statefile=work/'health.json'
    zonefile=work/'answers.zone'
    previous=json.loads(statefile.read_text()) if statefile.exists() else {}
    previous['streaks']={}
    child=None
    started=time.monotonic()
    keys=[(e,f) for e in config['endpoints'] for f in e['addresses']]
    if not 1 <= len(keys) <= 64 or not 5 <= config['interval'] <= 120:
        raise ValueError('Invalid poll dimensions')
    def poll(pair):
        e,f=pair
        return (e['node'],f),sample(config,e,f)
    try:
        with ThreadPoolExecutor(max_workers=min(12,len(keys))) as pool:
            while True:
                begin=time.monotonic()
                # Hard stop if TLS stalls. systemd kills the entire control group.
                signal.alarm(config['interval']+22)
                readings=dict(pool.map(poll,keys))
                if drill:
                    drill(readings,begin-started)
                state,body=decide(config,previous,readings,int(time.time()))
                if config.get('issuers'):
                    from subscription_zone_acme import records
                    state['txt']=records(config,state['at'])
                    body+=''.join(line+'\n' for line in state['txt'])
                changed=state.get('txt')!=previous.get('txt') or child is None or state['targets'] != previous.get('targets')
                if not changed:
                    state['serial']=previous['serial']
                save(statefile,json.dumps(state))
                if child and child.poll() is not None:
                    raise RuntimeError('NSD exited')
                if changed:
                    save(zonefile,body)
                    subprocess.run([str(binary/'nsd-checkzone'),config['zone'],str(zonefile)],
                                   check=True,timeout=4,capture_output=True)
                    if child is None:
                        subprocess.run([str(binary/'nsd-checkconf'),str(conf)],check=True,timeout=4)
                        child=subprocess.Popen([str(binary/'nsd'),'-d','-c',str(conf)])
                    else:
                        child.send_signal(signal.SIGHUP)
                    confirm(config,state['serial'])
                    print(json.dumps({k:state[k] for k in ('serial','targets','reasons')}),flush=True)
                previous=state
                time.sleep(max(1,config['interval']-(time.monotonic()-begin)))
    finally:
        signal.alarm(0)
        if child and child.poll() is None:
            child.terminate()


if __name__=='__main__':
    import sys
    cfg=json.loads(Path(sys.argv[1]).read_text())
    for endpoint in cfg['endpoints']:
        endpoint['health_key_file']=str(Path(os.environ['CREDENTIALS_DIRECTORY'])/endpoint['node'])
    run(cfg,Path(sys.argv[2]),Path(sys.argv[3]),Path(sys.argv[4]))
