"""Independent WARP slots. Fixed paths/units, dedicated registrations, no OS routes.

Provision explicitly; observation/recovery never registers accounts. Existing
node-wide WARP and owner test services are outside this module's write scope.
"""
import argparse
import configparser
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import install_progress

import warp_settings
import warp_health
import warp_masque
import warp_auto
from warp_transaction import atomic
from warp_slot_model import FAMILIES,PORTS,validate

ROOT=Path('/var/lib/dkbox2/warp-slots')
REGISTRATIONS=Path('/var/lib/dkbox-warp-lab/slots')
BINARY=Path('/var/lib/dkbox-warp-lab/wgcf')
XRAY='/usr/local/lib/dkbox-xray/xray'


def unit(family):
    validate(family)
    if family=='node':raise ValueError('Общий туннель управляется отдельно')
    return 'dkbox2-warp-slot-'+family+'.service'


def run(args,timeout=30,**kwargs):
    p=subprocess.run(args,capture_output=True,timeout=timeout,**kwargs)
    if p.returncode:raise RuntimeError('Операция WARP не подтверждена: '+str(args[0]))
    return p


def ipv6_available():
    return subprocess.run(['ip','-6','route','get','2606:4700:d0::a29f:c001'],capture_output=True,timeout=5).returncode==0


def probe(family):
    validate(family)
    proxy='socks5h://127.0.0.1:'+str(PORTS[family])
    # A single unavailable trace server is not evidence of a dead peer.
    # Never overrule an explicit negative result or leave the selected slot.
    for host in ('1.1.1.1','1.0.0.1'):
        try:
            p=run(['curl','-q','--noproxy','','-fsS','--connect-timeout','2','--max-time','4',
                   '--proxy',proxy,'https://'+host+'/cdn-cgi/trace'],timeout=6)
        except (RuntimeError,subprocess.TimeoutExpired):
            continue
        values=dict(line.split(b'=',1) for line in p.stdout.splitlines() if b'=' in line)
        if b'warp' in values:return values[b'warp'] in (b'on',b'plus')
    return False


def config(profile, family, endpoint):
    unit(family)
    if warp_settings.endpoint_family(endpoint) not in ({4} if family=='ipv4-only' else {6} if family=='ipv6-only' else {4,6}):
        raise ValueError('Семейство конечной точки не соответствует режиму')
    cp=configparser.ConfigParser();cp.read(profile)
    address=[a.strip() for a in cp['Interface']['Address'].split(',')]
    if not any(':' not in a for a in address):raise ValueError('В регистрации отсутствует внутренний IPv4')
    return {'log':{'loglevel':'warning','access':'none'},
            'dns':{'servers':['1.1.1.1'],'queryStrategy':'UseIPv4'},
            'inbounds':[{'tag':'slot','listen':'127.0.0.1','port':PORTS[family],'protocol':'socks','settings':{'auth':'noauth','udp':True}}],
            'outbounds':[{'tag':'warp','protocol':'wireguard','settings':{
                'secretKey':cp['Interface']['PrivateKey'],'address':address,'noKernelTun':True,
                'mtu':1280,'reserved':[0,0,0],'remoteDNS':['1.1.1.1'],
                'peers':[{'publicKey':cp['Peer']['PublicKey'],'endpoint':endpoint,'allowedIPs':['0.0.0.0/0']+(['::/0'] if any(':' in a for a in cp['Interface']['Address'].split(',')) else [])}]}}],
            'routing':{'rules':[{'type':'field','inboundTag':['slot'],'outboundTag':'warp'}]}}


def service(family):
    name=unit(family)
    return f'''[Unit]
Description=DKBOX independent WARP {family}
After=network-online.target
[Service]
DynamicUser=yes
LoadCredential=config.json:{ROOT/family/'config.json'}
ExecStart={XRAY} run -config %d/config.json
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=96M
CPUQuota=15%
CPUWeight=10
TasksMax=48
Restart=on-failure
RestartSec=3
TimeoutStopSec=5
[Install]
WantedBy=multi-user.target
'''


def status(family):
    name=unit(family);folder=ROOT/family;path=folder/'config.json'
    result={'family':family,'installed':path.exists(),'port':PORTS[family],'healthy':False,'stale':True}
    if not path.exists():return result
    result['active']=subprocess.run(['systemctl','is-active','--quiet',name],capture_output=True,timeout=5).returncode==0
    state=json.loads((folder/'health.json').read_text()) if (folder/'health.json').exists() else {}
    result.update(checked_at=state.get('checked_at'),stale=time.time()-state.get('checked_at',0)>45,
                  healthy=bool(state.get('healthy')) and result['active'])
    result['healthy'] = result['healthy'] and not result['stale']
    result['recovery_wait']=state.get('recovery_wait')
    result['youtube']=state.get('youtube') if not result['stale'] else None
    if result['youtube']:
        result['youtube']=warp_health.with_api(result['youtube'],warp_health.saved_api(
            PORTS[family],result['youtube'].get('api')))
    result['transport_healthy']=result['healthy']
    # A single successful trace immediately after startup is not acceptance.
    # Require the subsequent application requests too, on the same tunnel.
    result['healthy']=result['healthy'] and bool(result['youtube'] and result['youtube'].get('ok'))
    current=json.loads(path.read_text())
    if family=='auto' and warp_auto.managed(current):
        warp_auto.validate(current)
        selected=json.loads((folder/'selection.json').read_text()) if (folder/'selection.json').exists() else {}
        result['selection']=selected
        result['transport']='selector'
        result['endpoint']='WARP IPv4 → WARP IPv6'
        result['healthy']=result['healthy'] and bool(selected.get('applied') and selected.get('status')=='healthy' and 0<=time.time()-selected.get('checked_at',0)<45)
        return result
    outbound=current['outbounds'][0]
    result['transport']=outbound.get('protocol','wireguard')
    settings=outbound['settings']
    result['endpoint']=('['+settings['address']+']:'+str(settings['port'])) if result['transport']=='masque' else settings['peers'][0]['endpoint']
    return result


def register(family):
    """Never reuse another running WARP instance's account/private key."""
    import pwd
    owner=pwd.getpwnam('dkbox-warp-lab')
    if not BINARY.is_file():raise ValueError('Сначала установите базовый WARP и проверенный wgcf')
    REGISTRATIONS.mkdir(mode=0o700,parents=False,exist_ok=True)
    os.chown(REGISTRATIONS,owner.pw_uid,owner.pw_gid)
    folder=REGISTRATIONS/family;folder.mkdir(mode=0o700,exist_ok=True);os.chown(folder,owner.pw_uid,owner.pw_gid)
    # Output can contain keys/tokens. Never include it in public errors/audit.
    if not (folder/'wgcf-account.toml').exists():
        __import__('warp_registration').execute(folder,BINARY,'register')
    if not (folder/'wgcf-profile.conf').exists():
        __import__('warp_registration').execute(folder,BINARY,'generate')
    profile=folder/'wgcf-profile.conf'
    cp=configparser.ConfigParser();cp.read(profile);key=cp['Interface']['PrivateKey']
    for other in [REGISTRATIONS.parent/'wgcf-profile.conf',*REGISTRATIONS.glob('*/wgcf-profile.conf')]:
        if other==profile or not other.exists():continue
        previous=configparser.ConfigParser();previous.read(other)
        if previous['Interface']['PrivateKey']==key:raise ValueError('Повтор регистрации WARP: установка запрещена')
    return profile


def service_age(family):
    try:
        result=subprocess.run(['systemctl','show',unit(family),'-p','ActiveEnterTimestampMonotonic','--value'],capture_output=True,text=True,timeout=5)
        if result.returncode:return None
        started=float(result.stdout.strip())/1e6
        return float(Path('/proc/uptime').read_text().split()[0])-started if started>0 else None
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):return None


def boot_window():
    """Bound fast recovery to the first 150 seconds of the current boot."""
    try:
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        uptime=float(Path('/proc/uptime').read_text().split()[0])
        if boot and 0<=uptime<150:return boot,uptime
    except (OSError,ValueError,IndexError):
        pass
    return None,None


def startup_history(old,healthy):
    boot,uptime=boot_window()
    if not boot:return {}
    previous=old.get('startup') or {}
    if previous.get('boot')!=boot:previous={}
    return {'startup':{'boot':boot,'seen_ok':healthy or bool(previous.get('seen_ok')),
                       'attempts':previous.get('attempts',0),
                       'first':previous.get('first',uptime)}}


def early_retry(state):
    boot,uptime=boot_window()
    first=state.get('startup') or {}
    # Two distinct failed rounds, no established tunnel this boot. The
    # per-hour and minimum-distance restart limits still apply.
    return bool(boot and first.get('boot')==boot and first.get('seen_ok') is False
                and first.get('attempts',0)<3 and 12<=uptime-first.get('first',uptime)<150)


def write_health(folder,healthy,failures=0,*,force_api=False,allow_restart=True):
    old=json.loads((folder/'health.json').read_text()) if (folder/'health.json').exists() else {}
    check=warp_health.youtube(PORTS[folder.name]) if healthy else None
    if check:
        sample=None if force_api else warp_health.saved_api(PORTS[folder.name],(old.get('youtube') or {}).get('api'))
        # A transport timeout on the previous path is not a rejection
        # on the recovered path. Keep real 403/429 responses rate limited.
        recovered=old.get('healthy') is False and sample and sample.get('http_code')==0
        if sample is None or recovered:sample=warp_health.youtube_api(PORTS[folder.name])
        check=warp_health.with_api(check,sample)
    age=service_age(folder.name) if healthy and check and not check.get('ok') else None
    application,restart=warp_health.application_recovery(old,check or {},time.time(),eligible=allow_restart and age is not None and age>=180)
    state={**{k:old[k] for k in ('transport_restarts','recovery_wait') if k in old},'checked_at':time.time(),'healthy':healthy,'failures':failures,'youtube':check,**application,**startup_history(old,healthy)}
    if not healthy and failures:
        state['transport_down_since']=old.get('transport_down_since',state['checked_at'])
    if healthy:state['recovery_wait']=None
    # Persist the budget before restarting, including failed/lost-reply paths.
    atomic(folder/'health.json',json.dumps(state).encode())
    if healthy and restart and allow_restart:
        run(['systemctl','restart',unit(folder.name)])
        state['healthy']=probe(folder.name)
        state['youtube']=warp_health.youtube(PORTS[folder.name],api=True) if state['healthy'] else None;state['checked_at']=time.time()
        atomic(folder/'health.json',json.dumps(state).encode())


def watcher():
    definitions={
        'dkbox2-warp-slots-health.service':'''[Unit]
Description=DKBOX independent WARP recovery
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/dkbox2/scripts/warp_slots.py observe
CPUQuota=10%
MemoryMax=96M
TimeoutStartSec=90
''',
        'dkbox2-warp-slots-health.timer':(Path(__file__).resolve().parents[1]/'templates'/'dkbox2-warp-slots-health.timer').read_text()}
    for name,value in definitions.items():
        p=Path('/etc/systemd/system')/name
        if p.exists() and p.read_text()!=value:raise ValueError('Служба наблюдения изменена вне управления')
    for name,value in definitions.items():
        p=Path('/etc/systemd/system')/name
        if not p.exists():atomic(p,value.encode());p.chmod(0o644)
    run(['systemctl','daemon-reload'])
    run(['systemctl','enable','--now','dkbox2-warp-slots-health.timer'])
    run(['systemctl','is-active','--quiet','dkbox2-warp-slots-health.timer'])


def rejected(status):
    return bool(status.get('transport_healthy') and
                ((status.get('youtube') or {}).get('api') or {}).get('http_code') in (403,429))


def recheck_new_slot(family,folder,result):
    """Retry a transient application refusal once, only inside the fresh stage."""
    api=(result.get('youtube') or {}).get('api') or {}
    if (not rejected(result) or api.get('http_code')!=403 or
            api.get('rejection')!='automated_queries' or
            not install_progress.fresh_retry('youtube-retry',2,60)):
        return result
    current=status(family)
    latest=(current.get('youtube') or {}).get('api') or {}
    # Do not repeat a concurrent observer's newer decision, especially a 429.
    if current.get('healthy') or latest.get('http_code')==429 or (
            latest.get('checked_at',0)>api.get('checked_at',0) and rejected(current)):
        return current
    if family=='auto':
        # The installation lock blocked the watcher for longer than the 45s
        # transport TTL. Refresh the sources without discarding API backoff.
        for source in warp_auto.SOURCES:
            peer=folder.parent/source
            if (peer/'config.json').is_file() and (peer/'health.json').is_file():
                write_health(peer,probe(source),allow_restart=False)
        warp_auto.tick(folder)
    write_health(folder,probe(family),force_api=True,allow_restart=False)
    return status(family)


def check_new_transport(family,folder,candidate,options):
    """The first endpoint was just enabled. Only change this new unit."""
    for cycle in range(2):
        if cycle and not install_progress.fresh_retry('warp-retry',2,8):break
        for index,endpoint in enumerate(options):
            if cycle or index:
                candidate['outbounds'][0]['settings']['peers'][0]['endpoint']=endpoint
                atomic(folder/'config.json',json.dumps(candidate).encode())
                run(['systemctl','restart',unit(family)])
            for attempt in range(3):
                if probe(family):
                    write_health(folder,True,force_api=True)
                    result=status(family)
                    if result['healthy'] or rejected(result):return recheck_new_slot(family,folder,result)
                if attempt<2:time.sleep(1)
    return None


def install(family):
    name=unit(family);folder=ROOT/family;unit_path=Path('/etc/systemd/system')/name
    if (folder/'config.json').exists() or unit_path.exists():raise ValueError('Выход уже существует; переустановка запрещена')
    if family=='auto':return install_auto()
    options=warp_settings.endpoints({'outer_mode':family},ipv6_available())
    if not options:raise ValueError('На ноде нет маршрута IPv6; строгий IPv6 недоступен')
    for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET,kind) as s:s.bind(('127.0.0.1',PORTS[family]))
    watcher()
    profile=register(family);folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    import warp_dns_chain as chain
    chain.ensure()
    candidate=chain.candidate(config(profile,family,options[0]));atomic(folder/'config.json',json.dumps(candidate).encode())
    run([XRAY,'run','-test','-c',str(folder/'config.json')])
    atomic(unit_path,service(family).encode());unit_path.chmod(0o644)
    run(['systemctl','daemon-reload']);run(['systemctl','enable','--now',name])
    result=check_new_transport(family,folder,candidate,options)
    if result is not None:return result
    if family=='ipv6-only':
        try:return enable_masque(family)
        except Exception:pass
    write_health(folder,False)
    run(['systemctl','disable','--now',name])
    raise ValueError('Выход не прошёл проверку и остановлен. Рабочие назначения сохранены.')


def verify_new_auto(folder):
    # A fresh selector can accept its API socket before forwarding is ready.
    # Retry application probes, never manufacture health or rotate identities.
    for attempt in range(6):
        if attempt==3 and not install_progress.fresh_retry('auto-retry',2,5):break
        warp_auto.tick(folder)
        write_health(folder,probe('auto'),force_api=True)
        result=status('auto')
        if result['healthy'] or rejected(result):return recheck_new_slot('auto',folder,result)
        if attempt%3<2:time.sleep(1)
    raise ValueError('AUTO не прошёл прикладную проверку')


def install_auto(*, wait_for_youtube=False):
    """Fresh AUTO: independent IPv4/IPv6 sources, no duplicate WARP identity."""
    folder=ROOT/'auto';name=unit('auto');unit_path=Path('/etc/systemd/system')/name
    if (folder/'config.json').exists() or unit_path.exists():raise ValueError('AUTO уже установлен; требуется отдельный переход')
    for p in (PORTS['auto'],19681):
        with socket.socket() as sock:sock.bind(('127.0.0.1',p))
    if not status('ipv4-only')['installed']:install('ipv4-only')
    if ipv6_available() and not status('ipv6-only')['installed']:
        try:install('ipv6-only')
        except (OSError,RuntimeError,ValueError,subprocess.SubprocessError):pass
    ready=any(warp_health.fresh_api(s) and s.get('ok') for s in warp_auto.source_samples().values())
    if not ready and not wait_for_youtube:
        raise ValueError('Нет проверенного WARP-выхода для AUTO')
    watcher();folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    cfg=warp_auto.build() if Path('/var/lib/dkbox-warp-tests/warp-egress.json').exists() else warp_auto.node_config()
    atomic(folder/'config.json',json.dumps(cfg).encode())
    run([XRAY,'run','-test','-c',str(folder/'config.json')])
    atomic(unit_path,service('auto').encode());unit_path.chmod(0o644)
    run(['systemctl','daemon-reload']);run(['systemctl','enable','--now',name])
    try:
        for port in (19681,PORTS['auto']):
            for attempt in range(30):
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.1):break
                except OSError:time.sleep(.1)
            else:raise ValueError('AUTO не открыл служебный порт')
        if wait_for_youtube and not ready:
            # No assigned traffic during a fresh installation. Both AUTO
            # listeners must be closed until the existing watcher verifies a source.
            decision=warp_auto.tick(folder)
            if (decision.get('applied') and decision.get('selected')=='blocked'
                    and decision.get('node_selected')=='blocked'):
                write_health(folder,False)
                sample=status('auto')
                if sample.get('active') and not sample.get('healthy'):
                    return dict(sample,waiting_for_youtube=True)
                raise ValueError('Не подтверждён запуск закрытого AUTO')
        return verify_new_auto(folder)
    except Exception:
        run(['systemctl','disable','--now',name]);raise


def enable_masque(family):
    """Explicit strict-IPv6 repair; preserve original config and registrations."""
    if family!='ipv6-only' or not ipv6_available():raise ValueError('Нужен маршрут IPv6')
    folder=ROOT/family;previous=(folder/'config.json').read_bytes()
    registration=warp_masque.register(REGISTRATIONS/family/'masque')
    candidate=warp_masque.config(registration,PORTS[family])
    import warp_dns_chain as chain
    if chain.provider(json.loads(previous))=='fleet':
        candidate=chain.candidate(candidate)
    atomic(folder/'masque-candidate.json',json.dumps(candidate).encode())
    run([XRAY,'run','-test','-c',str(folder/'masque-candidate.json')])
    if not (folder/'before-masque.json').exists():atomic(folder/'before-masque.json',previous)
    try:
        atomic(folder/'config.json',json.dumps(candidate).encode())
        run(['systemctl','restart',unit(family)])
        time.sleep(1)
        consecutive=0
        for attempt in range(8):
            write_health(folder,probe(family))
            sample=status(family)
            consecutive=consecutive+1 if sample['healthy'] else 0
            if consecutive>=3 or rejected(sample):return sample
            if attempt<7:time.sleep(2)
        raise ValueError('MASQUE не прошёл прикладную проверку после ожидания запуска')
    except Exception:
        atomic(folder/'config.json',previous)
        run(['systemctl','restart',unit(family)])
        write_health(folder,False)
        raise


def observe(family):
    name=unit(family);folder=ROOT/family
    if not (folder/'config.json').exists():return status(family)
    # Failed installation/explicitly stopped slots must not be re-enabled.
    if subprocess.run(['systemctl','is-enabled','--quiet',name],capture_output=True,timeout=5).returncode:
        write_health(folder,False);return status(family)
    if subprocess.run(['systemctl','is-active','--quiet',name],capture_output=True,timeout=5).returncode:
        write_health(folder,False);return status(family)
    current=json.loads((folder/'config.json').read_text())
    if family=='auto' and warp_auto.managed(current):
        warp_auto.tick(folder)
        write_health(folder,probe(family))
        return status(family)
    if probe(family):write_health(folder,True);return status(family)
    state=json.loads((folder/'health.json').read_text()) if (folder/'health.json').exists() else {}
    failures=state.get('failures',0)+1
    write_health(folder,False,failures)
    if failures<2:return status(family)
    previous=(folder/'config.json').read_bytes();candidate=json.loads(previous)
    outbound=candidate['outbounds'][0]
    early=False
    if outbound.get('protocol')=='masque':
        if family!='ipv6-only' or not ipv6_available():return status(family)
        settings=outbound['settings']
        port=warp_masque.PORTS[(warp_masque.PORTS.index(settings['port'])+1)%len(warp_masque.PORTS)]
        import warp_dns_chain as chain
        updated=warp_masque.config(REGISTRATIONS/family/'masque',PORTS[family],port)
        candidate=chain.candidate(updated) if chain.provider(candidate)=='fleet' else updated
    else:
        peer=outbound['settings']['peers'][0]
        early=outbound.get('protocol')=='wireguard' and early_retry(state)
        # Two complete rounds already failed. Spend a scarce restart on
        # the alternate IPv4 peer, not another attempt on the same port.
        rotate=early or (family=='ipv4-only' and outbound.get('protocol')=='wireguard')
        endpoint=warp_settings.next_endpoint({'outer_mode':family},peer['endpoint'],max(3,failures) if rotate else failures,ipv6_available())
        early=early and endpoint!=peer['endpoint']
        if endpoint is None:return status(family)
        peer['endpoint']=endpoint
    budget,restart=warp_health.transport_restart_budget(state,time.time(),service_age(family),cold_retry=early)
    current=json.loads((folder/'health.json').read_text());current.update(budget)
    if early and restart:
        current['startup']['attempts']+=1
    atomic(folder/'health.json',json.dumps(current).encode())
    if not restart:return status(family)
    atomic(folder/'last-config.json',previous)
    atomic(folder/'next.json',json.dumps(candidate).encode())
    run([XRAY,'run','-test','-c',str(folder/'next.json')])
    atomic(folder/'config.json',(folder/'next.json').read_bytes())
    try:run(['systemctl','restart',name])
    except Exception:
        atomic(folder/'config.json',previous)
        # Restore the credential snapshot in the running process as well.
        run(['systemctl','restart',name])
        write_health(folder,probe(family),failures)
        raise
    healthy=probe(family);write_health(folder,healthy,0 if healthy else failures,force_api=True)
    return status(family)


def resume(family):
    name=unit(family);folder=ROOT/family
    installed=Path('/etc/systemd/system')/name
    if not installed.exists() or installed.read_text()!=service(family):
        raise ValueError('Служба отсутствует или изменена вне управления')
    current=json.loads((folder/'config.json').read_text())
    out=current['outbounds'][0]
    if family=='auto' and warp_auto.managed(current):
        warp_auto.validate(current);expected=warp_auto.node_config() if warp_auto.shared() else warp_auto.build()
    elif out.get('protocol')=='masque':
        expected=warp_masque.config(REGISTRATIONS/family/'masque',PORTS[family],out['settings']['port'])
    else:
        expected=config(REGISTRATIONS/family/'wgcf-profile.conf',family,out['settings']['peers'][0]['endpoint'])
    if family!='auto':
        import warp_dns_chain as chain
        if chain.provider(current)=='fleet':
            expected=chain.candidate(expected)
    if current!=expected:
        raise ValueError('Конфигурация выхода изменена вне управления')
    if family!='auto' and chain.provider(current)=='fleet':
        chain.ensure()
    watcher()
    run(['systemctl','enable','--now',name])
    result=observe(family)
    if not result.get('healthy'):result=observe(family)
    return result


def locked():
    import fcntl
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    handle=(ROOT/'.lock').open('a');fcntl.flock(handle,fcntl.LOCK_EX)
    return handle


def observe_all(families):
    import warp_dns_chain as chain
    results=[]
    chain.recover()
    try:chain.sync()
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        results.append({'family':'dns','healthy':False,'recovery_error':True})
    try:
        from warp_link_bridge import sync
        sync()
    except (OSError,ValueError,TypeError,KeyError):
        results.append({'family':'interhop','healthy':False,'recovery_error':True})
    for family in families:
        unit(family)
        try:results.append(observe(family))
        except Exception:
            # One damaged slot must not disable recovery of the other slots.
            # Do not publish exception text: configurations contain credentials.
            try:write_health(ROOT/family,False)
            except OSError:pass
            results.append({'family':family,'healthy':False,'stale':False,
                            'checked_at':time.time(),'recovery_error':True})
    return results


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['status','install','observe','resume'])
    p.add_argument('--family',choices=FAMILIES[1:]);a=p.parse_args()
    if os.geteuid()!=0:raise PermissionError('Root management channel required')
    with locked():
        if a.action in ('install','resume'):
            if not a.family:raise ValueError('Выберите режим')
            result=(install if a.action=='install' else resume)(a.family)
        else:
            families=[a.family] if a.family else FAMILIES[1:]
            result=[status(f) for f in families] if a.action=='status' else observe_all(families)
    print(json.dumps(result,ensure_ascii=False))
