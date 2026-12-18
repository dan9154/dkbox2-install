"""Bounded search on a dedicated, local WARP listener. No registration in tick."""
import fcntl
import json
from pathlib import Path
import subprocess
import time

import warp_region_pool as pool
import warp_reserve_health as health
import warp_settings
import warp_slots as slots
from native_transaction import atomic

ROOT = Path('/var/lib/dkbox2/warp-search')
STATE = ROOT/'state.json'
POLICY = ROOT/'slot.json'
BACKUP = ROOT/'pending.json'
SYSTEM = Path('/etc/systemd/system')
NAME = 'dkbox2-warp-region-search'
SERVICE = """[Unit]
Description=DKBOX isolated YouTube region search
After=network-online.target dkbox2-warp-dns.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -B /opt/dkbox2/scripts/warp_search.py
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/dkbox2/warp-search /var/lib/dkbox2/warp-slots
CPUQuota=10%
MemoryMax=128M
Nice=15
TimeoutStartSec=120
"""
TIMER = """[Unit]
Description=DKBOX check isolated WARP candidates
[Timer]
OnBootSec=2min
OnUnitInactiveSec=2min
RandomizedDelaySec=15
[Install]
WantedBy=timers.target
"""


def foreign(node):
    return node.get('routing_region') == 'foreign' or (
        not node.get('routing_region') and str(node.get('node','')).lower() in ('de','pl','fi'))


def enabled_node():
    path=Path('/opt/dkbox2/config/node.json')
    return path.is_file() and foreign(json.loads(path.read_bytes()))


def files(port):
    if port not in (19740,19741,19742):
        raise ValueError('Недопустимый выход поиска')
    return slots.ROOT/('region-'+str(port-19739))/'config.json',pool.UNITS[port][0]


def fresh(sample, now):
    return 0 <= now-sample.get('checked_at',0) < 300


def decide(port, checks, prior, now):
    sample=checks.get('region:'+str(port),{})
    pending=False
    for key in ('19640','19660',*[str(p) for p in pool.UNITS]):
        check=health.local_sample(checks,key,now)
        if fresh(check,now) and pool.current_sample(int(key),check) and check.get('ok') and check.get('region')=='RU':
            if key in ('19640','19660') or check.get('successes',0)>=2:
                return 'found'
            pending=True
    if pending:
        return 'confirming'
    if not fresh(sample,now) or not pool.current_sample(port,sample):
        return 'stale'
    if sample.get('http_code')==429:
        return 'rate_limit'
    if now<prior.get('next',0):
        return 'cooldown'
    if sample['checked_at']<=prior.get('sample_at',0):
        return 'waiting'
    return 'rotate'


def unused(port):
    # Never move a tunnel pinned at startup or serving a live regional group.
    cfg=json.loads(health.CONFIG.read_bytes())
    for out in cfg['outbounds']:
        if not any(s.get('port')==port for s in out.get('settings',{}).get('servers',[]) if isinstance(s,dict)):
            continue
        tag=out['tag']
        group=tag.removesuffix('-extra-'+str(port))
        if group==tag or out!=pool.extra(group,port):
            return False
        bals=[b for b in cfg['routing'].get('balancers',[]) if b['tag']==group]
        if len(bals)!=1 or pool.starting_port(cfg,bals[0])==port:
            return False
        import warp_reserve
        active=warp_reserve.selected_tag(health.api(cfg),group)
        if active not in (group+'-primary',group+'-fallback') and active not in [
                o['tag'] for p,o in pool.attached(cfg,group).items() if p!=port]:
            return False
    return not subprocess.check_output(['ss','-Hnt','state','established','sport','=',':'+str(port)],timeout=3).strip()


def switch(port, raw, target):
    path,unit=files(port)
    cfg=json.loads(raw)
    if not pool.dedicated(cfg,port) or len(cfg['inbounds'])!=1 or len(cfg['outbounds'])!=1:
        raise ValueError('Не отдельный выход')
    cfg['outbounds'][0]['settings']['peers'][0]['endpoint']=target
    if not unused(port) or path.read_bytes()!=raw:
        return 'busy'
    atomic(BACKUP,raw)
    try:
        atomic(path,json.dumps(cfg).encode())
        slots.run(['systemctl','restart',unit],timeout=15)
        for delay in (2,4):
            time.sleep(delay)
            if port in pool.discover():
                sample=pool.probe(port)
                if sample.get('reason')!='warp_unconfirmed':
                    BACKUP.unlink()
                    return 'checking'
        raise ValueError('Нет подтверждения WARP')
    except Exception:
        restore(port)
        return 'restored'


def restore(port):
    path,unit=files(port)
    raw=BACKUP.read_bytes()
    if not pool.dedicated(json.loads(raw),port):
        raise ValueError('Повреждена копия')
    atomic(path,raw)
    slots.run(['systemctl','restart',unit],timeout=15)
    for _ in range(5):
        time.sleep(1)
        if port in pool.discover():
            BACKUP.unlink()
            return
    raise RuntimeError('Требуется проверка восстановления')


def tick():
    if not enabled_node():
        return 'disabled'
    port=json.loads(POLICY.read_bytes())['port']
    path,unit=files(port)
    with (slots.ROOT/'.lock').open('a') as lock:
        for attempt in range(11):
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if attempt==10:
                    return 'busy'
                time.sleep(1)
        prev=json.loads(STATE.read_bytes()) if STATE.exists() else {}
        now=time.time()
        def record(status,**kwargs):
            atomic(STATE,json.dumps({**prev,**kwargs,'status':status,'checked_at':now}).encode())
            return status
        if BACKUP.exists():
            restore(port)
            return record('restored',next=now+1800)
        if port not in pool.discover():
            return record('offline')
        checks=json.loads(health.STATE.read_bytes()).get('api_checks',{})
        status=decide(port,checks,prev,now)
        if status=='found':
            return record(status,attempt=0,next=0)
        if status=='rate_limit':
            return record(status,next=now+3600)
        if status!='rotate':
            return record(status)
        raw=path.read_bytes()
        current=json.loads(raw)['outbounds'][0]['settings']['peers'][0]['endpoint']
        options=warp_settings.endpoints({'outer_mode':'auto'},slots.ipv6_available())
        target=options[(options.index(current)+1)%len(options)] if current in options else options[0]
        if target==current:
            return record('waiting')
        attempt=prev.get('attempt',0)+1
        status=switch(port,raw,target)
        return record(status,attempt=attempt,next=now+min(3600,600*attempt),
                      sample_at=checks['region:'+str(port)]['checked_at'])


def install(port=19742, *, provision=False):
    if not enabled_node():
        return 'disabled'
    path,unit=files(port)
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    if POLICY.exists() and provision:
        port=json.loads(POLICY.read_bytes())['port']
        path,unit=files(port)
    if POLICY.exists() and json.loads(POLICY.read_bytes())['port']!=port:
        raise ValueError('Уже назначен другой выход поиска')
    if not path.exists() and provision and port==19742:
        pool.install(3,'ipv4-only','register')
    if port not in pool.discover():
        raise ValueError('Нет отдельного выхода поиска')
    atomic(POLICY,json.dumps({'port':port}).encode())
    for suffix,data in (('.service',SERVICE),('.timer',TIMER)):
        dst=SYSTEM/(NAME+suffix)
        if dst.is_symlink() or (dst.exists() and dst.read_text()!=data):
            raise ValueError('Файл службы изменён вручную')
        atomic(dst,data.encode())
        dst.chmod(0o644)
    slots.run(['systemctl','daemon-reload'])
    slots.run(['systemctl','enable','--now',NAME+'.timer'])
    return 'enabled'


if __name__=='__main__':
    print(tick())
