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


def supported(node):
    # The region is a preference for the destination service, not a
    # restriction on the country of the server running the search.
    return (foreign(node) or node.get('routing_region')=='ru' or
            (not node.get('routing_region') and str(node.get('node','')).lower() in ('ru','ru2')))


def enabled_node():
    path=Path('/opt/dkbox2/config/node.json')
    return path.is_file() and supported(json.loads(path.read_bytes()))


def files(port):
    if port not in pool.SLOTS:
        raise ValueError('Недопустимый выход поиска')
    return slots.ROOT/('region-'+str(port-19739))/'config.json',pool.UNITS[port][0]


def fresh(sample, now):
    return 'checked_at' in sample and 0 <= now-sample['checked_at'] < 300


def usable_video_backup(key, sample, paths, now):
    # A healthy name probe cannot override a current login challenge on a
    # literal address. Ignore evidence from a previous listener or endpoint.
    import warp_priority as video
    if sample.get('comments_api') is False or sample.get('http_code',200)!=200:
        return False
    record=paths.get(key,{})
    if record.get('path')!=sample.get('path') or pool.moved(record,sample):
        return True
    for family in ('v4','v6'):
        result=record.get(family,{})
        if (fresh(result,now) and pool.current_sample(int(key),result)
                and (not video.playable(result) or result.get('region')!='RU')):
            return False
    return True


def decide(port, checks, prior, now, *, all_traffic=False, paths=None, quality=None):
    sample=checks.get('region:'+str(port),{})
    pending=False
    ready={}
    for key in ('19640','19660',*[str(p) for p in pool.UNITS]):
        if all_traffic and int(key) in pool.UNITS and pool.UNITS[int(key)][2]!='slot':
            continue
        check=health.local_sample(checks,key,now)
        if fresh(check,now) and pool.current_sample(int(key),check) and check.get('ok') and check.get('region')=='RU':
            if key in ('19640','19660') or check.get('successes',0)>=2:
                ready[int(key)]=check
            else:
                pending=True
    # Never sacrifice the last usable RU tunnel to look for a second one.
    def challenged(p):
        item=(quality or {}).get(str(p),{})
        current=checks.get('region:'+str(p),{})
        if (item.get('last')!=current.get('checked_at') or pool.moved(item,current)
                or item.get('path')!=current.get('path')):return ()
        return item.get('challenged',())
    qualified={k:v for k,v in ready.items() if not challenged(k)
               and usable_video_backup(str(k),v,paths or {},now)}
    if pool.independent(list(qualified.values())):return 'found'
    # Never discard the only working listener or an unmeasured one. A
    # confirmed duplicate IPv4 can be replaced only on an unused search slot.
    if port in ready:
        # Keep a playable listener even if only one family is confirmed.
        # An impaired duplicate must never displace the healthy one.
        replace=False
        if port not in qualified:
            # One challenge, missing evidence or a recovery in progress does
            # not justify retiring a working tunnel. Preserve the final RU.
            record=(paths or {}).get(str(port),{})
            def confirmed(other,check,family):
                alt=paths.get(str(other),{})
                result=alt.get(family,{})
                return (not pool.moved(alt,check) and alt.get('path')==check.get('path')
                        and fresh(result,now) and pool.current_sample(other,result)
                        and result.get('ok') and result.get('region')=='RU')
            families=('v4','v6')
            replace=bool(qualified and not pool.moved(record,ready[port])
                         and record.get('path')==ready[port].get('path')
                         and not any(fresh(record.get(f,{}),now)
                                     and record[f].get('http_code') in (403,429) for f in families)
                         and any(fresh(record.get(f,{}),now) and pool.current_sample(port,record[f])
                                 and record[f].get('reason')=='login_required'
                                 for f in challenged(port) if f in families)
                         and any(all(confirmed(k,v,f) for f in families) for k,v in qualified.items()))
            if not replace:return 'confirming'
        a=ready[port].get('egress',{})
        if not replace and not (a.get('v4') and a.get('v6') and any(
                other!=port and b.get('egress',{}).get('v4')==a['v4'] and b.get('egress',{}).get('v6')
                for other,b in qualified.items())):
            return 'found'
    if pending:
        return 'confirming'
    if not fresh(sample,now) or not pool.current_sample(port,sample):
        return 'stale'
    if sample.get('http_code')==403 and sample.get('refusals',1)>=2 and now-sample['checked_at']<health.probe_delay(sample,False,False):
        return 'refused'
    if sample.get('http_code')==429:
        return 'rate_limit'
    if (sample.get('reason')=='login_required' and quality is not None
            and 'name' not in challenged(port)):
        return 'confirming'
    if now<prior.get('next',0):
        return 'cooldown'
    if sample['checked_at']<=prior.get('sample_at',0):
        return 'waiting'
    return 'rotate'


def startup_groups(cfg,port):
    return sum(b.get('selector')==[b['tag']+'-extra-'+str(port)]
               for b in cfg['routing'].get('balancers',[]))


def shared_slot(cfg,port):
    # A legacy listener may serve all live routes even without being the
    # boot default. Keep it in their static pool and assign a separate probe.
    return bool(startup_groups(cfg,port) or any(
        port in pool.attached(cfg,b['tag']) for b in cfg['routing'].get('balancers',[])
        if b['tag'].startswith('dkbox-warp-profile-')))


def live_tag(port):
    files(port)
    return 'dkbox-warp-search-'+str(port)


def managed_rows(rows):
    return [r for r in rows if (r.get('region')=='local' or r.get('entry_search'))
            and r.get('country','RU')=='RU']


def api_call(cfg,op,*args):
    if 'HandlerService' not in cfg.get('api',{}).get('services',[]):
        raise ValueError('Недоступно управление выходами Xray')
    return subprocess.run([health.XRAY,'api',op,'--server='+health.api(cfg),*args],
                          capture_output=True,timeout=6,check=True).stdout


def present(cfg,port):
    tag=live_tag(port)
    if (any(o.get('tag')==tag for o in cfg['outbounds']) or
        any(tag.startswith(s) for b in cfg['routing'].get('balancers',[]) for s in b['selector']) or
        any(r.get('outboundTag')==tag for r in cfg['routing']['rules'])):
        raise ValueError('Конфликт метки временного выхода')
    found=[o for o in json.loads(api_call(cfg,'lso'))['outbounds'] if o.get('tag')==tag]
    if not found:return False
    expected={'_TypedMessage_':'xray.proxy.socks.ClientConfig','server':{'address':'127.0.0.1','port':port}}
    if len(found)!=1 or found[0].get('proxySettings')!=expected:
        raise ValueError('Параметры временного выхода изменились')
    return True


def ensure_live(cfg,port):
    """Recreate only the loopback SOCKS outbound after a core restart."""
    import tempfile
    if present(cfg,port):return False
    if port not in pool.discover():raise ValueError('Выход поиска недоступен')
    out=pool.extra('search',port)
    out['tag']=live_tag(port)
    with tempfile.NamedTemporaryFile(suffix='.json') as f:
        f.write(json.dumps({'outbounds':[out]}).encode())
        f.flush()
        api_call(cfg,'ado',f.name)
    if not present(cfg,port):raise ValueError('Xray не подтвердил выход поиска')
    return True


def include_live(cfg,rows,port):
    candidates=managed_rows(rows)
    if not candidates:return
    ensure_live(cfg,port)
    for row in candidates:
        row.setdefault('extras',{}).setdefault(port,live_tag(port))


def selected_elsewhere(cfg,port):
    import warp_reserve,server_routing as rt
    if hasattr(rt,'video6_enabled') and rt.video6_enabled(cfg) and port in rt.VIDEO6_PORTS and 'RoutingService' in cfg.get('api',{}).get('services',[]):
        selected=warp_reserve.selected_tag(health.api(cfg),rt.VIDEO6_POOL)
        if selected not in {rt.video6_outbound(p)['tag'] for p in rt.VIDEO6_PORTS if p!=port}:return False
    cfg=health.with_video_default(cfg)
    rows=health.effective_groups(cfg,health.groups(cfg))[0]
    health.regional_groups(cfg,rows)
    alternatives={live_tag(p) for p in pool.live_ports() if p!=port and present(cfg,p)}
    for row in managed_rows(rows):
        group=row['tag']
        active=warp_reserve.selected_tag(health.api(cfg),group)
        allowed={group+'-primary',row['fallback']}
        if row.get('priority'):
            allowed.add(group+'-closed')
            from warp_priority import channel
            allowed.update(channel(n) for n in row['priority'] if n!='.')
        allowed.update(tag for p,tag in row.get('extras',{}).items() if p!=port)
        if active not in allowed|alternatives:return False
    return True


def connect_spare(port,expected):
    """Make an already provisioned independent listener available to the observer."""
    files(port)
    if not enabled_node():raise ValueError('Укажите регион ноды для поиска WARP')
    with (slots.ROOT/'.lock').open('a') as lock:
        for attempt in range(31):
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if attempt==30:raise ValueError('Выход создан. Дождитесь окончания проверки и повторите подключение')
                time.sleep(1)
        if BACKUP.exists() or POLICY.read_bytes()!=expected:
            raise ValueError('Состояние поиска изменилось')
        previous=json.loads(expected)['port']
        raw=health.CONFIG.read_bytes()
        cfg=json.loads(raw)
        if not shared_slot(cfg,previous) or port==previous or port not in pool.discover():
            raise ValueError('Проверьте назначение выходов')
        if any(s.get('port')==port for o in cfg['outbounds']
               for s in o.get('settings',{}).get('servers',[]) if isinstance(s,dict)):
            raise ValueError('Этот выход уже используется в конфигурации')
        if not selected_elsewhere(cfg,port):raise ValueError('Проверьте действующие маршруты')
        created=ensure_live(cfg,port)
        try:
            if health.CONFIG.read_bytes()!=raw or not present(cfg,port):
                raise ValueError('Конфигурация изменилась во время подключения')
            atomic(POLICY,json.dumps({'port':port,'live':True}).encode())
        except BaseException:
            if created and selected_elsewhere(cfg,port):api_call(cfg,'rmo',live_tag(port))
            raise


def unused(port):
    try:
        return _unused(port)
    except (OSError, subprocess.SubprocessError):
        # No routing API (e.g. installation stopped). Keep the listener.
        return False


def _unused(port):
    # Never move a tunnel pinned at startup or serving a live regional group.
    cfg=json.loads(health.CONFIG.read_bytes())
    if POLICY.exists() and json.loads(POLICY.read_bytes()).get('live'):
        if not selected_elsewhere(cfg,port):return False
    else:
        import server_routing as rt
        if hasattr(rt,'video6_enabled') and rt.video6_enabled(cfg) and port in rt.VIDEO6_PORTS:
            return False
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


def add_second():
    """Explicit installation only. Slot four is never a boot selector."""
    expected=POLICY.read_bytes()
    policy=json.loads(expected)
    port=19743
    path,unit=files(port)
    if (not enabled_node() or policy.get('live') is not True or policy.get('port') not in pool.SLOTS[:-1]
            or policy.get('spare',port)!=port or BACKUP.exists()):
        raise ValueError('Сначала завершите подготовку основного поиска WARP')
    if not path.parent.exists() and not (SYSTEM/unit).exists() and 'spare' not in policy:
        pool.install(4,'ipv4-only','register')
    with (slots.ROOT/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if POLICY.read_bytes()!=expected or BACKUP.exists() or port not in pool.discover():
            raise ValueError('Проверьте второй выход поиска')
        cfg=json.loads(health.CONFIG.read_bytes())
        if shared_slot(cfg,port) or any(s.get('port')==port for o in cfg['outbounds']
                for s in o.get('settings',{}).get('servers',[]) if isinstance(s,dict)):
            raise ValueError('Резерв уже занят')
        ensure_live(cfg,port)
        if 'spare' not in policy:atomic(POLICY,json.dumps(dict(policy,spare=port)).encode())


def pick(ports,checks,history,now,all_traffic,paths=None,quality=None):
    # One change per timer run. Prefer the least recently attempted free slot.
    choices=[]
    for p in ports:
        prev=history.get(str(p),{})
        status=decide(p,checks,prev,now,all_traffic=all_traffic,paths=paths,quality=quality)
        if status=='rotate' and len(ports)>1 and not unused(p):status='busy'
        choices.append((status=='found',status!='rotate',prev.get('checked_at',0),p,status))
    return min(choices)[-2:]


def slot_gate(port):
    # Only the search worker creates these files, under the legacy writer
    # lock. Until its first new tick, quick checks use legacy locking only.
    files(port)
    return slots.ROOT/('.region-'+str(port)+'.lock')


def rotate_idle(port, action):
    # Hold through final unused() check, restart and rollback. Never wait for
    # a reader: a newly selected exit is no longer an idle one.
    with slot_gate(port).open('a') as gate:
        try:fcntl.flock(gate,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return 'busy'
        return action()


def tick():
    if not enabled_node():
        return 'disabled'
    with (slots.ROOT/'.lock').open('a') as lock:
        for attempt in range(11):
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if attempt==10:
                    return 'busy'
                time.sleep(1)
        policy=json.loads(POLICY.read_bytes())
        port=policy['port']
        ports=(port,19743) if policy.get('live') and policy.get('spare')==19743 and port!=19743 else (port,)
        for p in ports:
            with slot_gate(p).open('a'):pass
        prev=json.loads(STATE.read_bytes()) if STATE.exists() else {}
        history=prev.get('slots',{str(prev.get('port',port)):prev})
        now=time.time()
        def record(status,**kwargs):
            entry={**history.get(str(port),{}),**kwargs,'port':port,'status':status,'checked_at':now}
            history[str(port)]=entry
            atomic(STATE,json.dumps(dict(entry,slots=history)).encode())
            return status
        if BACKUP.exists():
            port=json.loads(BACKUP.read_bytes())['inbounds'][0]['port']
            if port not in ports:raise ValueError('Резервная копия от другого выхода')
            # The observer might have selected the candidate since a crash.
            def recover():
                if not unused(port):return 'busy'
                restore(port)
                return 'restored'
            status=rotate_idle(port,recover)
            if status=='busy':return record(status)
            return record(status,next=now+1800)
        ready=pool.discover()
        available=[p for p in ports if p in ready]
        if not available:return record('offline')
        snapshot=json.loads(health.STATE.read_bytes())
        checks=snapshot.get('api_checks',{})
        try:groups=health.with_video_default(json.loads(health.CONFIG.read_bytes()))['routing'].get('balancers',[])
        except (OSError,ValueError,KeyError):groups=[]
        # A T8-only listener cannot back up the shared node default.
        dedicated=any('-geo-all-RU-' in g.get('tag','') or
                      g.get('tag')=='dkbox-warp-profile-ru-youtube-reserve' for g in groups)
        port,status=pick(available,checks,history,now,dedicated,
                         snapshot.get('video_paths',{}),snapshot.get('video_quality'))
        path,unit=files(port)
        prev=history.get(str(port),{})
        if status=='found':
            return record(status,attempt=0,next=0)
        if status=='rate_limit':
            return record(status,next=now+3600)
        if status!='rotate':
            return record(status)
        raw=path.read_bytes()
        current=json.loads(raw)['outbounds'][0]['settings']['peers'][0]['endpoint']
        options=warp_settings.endpoints({'outer_mode':'auto'},slots.ipv6_available())
        # A failed endpoint restores the previous config. Start after the
        # rejected endpoint next time, otherwise one timeout stalls the search.
        if not options:return record('waiting')
        cursor=prev.get('rejected_endpoint') or current
        start=(options.index(cursor)+1)%len(options) if cursor in options else 0
        target=next((x for x in options[start:]+options[:start] if x!=current),current)
        if target==current:
            return record('waiting')
        attempt=prev.get('attempt',0)+1
        status=rotate_idle(port,lambda:switch(port,raw,target))
        if status=='busy':return record(status)
        return record(status,attempt=attempt,next=now+min(3600,600*attempt),
                      rejected_endpoint=target if status=='restored' else None,
                      sample_at=checks['region:'+str(port)]['checked_at'])


def separate():
    """Provision only on explicit installation. Never repurpose a saved listener."""
    expected=POLICY.read_bytes()
    old=json.loads(expected)['port']
    if not enabled_node() or not health.CONFIG.exists():return old
    cfg=json.loads(health.CONFIG.read_bytes())
    if not shared_slot(cfg,old):return old
    if BACKUP.exists() or 'HandlerService' not in cfg.get('api',{}).get('services',[]):
        raise ValueError('Нужны завершённое восстановление и локальный API Xray')
    pending=ROOT/'spare.json'
    if pending.exists():
        queued=json.loads(pending.read_bytes())
        if queued['old']!=old:raise ValueError('Проверьте незавершённое подключение резерва')
        connect_spare(queued['new'],expected)
        return queued['new']
    for candidate in (19742,19740,19741):
        path,unit=files(candidate)
        if candidate==old or path.parent.exists() or (SYSTEM/unit).exists():continue
        if present(cfg,candidate):continue
        pool.install(candidate-19739,'ipv4-only','register')
        atomic(pending,json.dumps(dict(old=old,new=candidate)).encode())
        connect_spare(candidate,expected)
        return candidate
    raise ValueError('Свободного выхода для поиска нет. Стартовый выход сохранён.')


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
    if not POLICY.exists():
        atomic(POLICY,json.dumps({'port':port,'live':True}).encode())
    elif provision:
        separate()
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
