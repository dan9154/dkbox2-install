"""Bounded local WARP discovery. Never register devices or change a shared tunnel from the timer."""
import json
from pathlib import Path
import subprocess
import time
import warp_health

# Only dedicated WARP-only loopback listeners. No URL, port or path from RPC.
UNITS = {
    19740: ('dkbox2-warp-region-1.service', 'config.json', 'slot'),
    19741: ('dkbox2-warp-region-2.service', 'config.json', 'slot'),
    19742: ('dkbox2-warp-region-3.service', 'config.json', 'slot'),
    19834: ('dkbox2-t8-green.service', 'server.json', 't8-trace'),
    19833: ('dkbox2-ondemand-t8.service', 'server.json', 't8-trace'),
}
ROOT = Path('/run/credentials')


def dedicated(config, port):
    name = UNITS[port][2]
    items = [i for i in config['inbounds'] if i.get('tag') == name]
    if len(items) != 1 or any(items[0].get(k) != v for k,v in
            dict(listen='127.0.0.1', port=port, protocol='socks').items()):
        return False
    first = config['routing']['rules'][0]
    target = first.get('outboundTag')
    if not target or first != dict(type='field',inboundTag=[name],outboundTag=target):
        return False
    outs = [o for o in config['outbounds'] if o.get('tag') == target]
    return (len(outs) == 1 and outs[0]['protocol'] == 'wireguard'
            and outs[0]['settings'].get('noKernelTun') is True)


def source_path(port,unit,file):
    # The observer's systemd namespace hides credentials belonging to other units.
    # Accept only the fixed root-owned source declared by that exact service.
    runtime=ROOT/unit/file
    if runtime.is_file():return runtime
    src=Path('/var/lib/dkbox2')/{
        19740:'warp-slots/region-1/config.json',19741:'warp-slots/region-2/config.json',
        19742:'warp-slots/region-3/config.json',
        19834:'ondemand-t8/green.json',19833:'ondemand-t8/server.json'}[port]
    if not src.is_file() or src.resolve()!=src:return None
    st=src.stat()
    if st.st_uid!=0 or st.st_mode & 0o022:return None
    lines=subprocess.check_output(['systemctl','cat',unit],text=True,timeout=3,stderr=subprocess.DEVNULL).splitlines()
    if [s.strip() for s in lines if s.strip().startswith('LoadCredential='+file+':')]!=['LoadCredential='+file+':'+str(src)]:return None
    started=subprocess.check_output(['systemctl','show','--value','-p','ExecMainStartTimestampMonotonic',unit],
                                    text=True,timeout=3,stderr=subprocess.DEVNULL)
    if st.st_mtime>time.time()-time.monotonic()+int(started)/1e6+0.01:return None
    return src


def discover():
    ready = []
    for port,(unit,file,_) in UNITS.items():
        try:
            path=source_path(port,unit,file)
            if not path or not dedicated(json.loads(path.read_bytes()),port):
                continue
            pid = subprocess.check_output(['systemctl','show','--value','-p','MainPID',unit],
                                          timeout=3,text=True,stderr=subprocess.DEVNULL).strip()
            if not pid.isdecimal() or int(pid) < 2:
                continue
            sockets = subprocess.check_output(['ss','-Hlnpt','sport','=',':'+str(port)],
                                              timeout=3,text=True,stderr=subprocess.DEVNULL).splitlines()
            if len(sockets)==1 and '127.0.0.1:'+str(port) in sockets[0].split() and 'pid='+pid+',' in sockets[0]:
                ready.append(port)
        except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,subprocess.SubprocessError):
            continue
    return ready


def extra(group, port):
    if port not in UNITS:
        raise ValueError('Неизвестный региональный выход')
    return dict(tag=group+'-extra-'+str(port),protocol='socks',
                settings={'servers':[dict(address='127.0.0.1',port=port)]})


def attached(config, group):
    found = {}
    for o in config.get('outbounds',[]):
        if not o.get('tag','').startswith(group+'-extra-'):
            continue
        port = int(o['tag'].rsplit('-',1)[1])
        if port in found or o != extra(group,port):
            raise ValueError('Региональный выход изменён вне управления')
        found[port]=o
    return found


def detach(config, group):
    for o in attached(config,group).values():
        tag=o['tag']
        if (any(r.get('outboundTag')==tag for r in config['routing']['rules'])
            or any(tag.startswith(s) for b in config['routing'].get('balancers',[]) for s in b['selector'])
            or any(b.get('fallbackTag')==tag for b in config['routing'].get('balancers',[]))
            or any(tag in (v.get('proxySettings',{}).get('tag'),v.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy')) for v in config['outbounds'])):
            raise ValueError('Дополнительный выход используется другим маршрутом')
        config['outbounds'].remove(o)


def attach(config,group):
    for port in discover():
        outbound=extra(group,port)
        if any(outbound['tag'].startswith(s) for b in config['routing'].get('balancers',[]) for s in b['selector']):
            raise ValueError('Чужая группа захватит региональный выход')
        config['outbounds'].append(outbound)


def probe(port):
    # The service binding was verified by discover() before scheduling the batch.
    if port not in UNITS:
        raise ValueError('Неизвестный региональный выход')
    p=subprocess.run(['curl','-q','--noproxy','','--socks5-hostname','127.0.0.1:'+str(port),
                      '--max-time','5','--max-filesize','8192','-fsS','https://1.1.1.1/cdn-cgi/trace'],
                     capture_output=True,timeout=7)
    if p.returncode or not set(p.stdout.splitlines()).intersection({b'warp=on', b'warp=plus'}):
        return dict(ok=False,reason='warp_unconfirmed',checked_at=time.time())
    return warp_health.regional_probe(port,ephemeral=True)


def current_sample(port,sample):
    # A probe taken before the last endpoint change belongs to another tunnel.
    if port not in (19740,19741,19742):return True
    cfg=Path('/var/lib/dkbox2/warp-slots')/('region-'+str(port-19739))/'config.json'
    try:return sample.get('checked_at',0)>=cfg.stat().st_mtime
    except FileNotFoundError:return True


def confirmed(checks,now,country='RU'):
    hits=[]
    for port in UNITS:
        sample=checks.get('region:'+str(port),{})
        if (sample.get('ok') and current_sample(port,sample) and sample.get('successes',0)>=2
                and warp_health.fresh_api(sample,now) and sample.get('http_code')==200):
            hits.append((sample.get('region')==country,-port))
    if hits:
        available=set(discover())
        return next((-p for _,p in sorted(hits,reverse=True) if -p in available),None)


def starting_port(config,bal):
    """Only an owned, exact loopback outbound may replace the native default."""
    group=bal['tag']
    if not any(s.startswith(group+'-extra-') for s in bal.get('selector',[])):return None
    for port,item in attached(config,group).items():
        if bal==dict(tag=group,selector=[item['tag']],strategy=dict(type='random')):
            return port
    raise ValueError('Неизвестный начальный выход YouTube')


def normalize(config,group):
    # On a private copy only, before validating and removing the owned group.
    for b in config['routing'].get('balancers',[]):
        if b['tag']==group and starting_port(config,b):
            b['selector']=[group+'-primary']


def seed(config,group,country,required=False):
    import warp_reserve_health as health
    try:samples=json.loads(health.STATE.read_bytes())['api_checks']
    except (OSError,ValueError,KeyError):samples={}
    now=time.time()
    standard=[health.local_sample(samples,str(p),now) for p in (19640,19660)]
    good=[s for s in standard if s.get('ok') and warp_health.fresh_api(s,now)]
    if not any(s.get('region')==country for s in good):
        port=confirmed(samples,now,country)
        if port and (not good or samples['region:'+str(port)].get('region')==country):
            entry=attached(config,group).get(port)
            if entry:
                bal=next(b for b in config['routing']['balancers'] if b['tag']==group)
                bal['selector']=[entry['tag']]
                return
    if required and not good:raise ValueError('Дополнительный выход YouTube не подтверждён')


def checked_choice(old,row,primary,fallback,checks,now):
    """Refresh a cached extra just before promotion, sharing the probe across groups."""
    seen=set()
    while True:
        value,target=choose(old,row,primary,fallback,checks,now)
        port=value['selected_port']
        if port not in row['extras'] or port in seen or port==old.get('selected_port'):
            return value,target
        key='region:'+str(port)
        sample=checks.get(key,{})
        if not sample.get('ok') or now-sample.get('checked_at',0)<15:
            return value,target
        seen.add(port)
        try:
            if port not in discover():
                raise ValueError('Выход недоступен')
            current=probe(port)
        except (OSError,ValueError,subprocess.SubprocessError):
            current=dict(ok=False,checked_at=time.time(),reason='probe_failed')
        if current.get('ok'):
            same=current.get('region')==sample.get('region')
            current['successes']=2 if same else 1
        checks[key]=current
        now=time.time()


def choose(old,row,primary,fallback,checks,now):
    # An additional exit must win twice on distinct probes. Prefer a known good
    # standard listener over an equally good extra. Never add a direct route.
    ports=[row['port'],int(row['fallback_key']),*row['extras']]
    samples=[primary,fallback]+[checks.get('region:'+str(p),{}) for p in ports[2:]]
    active=old.get('selected_port',row.get('initial') or ports[int(bool(old.get('forced')))])
    if active not in ports:active=ports[0]
    country=row.get('country','RU')
    good=[i for i,s in enumerate(samples) if s.get('ok') and current_sample(ports[i],s) and warp_health.fresh_api(s,now)
          and s.get('http_code') not in (403,429)]
    result={'count':0}
    if not good:
        result['status']='both_unhealthy'
    elif samples[ports.index(active)].get('http_code')==429:
        result['status']='rate_limit'
    else:
        best=max(good,key=lambda i:(samples[i].get('region')==country,i<2,ports[i]==19640,ports[i]==active))
        want=ports[best]
        if active!=want:
            stamp=samples[best]['checked_at']
            count=1 if old.get('candidate')!=want else old.get('count',0)+int(stamp!=old.get('candidate_at'))
            needed=3 if want==19640 else 2
            if (ports.index(active) not in good and best<2) or (count>=needed and (best<2 or 'successes' not in samples[best])) or (best>=2 and samples[best].get('successes',0)>=2):
                active=want
            else:
                # Do not keep a failed primary for a whole probe interval while
                # waiting for the second confirmation from a new extra.
                standard=[i for i in good if i<2]
                if ports.index(active) not in good and standard:
                    active=ports[standard[0]]
                result.update(candidate=want,candidate_at=stamp,count=count,status='checking')
    i=ports.index(active)
    result.setdefault('status',('primary' if i==0 else 'reserve' if i==1 else 'regional'))
    result.update(selected_port=active,forced=i!=0,selected_region=samples[i].get('region') if i in good else None)
    target=(row['tag']+'-primary' if row.get('initial') else None) if i==0 else row['fallback'] if i==1 else row['extras'][active]
    return result,target


def status(config,profile):
    """Report only a current, independently confirmed YouTube observation."""
    import hashlib,re,warp_region,warp_reserve,warp_reserve_health as health
    try:
        value=warp_region.current(config,profile)
        group=(warp_region.prefix(profile)+value+'-reserve' if value!='auto' else warp_reserve.marker(profile))
        attached_ports=attached(config,group)
        if not attached_ports:return {}
        raw=health.CONFIG.read_bytes()
        state=json.loads(health.STATE.read_bytes())
        now=time.time()
        if (state['version']!=hashlib.sha256(raw).hexdigest() or json.loads(raw)!=config
                or not 0<=now-state['checked_at']<180):return {}
        info=state['groups'][group]
        if not info.get('applied'):return {}
        tag=warp_reserve.selected_tag(health.api(config),group)
        outbound=next(o for o in config['outbounds'] if o['tag']==tag)
        port=outbound['settings']['servers'][0]['port']
        if port!=info.get('selected_port'):return {}
        sample=health.local_sample(state['api_checks'],str(port),now)
        country=sample.get('region')
        if not (sample.get('ok') and warp_health.fresh_api(sample,now) and
                isinstance(country,str) and re.fullmatch('[A-Z]{2}',country)):return {}
        return dict(country=country,extra=port in attached_ports,checked_at=sample['checked_at'])
    except (OSError,ValueError,TypeError,KeyError,StopIteration,IndexError,subprocess.SubprocessError):
        return {}


def install(index, family, source, *, existing_profile=None):
    """Provision a fixed slot once. Only an explicit install may register an account."""
    import os,socket,fcntl
    import warp_slots as slots,warp_settings,warp_dns_chain,warp_auto
    from native_transaction import atomic
    if (index not in (1,2,3) or (index==3 and source=='retired')) or family not in ('ipv4-only','ipv6-only') or source not in ('retired','register','existing'):
        raise ValueError('Некорректные параметры выхода')
    port=19739+index
    unit=UNITS[port][0]
    name='region-'+str(index)
    folder=slots.ROOT/name
    service=Path('/etc/systemd/system')/unit
    with (slots.ROOT/'.lock').open('a') as lock:
        for attempt in range(31):
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if attempt==30:raise ValueError('Дождитесь завершения проверки WARP')
                time.sleep(1)
        if folder.exists() or service.exists():raise ValueError('Выход уже подготовлен')
        for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET,kind) as s:s.bind(('127.0.0.1',port))
        endpoints=warp_settings.endpoints({'outer_mode':family},slots.ipv6_available())
        if not endpoints:raise ValueError('Нет маршрута нужного семейства')
        slots.run(['systemctl','is-active','--quiet','dkbox2-warp-dns.service'])
        if source=='retired':
            if not warp_auto.shared():raise ValueError('Нужен независимый AUTO')
            if subprocess.getoutput('systemctl is-enabled dkbox-warp-egress.service')!='disabled' or subprocess.getoutput(
                    'systemctl is-active dkbox-warp-egress.service dkbox-warp-tests.service').split()!=['inactive','inactive']:
                raise ValueError('Прежний выход может использоваться')
            profile=(slots.REGISTRATIONS.parent if index==1 else slots.REGISTRATIONS/'auto')/'wgcf-profile.conf'
            if index==2 and not (slots.ROOT/'auto'/'last-config.json').is_file():
                raise ValueError('Не найдена выведенная из работы регистрация AUTO')
        elif source=='existing':
            profile=existing_profile
            if (index!=3 or not isinstance(profile,Path) or profile.resolve()!=profile
                    or profile.name!='wgcf-profile.conf' or profile.parent.parent!=slots.REGISTRATIONS.parent):
                raise ValueError('Нужен отдельный сохранённый профиль')
        else:
            profile=slots.register(name)
        if profile.is_symlink() or not profile.is_file():raise ValueError('Проверьте отдельную регистрацию')
        cfg=warp_dns_chain.candidate(slots.config(profile,family,endpoints[0]))
        cfg['inbounds'][0]['port']=port
        key=cfg['outbounds'][0]['settings']['secretKey'].encode()
        if not key or any(key in p.read_bytes() for p in ROOT.glob('*/*.json') if p.is_file()):
            raise ValueError('Регистрация уже используется')
        if source=='retired' and index==2:
            previous=slots.ROOT/'auto'/'last-config.json'
            if key not in previous.read_bytes() or any(key in p.read_bytes() for p in slots.ROOT.glob('*/config.json')):
                raise ValueError('Не подтверждено освобождение прежней регистрации AUTO')
        if not dedicated(cfg,port):raise ValueError('Нужен отдельный выход без прямого маршрута')
        folder.mkdir(mode=0o700)
        atomic(folder/'config.json',json.dumps(cfg).encode())
        slots.run([slots.XRAY,'run','-test','-c',str(folder/'config.json')])
        text=slots.service(family).replace(str(slots.ROOT/family/'config.json'),str(folder/'config.json'))
        if source=='retired':
            text=text.replace('[Unit]', '[Unit]\nConditionPathExists=!/etc/systemd/system/multi-user.target.wants/dkbox-warp-egress.service')
            if index==2:
                atomic(folder/'expected.json',(slots.ROOT/'auto'/'config.json').read_bytes())
                text=text.replace('[Service]',f'[Service]\nLoadCredential=auto.json:{slots.ROOT}/auto/config.json\nLoadCredential=expected.json:{folder}/expected.json\nExecCondition=/usr/bin/cmp -s %d/auto.json %d/expected.json')
            text=text.replace('After=network-online.target','After=network-online.target dkbox2-warp-slot-auto.service dkbox2-warp-dns.service')
        atomic(service,text.encode());os.chmod(service,0o644)
        slots.run(['systemctl','daemon-reload'])
        try:
            slots.run(['systemctl','start',unit])
            for i in range(5):
                time.sleep(1)
                if port in discover():break
            else:raise ValueError('Выход не подтверждён')
            result=probe(port)
            if result.get('reason')=='warp_unconfirmed':
                time.sleep(2)
                result=probe(port)
            if result.get('reason')=='warp_unconfirmed':raise ValueError('WARP не подтверждён')
            slots.run(['systemctl','enable',unit])
            return result
        except BaseException:
            slots.run(['systemctl','disable','--now',unit])
            raise


def report():
    import warp_reserve_health as health,re
    try:samples=json.loads(health.STATE.read_bytes())['api_checks']
    except (OSError,ValueError,KeyError):samples={}
    now=time.time()
    rows=[]
    for i,port in enumerate([19640,19660,*discover()]):
        s=health.local_sample(samples,str(port),now)
        name=('IPv4','IPv6')[i] if i<2 else 'Дополнительный '+str(i-1)
        if not current_sample(port,s):s={}
        if not warp_health.fresh_api(s,now):
            rows.append(dict(name=name,status='нет свежей проверки'))
            continue
        gl=s.get('region')
        country=gl if isinstance(gl,str) and re.fullmatch('[A-Z]{2}',gl) else '—'
        reason={'login_required':'YouTube требует входа','redirect':'перенаправление',
                'comments_failed':'комментарии не подтверждены','warp_unconfirmed':'WARP не подтверждён',
                'rejected':'API отклонил запрос'}.get(s.get('reason'),'проверка не прошла')
        if s.get('reason')=='login_required' and s.get('bot_check'):
            reason='YouTube просит подтвердить, что запрос не от бота'
        if s.get('ok'):reason='проверен' if i<2 or s.get('successes',0)>=2 else 'ждём повторную проверку'
        code=s.get('http_code')
        if type(code)==int and code>0 and not s.get('ok'):reason+=' · HTTP '+str(code)
        rows.append(dict(name=name,status=reason,country=country,age=int(now-s['checked_at'])))
    result={'checks':rows}
    try:
        from warp_search import STATE,POLICY
        if POLICY.exists():
            state=json.loads(STATE.read_bytes()) if STATE.exists() else {}
            result['search']={'found':'RU доступен','checking':'проверяем новый выход',
              'cooldown':'пауза между попытками','rate_limit':'пауза после ограничения YouTube',
              'restored':'возвращены прежние настройки','busy':'выход занят','waiting':'ожидаем новую проверку',
              'stale':'нет свежей проверки','offline':'служба недоступна','confirming':'подтверждаем RU'
             }.get(state.get('status'),'ожидание первого запуска')
            result['retry_seconds']=max(0,int(state.get('next',0)-now))
            if state.get('status')=='found' and not any(r.get('country')=='RU' and r['status']=='проверен' for r in rows):
                result['search']='ждём новой проверки RU'
            if state and now-state.get('checked_at',0)>420:result['search']='данные поиска устарели'
    except (ImportError,OSError,ValueError,TypeError):
        result['search']='ошибка чтения состояния'
    return result


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument('--report',action='store_true')
    parser.add_argument('--install',type=int,choices=(1,2))
    parser.add_argument('--family',choices=('ipv4-only','ipv6-only'),default='ipv4-only')
    source=parser.add_mutually_exclusive_group()
    source.add_argument('--reuse-retired',action='store_true')
    source.add_argument('--register-accept-tos',action='store_true')
    args=parser.parse_args()
    if args.report:print(json.dumps(report()))
    elif args.install:
        if not (args.reuse_retired or args.register_accept_tos):parser.error('Выберите источник регистрации')
        print(json.dumps(install(args.install,args.family,'retired' if args.reuse_retired else 'register')))
    else:
        print(json.dumps({'available':len(discover())}))
