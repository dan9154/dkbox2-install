"""YouTube TCP/443 destination repair. Independent of WARP transport and exit order."""
import fcntl
import hashlib
import json
import os
import socket
import subprocess as sp
import sys
import tempfile
import time
import uuid
from copy import deepcopy
from pathlib import Path

ROOT = Path('/var/lib/dkbox2/video-names')
TEST = Path('/var/lib/dkbox2/ondemand-t8/server.json')
TEST_ID = 'isolated-test8'
TEST_API = '127.0.0.1:19838'
XRAY = '/usr/local/lib/dkbox-xray/xray'
LOOP = '127.0.0.1'
MODES = {'auto':'AUTO · по проверкам выхода', 'v4':'Только IPv4', 'v6':'Только IPv6',
         'both':'IPv4 и IPv6', 'off':'Выключить · сохранить адреса'}
FAMILIES = ('v4', 'v6')


def prefix(key):
    return 'dkvn-' + hashlib.sha256(key.encode()).hexdigest()[:16]


def mapping(cfg, group):
    rows = cfg['routing']['rules']
    for i, r in enumerate(rows):
        if r.get('ruleTag','').startswith('dkvn-'):
            continue
        if r.get('balancerTag') != group or 'geosite:youtube' not in r.get('domain', []):
            continue
        if set(r) - {'type','network','user','inboundTag','domain','ruleTag','balancerTag'}:
            return
        if 'tcp' not in r.get('network','tcp,udp').split(','):
            return
        if group == 't8-youtube':
            if 'owner-xhttp' not in r.get('inboundTag', []):
                return
        elif not r.get('user'):
            return
        return i, r


def attach(cfg, key, spec):
    """Add two authenticated localhost passes. Only the second may rewrite the address."""
    p = prefix(key)
    family, restore, keep = p+'-kind', p+'-name', p+'-keep'
    group = spec['group']
    rt = cfg['routing']
    if not mapping(cfg, group):
        raise ValueError('Сначала настройте отдельные выходы YouTube для подключения.')
    i, source = mapping(cfg, group)
    if (sum(b['tag'] == group for b in rt['balancers']) != 1 or
            not any(o.get('tag') == 'block' and o['protocol'] == 'blackhole' for o in cfg['outbounds']) or
            any(t.get('tag','').startswith(p) for t in cfg['inbounds']+cfg['outbounds']+rt['balancers']) or
            any(t.startswith(s) for t in (family, restore, keep) for b in rt['balancers'] for s in b['selector'])):
        raise ValueError('Конфликт выходов YouTube.')
    for j, tag in enumerate((family, restore)):
        port = spec['port']+j
        if not 23000 <= port < 32000 or any(str(x.get('port')) == str(port) for x in cfg['inbounds']):
            raise ValueError('Локальный порт занят.')
        ident = str(uuid.uuid5(uuid.UUID(spec['seed']), tag))
        inbound = dict(tag=tag, listen=LOOP, port=port, protocol='vless',
                       settings=dict(decryption='none', clients=[dict(id=ident)]))
        if j:
            inbound['sniffing'] = dict(enabled=True, destOverride=['tls'], routeOnly=False)
        cfg['inbounds'].append(inbound)
        cfg['outbounds'].append(dict(tag=tag, protocol='vless', settings=dict(vnext=[
            dict(address=LOOP, port=port, users=[dict(id=ident,encryption='none')])])))
    cfg['outbounds'].append(dict(tag=keep, protocol='loopback', settings=dict(inboundTag=keep)))
    basic = dict(type='field', port='443', network='tcp')
    rules = [dict(basic, ruleTag=p+'-domain', inboundTag=[family], domain=['regexp:.+'], balancerTag=group)]
    for k, net in zip(FAMILIES, ('0.0.0.0/0','::/0')):
        rt['balancers'].append(dict(tag=p+'-'+k, selector=[keep], strategy=dict(type='random')))
        rules.append(dict(basic, ruleTag=p+'-'+k, inboundTag=[family], ip=[net], balancerTag=p+'-'+k))
    rules.extend([dict(basic, ruleTag=p+'-unaltered', inboundTag=[keep], balancerTag=group),
                  dict(basic, ruleTag=p+'-restored', inboundTag=[restore], domain=source['domain'], balancerTag=group),
                  dict(type='field', ruleTag=p+'-stop', inboundTag=[restore, family, keep], outboundTag='block')])
    entry = dict(source, **basic, ruleTag=p+'-start', outboundTag=family)
    del entry['balancerTag']
    if group == 't8-youtube':
        entry['inboundTag'] = ['owner-xhttp']
    # Preserve the order of every original rule including user and network exclusions.
    rt['rules'][i:i] = rules + [entry]


def decision(mode, previous, route, samples, now):
    if mode not in MODES:
        raise ValueError('Неизвестный режим.')
    state = dict(route=route, mode=mode)
    for k in FAMILIES:
        if mode != 'auto':
            state[k] = dict(on=mode in (k,'both'))
            continue
        old = previous.get(k,{}) if previous.get('route') == route and previous.get('mode') == mode else {}
        item = state[k] = dict(old, on=old.get('on',False))
        name, raw = samples.get('name',{}), samples.get(k,{})
        if not (route and all(0 <= now-x.get('at',0) < 300 for x in (name,raw))
                and name.get('result') in ('ru','ok') and raw.get('result') in ('ru','ok','bad')):
            item['waiting'] = True
            continue
        item['waiting'] = False
        if raw['at']+1 < item.get('seen',0):
            continue
        if raw['result'] == 'bad' or (name['result'] == 'ru' and raw['result'] != 'ru'):
            item.update(on=True, good=0, seen=raw['at'], until=raw['at']+900)
        elif raw['at'] > item.get('seen',0)+1:
            item.update(good=min(2,item.get('good',0)+1), seen=raw['at'])
            if item['good'] == 2 and now >= item.get('until',0):
                item['on'] = False
    return state


def sample(result, reason, stamp):
    if result in ('ru','RU'):
        value = 'ru'
    elif result in ('ok','other') or (len(result)==2 and result.isupper()):
        value = 'ok'
    elif reason in ('login_required','redirect','http_403','timeout','comments_403','comments_failed','comments_login_required'):
        value = 'bad'
    else:
        value = 'unknown'
    return dict(result=value,at=stamp)


def check_sample(r):
    code = r.get('http_code')
    reason = 'http_403' if code == 403 else 'limit' if code == 429 else r.get('reason')
    return sample((r.get('region') or 'ok') if r.get('ok') else '', reason, r.get('checked_at',0))


def merge_client(data, probes, report, now):
    """Use a fresh direct profile result if a separate observer timed out."""
    merged = dict(data)
    for k,item in report.get('samples',{}).items():
        if k not in ('name',*FAMILIES) or k in report.get('repaired',[]):
            continue
        if not 0 <= now-item['at'] < 300:
            continue
        raw = probes.get(k,{})
        if raw.get('http_code')==429 and 0<=now-raw.get('checked_at',0)<300:
            continue
        if item.get('result')=='unknown' and item.get('reason')=='redirect':
            item = dict(item,result='bad')
        newer = item['at']>data.get(k,{}).get('at',0)
        timeout = (k=='name' and raw.get('reason') in ('page_timeout','timeout')
                   and not raw.get('http_code') and now-item['at']<180
                   and item.get('result') in ('ok','ru'))
        if newer or timeout:
            merged[k] = item
    return merged


def observations(key, group, active):
    if key == TEST_ID:
        route = {None:'de','t8-backup':'ru2','t8-backup-v4':'ru2-v4','t8-backup-v6':'ru2-v6'}[active]
        file = Path('/run/dkbox2-t8-status/current.json')
        row = read(file) if file.is_file() and not file.is_symlink() and file.stat().st_size<32768 else {}
        at = int(row.get('at',0))
        data = {'name':sample(row.get(route,''),'',at-row.get('age',{}).get(route,999))}
        for k,r in row.get('paths',{}).get(route,{}).items():
            data[k] = sample(r['result'],r.get('reason'),at-r.get('age',999))
        extra = read(ROOT/'client-check.json')
        if extra.get('route') == route and 0 <= time.time()-extra.get('at',0)<300:
            for k,probe in extra.get('samples',{}).items():
                if probe['at'] > data.get(k,{}).get('at',0):
                    data[k] = probe
        return route, data
    import warp_reserve_health as health
    d = read(health.STATE)
    g = d.get('groups',{}).get(group,{})
    port = str(g.get('selected_port'))
    route = (active or 'default') + '/' + port
    expected = g.get('route')
    if 'route' not in g and g.get('scope') in ('chain','youtube'):
        row = next((x for x in health.groups(read(health.CONFIG)) if x['tag']==group),None)
        if not row:
            return route, {}
        fallback = next((o for o in read(health.CONFIG)['outbounds'] if o.get('tag')==row['fallback']),{})
        dest = fallback.get('settings',{}).get('servers',[])
        row['fallback_key'] = (str(dest[0]['port']) if len(dest)==1 and dest[0].get('address')==LOOP
                               else 'route:'+row['fallback'])
        if port=='peer':
            port = row['fallback_key']
        routes = {str(row['port']):group+'-primary',row['fallback_key']:row['fallback']}
        routes.update({str(p):t for p,t in row.get('extras',{}).items()})
        expected = routes.get(port)
        if not expected and port=='19660':
            expected=health.entry_ipv6(health.with_video_default(read(health.CONFIG)))
        if not expected and port.isdigit():
            import warp_search, warp_region_pool
            if int(port) in warp_region_pool.live_ports():
                expected = warp_search.live_tag(int(port))
        if not expected:
            return route, {}
    if (not g.get('applied') or (expected != active and not (active is None and expected==group+'-primary')) or
            hashlib.sha256(health.CONFIG.read_bytes()).hexdigest() != d.get('version')):
        return route, {}
    probes = dict(d.get('video_paths',{}).get(port,{}), name=d.get('api_checks',{}).get('region:'+port,{}))
    data = {}
    for k,r in probes.items():
        if k in ('name',*FAMILIES):
            data[k] = check_sample(r)
    try:
        from warp_client_feedback import signal
        report = signal(group,d['version'],time.time())
        if report.get('active')==active:
            data = merge_client(data,probes,report,time.time())
    except (ImportError,OSError,ValueError,KeyError,TypeError,AttributeError):
        pass
    return route, data


def read(path):
    return json.loads(path.read_bytes()) if path.exists() else {}


def save(path, data):
    raw = json.dumps(data,sort_keys=True).encode()
    if path.exists() and raw == path.read_bytes():
        return
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(raw)
        if path.exists() and os.getuid()==0:
            s = path.stat()
            os.fchown(f.fileno(),s.st_uid,s.st_gid)
    os.replace(f.name,path)


def control(key, op, *args):
    endpoint = TEST_API if key == TEST_ID else '127.0.0.1:10095'
    return sp.check_output([XRAY,'api',op,'-s',endpoint,*args],stderr=sp.DEVNULL,timeout=5).decode()


def selected(key, tag):
    text = control(key,'bi',tag)
    parts = text.partition('Selecting Override:')[2].partition('- Selects:')[0].split()
    if not parts or parts[0]!='1' or len(parts)>2:
        raise ValueError('Не удалось проверить выход.')
    return parts[1] if len(parts)==2 else None


def switch(key, tag, target):
    control(key,'bo','-b',tag,target or '-r')
    if selected(key,tag) != target:
        raise ValueError('Изменение не подтвердилось.')


def apply(key, spec, old):
    p = prefix(key)
    group = spec['group']
    current = selected(key, group)
    route, probes = observations(key,group,current) if spec['mode']=='auto' else (current,{})
    state = decision(spec['mode'],old,route,probes,time.time())
    before = {k:selected(key,p+'-'+k) for k in FAMILIES}
    if selected(key, group) != current:
        raise ValueError('Выход сменился. Повторите проверку.')
    changed = []
    try:
        for k in FAMILIES:
            target = p+'-name' if state[k]['on'] else None
            if before[k] != target:
                changed.append(k)
                switch(key,p+'-'+k,target)
    except Exception:
        failed = False
        for k in reversed(changed):
            try:
                switch(key,p+'-'+k,before[k])
            except (OSError,ValueError,sp.SubprocessError):
                failed = True
        if failed:
            raise RuntimeError('Не удалось восстановить выбор адресов. Нужна проверка.')
        raise
    return state

def provision(cfg, key, group, mode):
    if not mapping(cfg,group):
        raise ValueError('Нет отдельного правила YouTube.')
    for port in range(23000,32000,2):
        if any(x.get('port') in (port,port+1) for x in cfg['inbounds']):
            continue
        try:
            with socket.socket() as a, socket.socket() as b:
                a.bind((LOOP,port))
                b.bind((LOOP,port+1))
        except OSError:
            continue
        return dict(group=group,mode=mode,seed=str(uuid.uuid4()),port=port)
    raise ValueError('Нет свободных портов.')


def signature(rules):
    return [(r.get('ruleTag',''),r.get('tag',r.get('outboundTag',''))) for r in rules]


def video_pin(path, before, after, *, unit=None):
    """Prepare a compare-and-swap only for an already approved, bound inventory."""
    import ingress_meter as meter
    if not os.path.lexists(path):
        return None
    def trusted():
        st = path.lstat()
        if path.is_symlink() or not path.is_file() or st.st_uid!=os.geteuid() or st.st_mode & 0o022:
            raise ValueError('Небезопасный файл учёта.')
        return path.read_bytes()
    raw = trusted()
    data = json.loads(raw)
    item = data[unit] if unit else data
    def fingerprint(cfg):
        return meter.digest(json.dumps(cfg,sort_keys=True))
    if item['config']!=fingerprint(before):
        raise ValueError('Сначала проверьте настройки учёта трафика.')
    def identity(cfg):
        meter.inventory(cfg)
        if unit:
            import ingress_aux
            ingress_aux.bind(unit,cfg,item['plan'])
        else:
            meter.bind(cfg,item['plan'])
        return {meter.digest(c['id']):(tag,c['email']) for tag,c in meter.clients(cfg)
                if meter.digest(c['id']) in item['plan']}
    if identity(before)!=identity(after):
        raise ValueError('Изменились привязки пользователей.')
    item['config'] = fingerprint(after)
    def commit():
        if trusted()!=raw:
            raise ValueError('Настройки учёта изменились во время проверки.')
        save(path,data)
    return commit


def repair_video_pin(path, cfg, specs, *, unit=None):
    """Reconstruct the exact pre-activation version and replay every addition."""
    before = deepcopy(cfg)
    for obj,field in [(before,'inbounds'),(before,'outbounds'),
                      (before['routing'],'balancers'),(before['routing'],'rules')]:
        obj[field]=[r for r in obj[field] if not r.get('tag',r.get('ruleTag','')).startswith('dkvn-')]
    replay = deepcopy(before)
    for key,spec in specs.items():
        if (key==TEST_ID)==bool(unit):
            attach(replay,key,spec)
    if replay!=cfg or before==cfg:
        raise ValueError('Изменения выходят за пределы оптимизации YouTube.')
    return video_pin(path,before,cfg,unit=unit)


def activate(s, cfg, key, spec):
    """First use only. Validate on disk, add handlers then publish one table via HandlerService."""
    return activate_many(s,cfg,{key:spec})[key]


def activate_many(s, cfg, specs):
    """Compile and publish once, restoring the old table on any failed readback."""
    if not specs or TEST_ID in specs or len({v['group'] for v in specs.values()})!=len(specs):
        raise ValueError('Нужны разные обычные подключения.')
    new = deepcopy(cfg)
    for key,spec in specs.items():
        attach(new,key,spec)
    pin = video_pin(s.APPROVED,cfg,new)
    live = s.api('lsrules')['rules']
    if s.own(live) or signature(live)!=signature(cfg['routing']['rules']) or read(s.CONFIG)!=cfg:
        raise ValueError('Список правил изменился. Повторите после сверки.')
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        path = Path(folder)/'pending.json'
        save(path,new)
        sp.run([XRAY,'run','-test','-c',str(path)],check=True,capture_output=True,timeout=45,
               env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))
        added = []
        attempted = False
        try:
            for field, op, undo in [('outbounds','ado','rmo'),('inbounds','adi','rmi')]:
                for item in new[field][len(cfg[field]):]:
                    save(path,{field:[item]})
                    s.api(op,str(path))
                    added.append((undo,item['tag']))
            if read(s.CONFIG)!=cfg:
                raise ValueError('Изменения на ноде. Повторите позже.')
            attempted = True
            s.reload_rules(new['routing'],live,existing=cfg['routing'].get('balancers',[]))
            if signature(s.api('lsrules')['rules'])!=signature(new['routing']['rules']):
                raise ValueError('Не совпадает порядок правил.')
            states = {k:apply(k,v,{}) for k,v in specs.items()}
            if read(s.CONFIG)!=cfg or signature(s.api('lsrules')['rules'])!=signature(new['routing']['rules']):
                raise ValueError('Конфликт при сохранении правил YouTube.')
            original = s.CONFIG.read_bytes()
            if json.loads(original)!=cfg:
                raise ValueError('Конфликт настроек во время сохранения.')
            save(s.CONFIG,new)
            if pin:
                try:
                    if read(s.CONFIG)!=new:
                        raise ValueError('Изменения во время обновления учёта.')
                    pin()
                except Exception:
                    if read(s.CONFIG)==new:
                        from native_transaction import atomic
                        atomic(s.CONFIG,original,s.CONFIG.stat())
                    raise
            return states
        except Exception:
            if attempted:
                now = s.api('lsrules')['rules']
                if signature(now)==signature(new['routing']['rules']):
                    s.reload_rules(cfg['routing'],now)
                elif now!=live:
                    raise ValueError('Правила менялись одновременно. Нужна проверка.')
            for op,tag in reversed(added):
                s.api(op,tag)
            raise


def render(config, choices):
    for key, spec in choices.items():
        if key!=TEST_ID and mapping(config,spec['group']):
            attach(config,key,spec)
    return config

def units():
    directory = Path('/etc/systemd/system')
    script = '/opt/dkbox2/scripts/warp_names.py'
    name = 'dkbox2-video-names'
    units = {
        directory/(name+'.service'): f"""[Unit]
Description=DKBOX YouTube address selection
[Service]
Type=oneshot
UMask=0077
Nice=10
ExecStart=/usr/bin/python3 -B {script} tick
""",
        directory/(name+'.timer'): f"""[Timer]
OnBootSec=45s
OnUnitInactiveSec=25s
AccuracySec=3s
[Install]
WantedBy=timers.target
""",
        directory/'dkbox-xray.service.d/zzzzz-video-names.conf': f"""[Service]
LoadCredential=names.json:{ROOT}/choices.json
ExecStartPre=-/usr/bin/python3 -IB {script} render %d/names.json %t/dkbox-xray-pairs/config.json
"""}
    changed = False
    for path,text in units.items():
        if path.exists():
            if path.read_text()!=text:
                raise ValueError('Проверьте локальные изменения службы оптимизации.')
            continue
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        path.chmod(0o644)
        changed = True
    if changed:
        sp.run(['systemctl','daemon-reload'],check=True,timeout=30)
    sp.run(['systemctl','enable','--now',name+'.timer'],check=True,capture_output=True,timeout=30)


def catalog(cfg):
    import warp_priority as priority, warp_reserve as reserve
    info = priority.entry({'action':'video-list'})
    groups = {}
    for key in info['profiles']:
        candidates = [b for b in (priority.group(key),reserve.marker(key)) if mapping(cfg,b)]
        if candidates:
            groups[key] = min(candidates,key=lambda b:mapping(cfg,b)[0])
    if TEST.exists() and mapping(read(TEST),'t8-youtube'):
        info['profiles'][TEST_ID] = '☁ ТЕСТ 8 · отдельный вход'
        groups[TEST_ID] = 't8-youtube'
    return info,groups


def entry(request):
    import ingress_seats as seats
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    with (ROOT/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        return handle(request,seats)


def route_note(group, row, state, now):
    """Distinguish loopback-client evidence from the separate exit probes."""
    if not 0<=now-state.get('checked_at',0)<300:
        return []
    result=state.get('groups',{}).get(group,{})
    if not result.get('applied') or result.get('scope')!='chain':
        return []
    port=result.get('selected_port')
    if port=='peer':
        lines=['YouTube сейчас · через следующую ноду']
    elif isinstance(port,int):
        lines=['YouTube сейчас · WARP на входе' if result.get('status')!='regional'
               else 'YouTube сейчас · запасной WARP на входе']
    else:
        return []
    if not row.get('samples'):
        return lines
    if row.get('active')!=result.get('client_target') and 'client_target' in result:
        lines.append('Замер относится к предыдущему выходу')
    elif result.get('status')=='both_unhealthy':
        lines.append('⚠ Проверка выходов не прошла')
        lines.append('Ниже — отдельный замер через профиль')
    return lines


def last_checks(groups):
    """Previous observations, never a promise about the currently selected exit."""
    now = time.time()
    try:
        import warp_reserve_health as health
        info = read(ROOT/'client-paths.json')
        rows = (info.get('groups',{}) if info and
                info.get('version')==hashlib.sha256(health.CONFIG.read_bytes()).hexdigest() else {})
        try:
            state = read(health.STATE)
            if not info or state.get('version')!=info.get('version'):
                state = {}
        except (ValueError,OSError,AttributeError):
            state = {}
        result = {}
        for profile,tag in groups.items():
            row = read(ROOT/'client-check.json') if profile==TEST_ID else rows.get(tag,{})
            age = int(now-row.get('at',0))
            if not 0<=age<900:
                continue
            status = row.get('result')
            reason = {'login_twice':'Дважды запрошен вход в аккаунт','rate_limit':'YouTube ограничил проверки',
                      'unconfirmed':'Нет подтверждения от YouTube','closed':'Выход временно недоступен',
                      'unavailable':'Проверка не завершилась'}.get(status)
            samples = row.get('samples',{})
            labels = {'ru':'✓ RU','ok':'✓ вне RU или регион неизвестен','bad':'сбой'}
            text = [f'Последняя проверка · {age//60} мин назад' if age>=60 else 'Проверка менее минуты назад']
            if profile!=TEST_ID:
                text=route_note(tag,row,state,now)+text
                repaired=[title for k,title in zip(FAMILIES,('IPv4','IPv6')) if k in row.get('repaired',[])]
                if repaired:
                    text.append('Через имя сайта · '+', '.join(repaired))
            if reason:
                text.append(reason)
            elif samples:
                for k,title in [('name','Имя сайта'),('v4','IPv4'),('v6','IPv6')]:
                    probe=samples.get(k,{})
                    reasons={'login_required':'YouTube просит войти','redirect':'перенаправление',
                             'comments_failed':'комментарии недоступны','timeout':'нет ответа',
                             'http_403':'доступ запрещён (403)'}
                    region=probe.get('region')
                    label=labels.get(probe.get('result'),'нет данных')
                    if (probe.get('result')=='ok' and isinstance(region,str) and len(region)==2
                            and region.isascii() and region.isalpha() and region.isupper()):
                        label='✓ '+region
                    text.append(title+' · '+reasons.get(probe.get('reason'),label))
            else:
                continue
            result[profile]=text
        return result
    except (OSError,ValueError,TypeError,AttributeError,ImportError):
        return {}


def handle(request, seats):
    path = ROOT/'choices.json'
    stats = ROOT/'status.json'
    choices, states = read(path), read(stats)
    action = request['action']
    if action=='tick':
        states = {key:value for key,value in states.items() if key in choices}
        failures = []
        for key,spec in choices.items():
            try:
                states[key] = dict(apply(key,spec,states.get(key,{})),at=int(time.time()))
            except (OSError,ValueError,KeyError,sp.SubprocessError) as error:
                # Never include paths, raw command output or subscription identifiers.
                frame=error.__traceback__
                while frame.tb_next and frame.tb_next.tb_frame.f_globals is globals():
                    frame=frame.tb_next
                print('YouTube selection failed:',type(error).__name__,
                      frame.tb_frame.f_code.co_name,frame.tb_lineno,
                      'errno',getattr(error,'errno',None),
                      'exit',getattr(error,'returncode',None),file=sys.stderr,flush=True)
                failures.append(key)
        save(stats,states)
        if failures:
            raise RuntimeError('Не обновлены настройки YouTube для %d подключений' % len(failures))
        return
    cfg = read(seats.CONFIG)
    info,groups = catalog(cfg)
    rev = hashlib.sha256(json.dumps([info['revision'],groups,choices],sort_keys=True).encode()).hexdigest()
    if action=='name-list' and set(request)=={'action'}:
        return dict(ok=True,node=info['node'],profiles=info['profiles'],revision=rev,
                    ready=list(groups),checks=last_checks(groups),modes={k:s['mode'] for k,s in choices.items()},
                    states={k:{f:v.get(f,{}) for f in FAMILIES} for k,v in states.items()
                            if 0<=time.time()-v.get('at',0)<100})
    if action!='name-set' or set(request)!={'action','profile','mode','revision'} or request['revision']!=rev:
        raise ValueError('Настройки изменились. Откройте подключение заново.')
    key,mode = request['profile'],request['mode']
    if key not in groups or mode not in MODES:
        raise ValueError('Сначала настройте выходы YouTube.')
    group = groups[key]
    if key==TEST_ID:
        cfg = read(TEST)
    new = key not in choices
    if new and mode=='off':
        return dict(ok=True)
    spec = provision(cfg,key,group,mode) if new else dict(choices[key],mode=mode)
    if spec['group']!=group:
        raise ValueError('Схема подключения изменилась. Нужна повторная проверка.')
    if key==TEST_ID and new:
        raise ValueError('На выделенном входе нужно подготовить обработку адресов.')
    if not path.exists():
        save(path,{})
    units()
    if new:
        state = activate(seats,cfg,key,spec)
    else:
        state = apply(key,spec,states.get(key,{}))
    choices[key] = spec
    save(path,choices)
    states[key] = dict(state,at=int(time.time()))
    save(stats,states)
    return dict(ok=True)


def menu(ui,node=None,profile=None):
    import chain_management as chain, relay_management as relays, route_menu
    from operator_console import waiting_call
    local = read(relays.ROLE)['node']
    if not node:
        names = [local,*relays.peers()] if read(relays.ROLE)['role']=='primary' else [local]
        node = route_menu.choose(ui,'Где начинается подключение?',{k:k.upper() for k in names})
    if not node:
        return
    def call(action,**fields):
        return waiting_call(lambda:chain.entry_call(node,dict(action=action,**fields)),
                            'YouTube · '+node.upper())
    while True:
        data = call('name-list')
        if data['node']!=node:
            raise ValueError('Неверная входная нода.')
        if profile is None:
            profiles = data['profiles']
            if TEST_ID in profiles:
                kind = route_menu.choose(ui,'⚡ Оптимизация YouTube',
                    {'normal':'Прямые подключения и каскады',TEST_ID:profiles[TEST_ID]})
                if not kind:
                    return
                if kind==TEST_ID:
                    profile = TEST_ID
            if not profile:
                profile = route_menu.profile_picker(ui,{k:v for k,v in profiles.items() if k!=TEST_ID},
                                                    'Для какого подключения?',False)
        if not profile:
            return
        if profile not in data['ready']:
            setup = route_menu.choose(ui,'Сначала выберите выход YouTube',
                                      {'back':'Назад','setup':'🛟 Настроить выход и резервы'})
            if setup=='setup':
                import warp_priority
                warp_priority.menu(ui,node,profile)
                if profile in call('name-list')['ready']:
                    continue
            return
        current = data['modes'].get(profile,'off')
        state = data['states'].get(profile,{})
        lines = [data['profiles'][profile], 'Сейчас · '+MODES[current]]
        for k in FAMILIES:
            item = state.get(k)
            label = 'проверяем' if not item and current!='off' else ('по имени сайта' if item and item['on'] else 'исходный IP')
            if item and item.get('waiting'):
                label += ' · ждём замер'
            lines.append('IP'+k+' → '+label)
        lines += data.get('checks',{}).get(profile,['Свежей проверки через профиль пока нет'])
        lines += ['YouTube · TCP/443 · резервы без изменений',
                  'AUTO заменяет проблемный IP именем сайта, если имя видно в TLS.']
        mode = ui.select_items('⚡ Оптимизация YouTube',[dict(id=k,label=('✓ ' if k==current else '')+v)
                             for k,v in MODES.items()]+[dict(id='refresh',label='🔄 Обновить')],
                             intro='\n'.join(lines))
        if not mode:
            return
        if mode=='refresh' or mode==current:
            continue
        if route_menu.choose(ui,'Применить только здесь? · '+MODES[mode],
                             {'cancel':'Назад','yes':'✓ Применить'})=='yes':
            call('name-set',profile=profile,revision=data['revision'],mode=mode)


if __name__=='__main__':
    if sys.argv[1:]==['tick']:
        entry(dict(action='tick'))
    elif len(sys.argv)==4 and sys.argv[1]=='render':
        target = Path(sys.argv[3])
        data = read(target)
        updated = render(deepcopy(data),read(Path(sys.argv[2])))
        if data!=updated:
            save(target,updated)
    else:
        raise SystemExit(2)
