"""Ordered HTTP-checked exits, scoped to a single Xray profile.

A group starts with only its private blackhole selected. The health monitor
overrides it only with destinations from the validated order in ruleTag.
"""
import copy
import hashlib
import ipaddress
import json
import re
import time
import uuid

import warp_priority as video

PREFIX = 'dkbox-fail-'
LOCAL = '@'
MODES = {'auto': 'WARP', 'web': 'WARP · предпочтительно RU', 'direct': 'Без WARP'}
LIMIT = 8


def digest(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(raw).hexdigest()[:20]


def prefix(profile):
    return PREFIX + digest(video.warp_profiles.identifier(profile)) + '-'


def group(profile, match):
    return prefix(profile) + digest({k: sorted(v) for k, v in match.items()})


def split(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:@|' + video.NODE + r')\.(?:web|auto|direct)', value):
        raise ValueError('Неизвестный выход резерва')
    return value.split('.')


def order(sequence):
    if not isinstance(sequence, list) or not 1 <= len(sequence) <= LIMIT:
        raise ValueError('Выберите от одного до восьми выходов')
    for key in sequence:
        split(key)
    if len(set(sequence)) != len(sequence):
        raise ValueError('Этот выход уже выбран')
    return sequence


def channel(key):
    node, mode = split(key)
    return 'dkbox-domain-' + mode + '-' + node


def remote_keys(config):
    from route_diagnostic import peers
    nodes = peers()
    found = set()
    for out in config['outbounds']:
        m = re.fullmatch(r'dkbox-domain-(web|auto|direct)-(' + video.NODE + ')', out['tag'])
        if not m:
            continue
        key = m[2] + '.' + m[1]
        if out.get('protocol') != 'vless' or key in found:
            raise ValueError('Конфликт межсерверных выходов')
        dest, = out['settings']['vnext']
        if nodes.get(ipaddress.ip_address(dest['address'])) != m[2]:
            raise ValueError('Проверьте адрес межсерверного выхода')
        found.add(key)
    return found


def parts(tag, sequence):
    import warp_slot_model
    closed = tag + '-closed'
    out = [dict(tag=closed, protocol='blackhole')]
    if any(key in ('@.auto', '@.web') for key in sequence):
        for family in ('ipv4-only', 'ipv6-only'):
            out.append(dict(warp_slot_model.outbound(family), tag=tag + '-' + family))
    return dict(tag=tag, selector=[closed], strategy=dict(type='random')), out


def host_name(host):
    if not host:
        return ''
    from route_policy import addresses
    if (not isinstance(host, str) or host.startswith('full:') or
            not re.fullmatch(r'[a-z0-9.-]{3,253}', host) or
            not re.search(r'\.[a-z][a-z0-9-]+$', host) or
            host.endswith(('.internal', '.local', '.localhost', '.arpa', '.lan', '.onion')) or
            addresses([host], []) != {'domain': ['domain:' + host]}):
        raise ValueError('Для HTTPS укажите только публичное имя сайта')
    return host


def read(config):
    route = config['routing']
    result = {}
    for row in route['rules']:
        tag = row.get('balancerTag', '')
        if not tag.startswith(PREFIX):
            continue
        match = {k: row[k] for k in ('domain', 'ip') if k in row}
        if (not re.fullmatch(PREFIX + '[0-9a-f]{20}-[0-9a-f]{20}', tag)
                or tag in result or len(match) > 1 or not row.get('user')
                or row.get('network') != 'tcp,udp' or row.get('type') != 'field'
                or set(row) != {'type', 'ruleTag', 'user', 'network', 'balancerTag', *match}
                or not tag.endswith('-' + digest({k: sorted(v) for k, v in match.items()}))):
            raise ValueError('Состав правила резервирования изменён вне меню')
        marker, paths, host = row['ruleTag'].split(':')
        seq = order(paths.split(','))
        bal, owned = parts(tag, seq)
        if (marker != tag or [b for b in route['balancers'] if b['tag'] == tag] != [bal]
                or [o for o in config['outbounds'] if o['tag'].startswith(tag)] != owned
                or any(r.get('outboundTag', '').startswith(tag) for r in route['rules'])):
            raise ValueError('Проверьте принадлежность выходов группе')
        result[tag] = dict(tag=tag, match=match, order=seq, host=host_name(host))
    return result


def selection(values, zones):
    from route_policy import addresses
    if values == []:
        return {}
    match = addresses(values, zones)
    if any(v in ('geosite:youtube', 'domain:youtube.com', 'domain:googlevideo.com')
           for v in match.get('domain', [])):
        raise ValueError('Для YouTube используйте отдельное резервирование с проверкой плеера')
    return match


def check_host(host, match, zones):
    from route_policy import addresses, relation
    from route_geo import Contents
    if not host:
        return
    host_name(host)
    test = addresses(['full:' + host], zones)
    if not match.get('domain') or not relation(match, test, Contents())[0]:
        raise ValueError('Имя проверки должно входить в выбранные домены или категорию')


def build(config, node, profile, spec):
    import warp_reserve_health as health
    editor = video.routing()
    tag = spec['tag']
    policies = read(config)
    original = policies.get(tag)
    action = spec['action']
    if (set(spec) != {'tag', 'action', 'order', 'values', 'host'} or
            action not in ('add', 'edit', 'remove') or
            (action == 'add') != (original is None) or not tag.startswith(prefix(profile))):
        raise ValueError('Откройте настройки резерва заново')
    names = editor.profiles(config, prepare=True)
    if profile not in names:
        raise ValueError('Нет однозначной привязки к профилю')
    result = copy.deepcopy(config)
    route = result['routing']
    if original:
        old, = [r for r in route['rules'] if r.get('balancerTag') == tag]
        if set(old['user']) != set(names[profile][1]):
            raise ValueError('Проверьте назначение профиля пользователям')
        bal, owned = parts(tag, original['order'])
        route['rules'].remove(old)
        route['balancers'].remove(bal)
        result['outbounds'] = [o for o in result['outbounds'] if o not in owned]
        if action == 'remove':
            if spec['order'] or spec['values'] or spec['host']:
                raise ValueError('Лишние параметры удаления')
            if not route['balancers']:
                route.pop('balancers')
            return result
    seq = order(spec['order'])
    match = selection(spec['values'], node['own_zones'])
    if tag != group(profile, match):
        raise ValueError('Изменились адреса правила')
    check_host(spec['host'], match, node['own_zones'])
    health.api(result)
    editor.tx.run(['systemctl','is-active','--quiet','dkbox2-warp-reserve-health.timer'])
    if any(k in ('@.auto', '@.web') for k in seq) and not editor.region_ready(result):
        raise ValueError('На входе нужны оба режима WARP и монитор')
    if '@.direct' in seq and [o['protocol'] for o in result['outbounds'] if o['tag']=='direct'] != ['freedom']:
        raise ValueError('Нет подтверждённого прямого выхода')
    if {k for k in seq if split(k)[0] != LOCAL} - remote_keys(result):
        raise ValueError('Сначала подготовьте межсерверные каналы')
    if (any(o['tag'].startswith(tag) for o in result['outbounds']) or
            any(b['tag'] == tag or any(tag.startswith(s) or s.startswith(tag) for s in b['selector'])
                for b in route.get('balancers', []))):
        raise ValueError('Имя выхода занято другой группой')
    ident = 'scope-' + digest(tag)
    result = editor.candidate(result, 'add', ident, spec['values'], 'direct', node['own_zones'],
                              profile=profile, reserve_all=not match)
    route = result['routing']
    row, = [r for r in route['rules'] if r.get('ruleTag') == editor.PREFIX + ident]
    for lower in route['rules'][route['rules'].index(row)+1:]:
        if lower.get('user') and set(lower['user']).isdisjoint(row['user']):
            continue
        if lower.get('outboundTag') == 'block' and any(lower.get(k) for k in
                ('domain','ip','port','protocol','source','user','inboundTag')):
            raise ValueError('Ниже правила есть ограничение. Проверьте порядок блокировок')
    row.pop('outboundTag')
    row.update(network='tcp,udp', ruleTag=tag + ':' + ','.join(seq) + ':' + spec['host'], balancerTag=tag)
    bal, owned = parts(tag, seq)
    route.setdefault('balancers', []).append(bal)
    result['outbounds'].extend(owned)
    if len(probe_keys(read(result))) > 32:
        raise ValueError('На ноде уже заняты 32 разных проверки. Объедините сайты или используйте общую проверку выхода.')
    return result


def make(profile, values, seq, host='', old=None):
    if old and not seq:
        return dict(action='remove', tag=old['tag'], values=[], order=[], host='')
    return dict(action='edit' if old else 'add', tag=group(profile, selection(values, [])),
                values=values, order=order(seq), host=host)


def entry(request):
    import native_transaction as tx
    import warp_reserve_health as health
    from node_config import load_node
    raw = health.CONFIG.read_bytes()
    config = json.loads(raw)
    node = load_node(required=True)
    revision = tx.digest(raw)
    action, profile = request['action'], request['profile']
    names = video.routing().profiles(config, prepare=True)
    if profile not in names:
        raise ValueError('Профиль недоступен для резервирования')
    existing = remote_keys(config)
    if action == 'reserve-list' and set(request) == {'action', 'profile'}:
        try:
            state = json.loads(health.STATE.read_bytes())
            if state['version'] != revision or not 0 <= time.time()-state['checked_at'] < 240:
                state = {}
        except (OSError, ValueError, KeyError):
            state = {}
        items = []
        for tag, item in read(config).items():
            if tag.startswith(prefix(profile)):
                current = state.get('groups', {}).get(tag, {})
                attach_status(item, current)
                items.append(item)
        return dict(ok=True, node=node['node'], revision=revision, channels=sorted(existing),
                    profile=profile, title=names[profile][0], items=items)
    if (action not in ('reserve-plan', 'reserve-apply') or set(request) !=
            {'action', 'profile', 'spec', 'revision', 'offers'} or request['revision'] != revision):
        raise ValueError('Настройки изменились. Откройте резерв заново')
    spec = request['spec']
    seq = order(spec['order']) if spec['action'] != 'remove' else []
    if any(split(k)[0] == node['node'] for k in seq):
        raise ValueError('Возврат на входную ноду запрещён')
    if set(request['offers']) != {k for k in seq if split(k)[0] != LOCAL} - existing:
        raise ValueError('Состав каналов изменился')
    editor = video.routing()
    for key, data in request['offers'].items():
        peer, mode = split(key)
        if data['mode'] != mode:
            raise ValueError('Неверный тип выхода')
        config, _ = editor.domain_candidate(config, peer, data['offer']['operation'], data['offer'], mode)
    result = build(config, node, profile, spec)
    editor.validate_config(result)
    if action == 'reserve-apply' and not tx.apply('xray', result, revision)['verified']:
        raise RuntimeError('Вход не подтвердил изменение')
    return dict(ok=True, changed=result != json.loads(raw))


def coordinate(info, spec, confirm, *, write_guard=None):
    import chain_management as chain
    from node_config import load_node
    from relay_management import peers
    from operator_console import waiting_call
    from contextlib import nullcontext
    name = info['node']
    members = set(peers()) | {load_node(required=True)['node']}
    keys = [k for k in spec['order'] if split(k)[0] != LOCAL]
    if name not in members or any(split(k)[0] not in members-{name} for k in keys):
        raise ValueError('Проверьте состав нод')
    todo = [k for k in keys if k not in info['channels']]
    new = [split(k)[0] for k in todo]
    if len(set(new)) != len(new):
        raise ValueError('Два новых канала на одной выходной ноде добавляйте по очереди')
    tokens = {k: uuid.uuid4().hex for k in todo}

    def call(key, action, **kw):
        return chain.relay_call(split(key)[0], dict(action=action, operation=tokens[key], **kw))

    def offer(key, action, **kw):
        peer, mode = split(key)
        data = call(key, action, entry=name, mode=mode, **kw)
        if (data.get('mode') != mode or data['offer']['operation'] != tokens[key]
                or data['offer']['exit'] != peer):
            raise ValueError('Выход '+peer.upper()+' не подтвердил выбранный режим')
        return data

    def send(action, offers):
        return chain.entry_call(name, dict(action=action,
            profile=info['profile'], spec=spec, revision=info['revision'], offers=offers))

    plans = {k: waiting_call(lambda: offer(k, 'domain-plan'), 'Проверяю выход · '+split(k)[0].upper())
             for k in todo}
    if not waiting_call(lambda: send('reserve-plan', plans), 'Проверяю правила · '+name.upper())['changed']:
        return 'unchanged'
    if not confirm(new):
        return 'cancelled'
    with (write_guard() if write_guard else nullcontext()):
        return waiting_call(lambda: video.publish(name, info, todo, plans, offer, call, send, kind='reserve'),
                            'Подключаю резервные выходы')

# A shared observation is keyed by the actual path and optional HTTPS host.
# Profiles do not share their active/pending state or their Xray override.
def paths(item):
    for key in item['order']:
        peer, mode = split(key)
        if peer != LOCAL:
            yield key, channel(key), channel(key)
        elif mode == 'direct':
            yield key, 'direct', 'direct'
        else:
            for family in ('ipv4-only', 'ipv6-only'):
                yield key, family, item['tag'] + '-' + family


def probe_keys(policies):
    return {(via, item['host']) for item in policies.values() for _, via, _ in paths(item)}


def https(port, via, host):
    """No credentials, redirects, custom ports, paths, query strings or client headers."""
    import subprocess
    base = ['curl', '-q', '--silent', '--noproxy', '', '--proxy', 'socks5h://127.0.0.1:'+str(port),
            '--connect-timeout', '3', '--max-time', '5', '--proto', '=https']
    def fetch(args):
        p = subprocess.run(base + args, capture_output=True, timeout=6)
        return p.stdout if not p.returncode else b''
    trace = fetch(['--max-filesize','4096','https://www.cloudflare.com/cdn-cgi/trace'])
    warp = via != 'direct' and not via.startswith('dkbox-domain-direct-')
    expected = (b'warp=on', b'warp=plus') if warp else (b'warp=off',)
    if not any(line in expected for line in trace.splitlines()):
        return dict(ok=False, reason='exit')
    if not host:
        return dict(ok=True, reason='exit')
    # Resolve once, reject private or ambiguous targets and pin the public IP.
    # No untrusted response data enters state or the management console.
    name = host_name(host)
    p = subprocess.run(['getent','ahosts',name], capture_output=True, timeout=3)
    ips = list(dict.fromkeys(ipaddress.ip_address(line.split()[0].decode())
                             for line in p.stdout.splitlines() if line.strip()))
    if p.returncode or not ips or not all(i.is_global and not i.is_multicast for i in ips):
        return dict(ok=False, reason='dns')
    target = str(ips[0]) if ips[0].version == 4 else '['+str(ips[0])+']'
    raw = fetch(['--head','--output','/dev/null','--write-out','%{http_code}',
                 '--connect-to',name+':443:'+target+':443','https://'+name+'/'])
    code = int(raw) if raw.isdigit() else 0
    return dict(ok=200 <= code < 400 or code in (401,405), http=code, reason='https')


def probe(config, via, host):
    import subprocess
    import warp_reserve_health as health
    from warp_slot_model import PORTS
    try:
        if via in ('ipv4-only', 'ipv6-only'):
            sample = https(PORTS[via], via, host)
        else:
            sample = health.route_probe(config, via, probe=lambda port: https(port, via, host))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sample = dict(ok=False, reason='timeout')
    return dict(sample, checked_at=time.time())


def choose(item, previous, checks, now, hints):
    """Fail closed on a cold start or total loss, return on two distinct good samples."""
    ready = {}
    from warp_slot_model import PORTS
    for key, via, target in paths(item):
        sample = checks.get((via, item['host']), {})
        if not sample.get('ok') or not 0 <= now-sample.get('checked_at',0) < 210:
            continue
        preferred = False
        if key == '@.web':
            hint = hints.get('region:'+str(PORTS[via]), {})
            preferred = hint.get('region') == 'RU' and 0 <= now-hint.get('checked_at',0) < 240
        ready[target] = (key, sample['checked_at'], preferred)
    value = dict(status='unavailable', active=None, forced=True, ready=len(set(r[0] for r in ready.values())))
    if not ready:
        return value, item['tag']+'-closed'
    active = previous.get('route') if previous.get('applied') else None
    def rank(target):
        key, _, ru = ready[target]
        return item['order'].index(key), not ru, target.endswith('-ipv6-only')
    best = min(ready, key=rank)
    if active in ready and active != best:
        stamp = ready[best][1]
        if (previous.get('pending') != best or stamp <= previous.get('pending_at', 0)
                or stamp-previous.get('pending_at', 0) >= 210):
            value.update(pending=best, pending_at=stamp)
            best = active
    key = ready[best][0]
    value.update(route=best, active=key, status='primary' if key == item['order'][0] else 'reserve')
    return value, best


def monitor(config, raw, state, old):
    from concurrent.futures import ThreadPoolExecutor
    import subprocess
    import warp_reserve_health as health
    policies = read(config)
    endpoint = health.api(config)
    cache = old.get('route_checks', {})
    now = time.time()
    keys = sorted(probe_keys(policies))
    values = {k:cache.get(digest(k), {}) for k in keys}
    # Rotate overdue checks, sharing identical probes across profiles.
    due = sorted((k for k in keys if not 0 <= now-values[k].get('checked_at',0) < 30),
                 key=lambda k:values[k].get('checked_at',0))[:8]
    if due:
        with ThreadPoolExecutor(max_workers=3) as pool:
            values.update(zip(due, pool.map(lambda k:probe(config, *k), due)))
    state['route_checks'] = {digest(k):v for k,v in values.items()}
    for tag, item in policies.items():
        prev = old.get('groups', {}).get(tag, {})
        value, dest = choose(item, prev, values, time.time(), state['api_checks'])
        if health.CONFIG.read_bytes() != raw:
            raise ValueError('Конфигурация изменилась во время проверки')
        try:
            p = subprocess.run([health.XRAY,'api','bo','--server='+endpoint,'-b',tag,dest],
                               capture_output=True,timeout=4)
            value['applied'] = p.returncode == 0
        except (OSError, subprocess.SubprocessError):
            value['applied'] = False
        state['groups'][tag] = value
        if any(value.get(k) != prev.get(k) for k in ('active','applied','status')):
            state['transitions'].append(dict(at=time.time(),group=tag,status=value['status'],
                                             active=value.get('active'),applied=value['applied']))
            state['transitions'] = state['transitions'][-96:]

def attach_status(item, current):
    if not current.get('applied'):
        return
    if current.get('status') == 'unavailable':
        item.update(status='unavailable', ready=0)
        return
    for key, via, target in paths(item):
        if current.get('active') != key or current.get('route') != target:
            continue
        item.update(active=key, status='primary' if key == item['order'][0] else 'reserve',
                    ready=current.get('ready'), pending=bool(current.get('pending')))
        if via in ('ipv4-only', 'ipv6-only'):
            item['family'] = 'IPv4' if via == 'ipv4-only' else 'IPv6'
        return


def label(key, entry):
    peer, mode = split(key)
    return (entry if peer == LOCAL else peer).upper() + ' · ' + MODES[mode]


def describe(match):
    if not match:
        return 'Весь разрешённый трафик'
    values = next(iter(match.values()))
    first = values[0]
    for prefix_text, title in [('domain:', 'Домен и поддомены · '), ('full:', 'Только '),
                               ('geosite:', 'Сервис · '), ('geoip:', 'Сети · ')]:
        if first.startswith(prefix_text):
            first = title + first[len(prefix_text):]
            break
    return first + (' и ещё '+str(len(values)-1) if len(values)>1 else '')


def selected(item, name):
    key = item.get('active')
    if key in item['order']:
        n = item['order'].index(key)
        role = 'Резерв '+str(n) if n else 'Основной'
        family = ' · '+item['family'] if item.get('family') in ('IPv4','IPv6') else ''
        return role+' · '+label(key, name)+family
    if item.get('status') == 'unavailable':
        return 'Нет выхода · трафик по правилу остановлен'
    return 'Нет свежего подтверждения от Xray'


def details(info, item):
    name = info['node']
    lines = [info['title'], describe(item['match']), 'По последней проверке',
             selected(item, name)]
    if item.get('pending'):
        lines.append('Для возврата нужна ещё одна успешная проверка.')
    if item.get('ready') is not None:
        lines.append(f"Доступно выходов · {item['ready']} из {len(item['order'])}")
    lines.append('Проверяем интернет'+(' и HTTPS · '+item['host'] if item['host'] else ''))
    for i, key in enumerate(item['order']):
        lines.append(('Основной' if not i else 'Резерв '+str(i))+' · '+label(key, name))
    if len(item['order']) == 1:
        lines.append('Резерв не задан.')
    else:
        lines.append('При отказе выбираем первый доступный сверху. Возврат после двух отдельных успешных проверок.')
    lines.append('Если выхода нет, трафик по этому правилу остановится.')
    return '\n'.join(lines)


def pick_item(ui, title, labels, intro=None):
    return ui.select_items(title, [dict(id=k,label=v) for k,v in labels.items()], intro=intro)


def probe_choice(ui, match):
    choices = {'exit': 'Проверять только выход в интернет'}
    values = match.get('domain', [])
    if values:
        first = values[0].partition(':')[2]
        choices = {'site': 'Проверять выход и сайт по HTTPS', **choices}
    selected = pick_item(ui, 'Что проверять на каждом выходе?', choices,
                      intro='Для IP и всего трафика проверяем доступность интернета. '
                            'Для WARP дополнительно проверяем, что туннель работает.')
    if selected != 'site':
        return '' if selected == 'exit' else None
    default = '' if values[0].startswith('geosite:') else first
    ui.print('Один HTTPS-сайт из правила. Ошибка проверки переключит всё это правило. '
             'Для сайта с авторизацией или защитой от роботов лучше проверять только выход.')
    host = ui.prompt('Имя сайта'+(' · Enter — '+default if default else '')+' · 0 назад: ').strip().lower()
    if host == '0':
        return None
    host = host or default
    if not host:
        raise ValueError('Укажите имя сайта для проверки')
    check_host(host, match, [])
    return host


def role_for(ui):
    # Earlier management consoles expose the same authenticated role on disk.
    if hasattr(ui, 'routing_role'):
        return ui.routing_role()
    import relay_management
    return json.loads(relay_management.ROLE.read_bytes())


def edit(ui, info, values, old=None):
    import relay_management
    from cluster_fence import access
    name = info['node']
    match = old['match'] if old else selection(values, [])
    seq = old['order'][:] if old else []
    host = old['host'] if old else ''
    if not old and match.get('domain'):
        host = probe_choice(ui, match)
        if host is None:
            return
    while True:
        lines = [info['title'], describe(match)]
        if len(next(iter(match.values()), [])) > 1:
            lines.extend(v.removeprefix('domain:') for v in match['domain' if 'domain' in match else 'ip'])
        lines.append('Проверка · '+('HTTPS · '+host if host else 'доступ в интернет'))
        if old:
            lines.append('До изменений · '+selected(old, name))
        lines.append('Новый порядок' if old else 'Порядок выходов')
        lines += [('Основной · ' if i == 0 else 'Резерв '+str(i)+' · ')+label(k, name)
                  for i,k in enumerate(seq)]
        lines += ['Используется один выход за раз. Возврат после двух успешных проверок.',
                  'Если все выходы недоступны, этот трафик остановится.']
        choices = {}
        if len(seq) < LIMIT:
            choices['add'] = '➕ Добавить резерв' if seq else '➕ Выбрать основной выход'
        if len(seq)>1:
            choices['first'] = '⬆ Поставить выход первым'
        if seq:
            choices['drop'] = '➖ Убрать выход из списка'
        if match.get('domain'):
            choices['probe'] = '🩺 Изменить проверку'
        if seq:
            choices['save'] = 'Проверить и применить'
        if old:
            choices['delete'] = 'Удалить правило резервирования'
        action = pick_item(ui, '🛟 Резервирование · '+name.upper(), choices, intro='\n'.join(lines))
        if not action:
            return
        if action == 'add':
            nodes = {LOCAL: name.upper()+' · входная нода'}
            from node_config import load_node
            for n in sorted(({load_node(required=True)['node']} | set(relay_management.peers()))-{name}):
                nodes[n] = n.upper()
            peer = pick_item(ui, 'Через какую ноду выходить?', nodes,
                          intro='Для другой ноды DKBOX проверит канал и предложит создать его, если нужно.')
            if not peer:
                continue
            modes = {k:v for k,v in MODES.items() if peer+'.'+k not in seq}
            if not modes:
                ui.print('Все варианты этой ноды уже выбраны.')
                ui.prompt('Enter — назад: ')
                continue
            mode = pick_item(ui, 'Выход · '+nodes[peer], modes, intro='Предпочтение RU действует внутри этой ноды. '
                          'Порядок нод важнее региона. Регион конкретного сайта может отличаться.')
            if mode:
                seq.append(peer+'.'+mode)
        elif action in ('first','drop'):
            key = pick_item(ui,'Какой выход?',{k:label(k,name) for k in seq})
            if key:
                seq.remove(key)
                if action == 'first':
                    seq.insert(0,key)
        elif action == 'probe':
            test = probe_choice(ui,match)
            if test is not None:
                host = test
        elif action in ('save','delete'):
            if action == 'delete':
                spec = make(info['profile'],[],[],old=old)
            else:
                if old and values is None:
                    from route_menu import previous_values
                    current = previous_values(ui, name if name != role_for(ui)['node'] else None, match)
                    if not current:
                        continue
                    values = current['domains']
                    if selection(values, []) != match:
                        raise ValueError('Для замены адресов создайте новое правило')
                spec = make(info['profile'],values,seq,host,old)
            def confirm(peers):
                ui.print(info['title']+' · '+describe(match))
                if action == 'delete':
                    ui.print('Убрать резервирование и вернуть прежние правила подключения.')
                else:
                    for i,k in enumerate(seq,1):
                        ui.print(str(i)+'. '+label(k,name))
                    ui.print('Проверка · '+(host or 'доступ в интернет'))
                ui.print('Изменение коснётся всех пользователей этого профиля. '
                         'Системные ограничения и отдельный маршрут YouTube сохранятся.')
                return ui.yes_no('Перезапустить Xray по очереди на '+', '.join(p.upper() for p in peers+[name])+
                                 '? Активные соединения прервутся.',default=False)
            result = coordinate(info,spec,confirm,write_guard=lambda:access(coordinator=True))
            ui.print({'cancelled':'Отменено.','unchanged':'Без изменений.',
                      'applied':'Готово. До первой успешной проверки новый маршрут закрыт.'
                      if action != 'delete' else 'Правило удалено.'}[result])
            ui.prompt('Enter — назад: ')
            return


def menu(ui, node, profile):
    import chain_management as chain
    from operator_console import waiting_call
    from route_menu import read_addresses
    role = role_for(ui)
    if role.get('role') != 'primary':
        if node and node != role['node']:
            raise ValueError('Откройте нужную ноду через общее меню')
        return video.open_remote(profile, universal=True)
    name = node or role['node']
    viewing = None
    while True:
        info = waiting_call(lambda:chain.entry_call(name,dict(action='reserve-list',profile=profile)),
                            'Проверяю резервы · '+name.upper())
        if info['node'] != name or info['profile'] != profile:
            raise ValueError('Профиль изменился. Откройте карточку заново')
        items = {x['tag']: x for x in info['items']}
        if viewing in items:
            action = pick_item(ui, '🛟 Резерв · '+name.upper(),
                               {'refresh':'🔄 Обновить сведения',
                                'edit':'⚙ Изменить или удалить правило'}, intro=details(info,items[viewing]))
            if action == 'refresh':
                continue
            choice, viewing = viewing, None
            if action != 'edit':
                continue
        else:
            viewing = None
            choices = {'new':'➕ Сайт, сервис, категория или IP'}
            if not any(not i['match'] for i in items.values()):
                choices['all'] = '➕ Весь разрешённый трафик'
            for tag,item in items.items():
                choices[tag] = describe(item['match'])+' → '+selected(item,name)
            choice = pick_item(ui,'🛟 Выходы и резервы · '+name.upper(), choices,
                               intro=info['title']+'\nОткройте правило, чтобы увидеть выход и порядок резервов. '
                                     'Отдельные правила важнее общего. Для YouTube есть собственная проверка.')
            if not choice:
                return
            if choice in items:
                viewing = choice
                continue
        try:
            if choice in items:
                item = items[choice]
                match = item['match']
                values = [v.removeprefix('domain:') for v in next(iter(match.values()), [])]
                if values and values[0].startswith(('geoip:', 'geosite:')):
                    values = None
                edit(ui,info,values,item)
            elif choice == 'all':
                edit(ui,info,[])
            elif choice == 'new':
                values = read_addresses(ui, name if name != role['node'] else None)
                if values:
                    edit(ui,info,values)
        except (ValueError,RuntimeError) as exc:
            ui.print('⚠ '+str(exc))
            ui.prompt('Enter — назад: ')
