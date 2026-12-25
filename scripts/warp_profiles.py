"""Pure, identity-scoped WARP routing; never changes a listening socket or key."""
import copy
import hashlib
import re
import warp_slot_model as slots

PREFIX = 'dkbox-warp-profile-'
OUT = 'dkbox-warp-local'
MODES = {'off': 'Обычные правила', 'youtube': 'YouTube через WARP',
         'all': 'Весь разрешённый трафик через WARP'}
YOUTUBE = ['geosite:youtube', 'domain:youtube.com', 'domain:googlevideo.com', 'domain:ytimg.com']


def load_catalog(path):
    import subscription
    from connection_policy import load_catalog as local_catalog
    # AUTO needs the newly accepted route before the subscription can expose it.
    load=getattr(subscription, 'management_catalog', None) or getattr(subscription, 'load_catalog', local_catalog)
    catalog=dict(load(path))
    # Older exit nodes use local transport names. Keep the disk ID so
    # warp_labels.update reads the same file. Never expand subscription exports.
    import json
    pilot=catalog.get('pilot-client',{})
    known={item.get('uuid') for item in catalog.values()}
    for name in ('xhttp','xhttp-reality','mlkem','ws','grpc'):
        key=name+'-client'
        file=path/(key+'.json')
        if key in catalog or not file.is_file() or file.is_symlink():continue
        source=json.loads(file.read_bytes())
        if (not source.get('uuid') or source['uuid'] in known or not pilot.get('address')
                or source.get('address')!=pilot['address'] or source.get('managed_route')
                or source.get('cascade') or source.get('warp_test')
                or source.get('transport')!=('xhttp' if name=='mlkem' else name)
                or (source.get('encryption','none')!='none')!=(name=='mlkem')):
            continue
        catalog[key]=source
    return catalog


def direct(source):
    meta=source.get('managed_route') or {}
    return not (source.get('cascade') or source.get('warp_test') or meta.get('chain')
                or meta.get('relay') or meta.get('kind','direct')!='direct')


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch('[a-z0-9][a-z0-9-]{0,119}', value):
        raise ValueError('Некорректный идентификатор профиля')
    return value


def tag(profile):
    return PREFIX + hashlib.sha256(identifier(profile).encode()).hexdigest()[:24]


def identities(config, catalog, profile):
    identifier(profile)
    if profile not in catalog:
        raise ValueError('Профиль отсутствует в каталоге этой ноды')
    source = catalog[profile]
    if source.get('warp_test') and source.get('managed_route',{}).get('chain',{}).get('mode')!='server-forward':
        raise ValueError('Этот профиль обслуживается отдельным тестовым ядром')
    ident = source.get('uuid')
    if not ident or sum(p.get('uuid') == ident for p in catalog.values()) != 1:
        raise ValueError('Учётная запись общая для нескольких профилей')
    clients = [c for i in config.get('inbounds', []) if i.get('protocol') == 'vless'
               for c in i.get('settings', {}).get('clients', [])]
    matches = [c for c in clients if c.get('id') == ident]
    if len(matches) != 1:
        raise ValueError('Профиль не обслуживается основным Xray этой ноды')
    email = matches[0].get('email') or ('warp-profile-' + hashlib.sha256(profile.encode()).hexdigest()[:24] + '@dkbox')
    expected_count = 1 if matches[0].get('email') else 0
    if sum(c.get('email') == email for c in clients) != expected_count:
        raise ValueError('Профилю нужна отдельная метка учётной записи Xray')
    # Same deterministic convention as user_registry.candidate. Do not select
    # every client on the inbound: it is shared by many independent profiles.
    suffix = hashlib.sha256(profile.encode()).hexdigest()[:16]
    personal = re.compile('user-[a-f0-9]{24}-' + suffix + '@dkbox')
    emails = [email] + sorted(c['email'] for c in clients if personal.fullmatch(c.get('email', '')))
    if len(emails) != len(set(emails)):
        raise ValueError('Неоднозначные пользовательские метки')
    return emails


def outbound(family='node'):
    return slots.outbound(family)


def family(config, profile):
    rows=[r for r in config['routing']['rules'] if r.get('ruleTag')==tag(profile)]
    if len(rows)>1:raise ValueError('Дублирующее назначение WARP')
    return slots.family_from_tag(rows[0].get('outboundTag')) if rows else 'node'



def owned(config, profile, emails):
    rows = [r for r in config['routing']['rules'] if r.get('ruleTag') == tag(profile)]
    if not rows:
        return None
    expected = {'type': 'field', 'ruleTag': tag(profile), 'user': emails,
                'network': 'tcp,udp', 'outboundTag': outbound(family(config,profile))['tag']}
    # Registry updates can change email ordering. Every member must still
    # belong to this profile; do not silently erase externally modified rules.
    if len(rows) != 1:
        raise ValueError('Дублирующее назначение WARP')
    row = copy.deepcopy(rows[0]); users = row.pop('user', None)
    expected.pop('user')
    if not isinstance(users, list) or set(users) != set(emails) or len(users) != len(set(users)):
        raise ValueError('Назначение WARP изменено вне менеджера')
    if row == expected:
        return 'all'
    if row == dict(expected, domain=YOUTUBE):
        return 'youtube'
    raise ValueError('Правило WARP изменено вне менеджера')


def boundary(rules):
    """Keep the existing guard/direct prefix, precede policy choices only."""
    for i, r in enumerate(rules):
        # The renderer consumes a video6 lease before it evaluates the guard
        # prefix. Only an exact, fail-closed lease is metadata here.
        label = r.get('ruleTag') or ''
        if label.startswith('dkbox-video6-lease-'):
            from server_routing import VIDEO6_MARKER, video6_marker
            if r != video6_marker(label[len(VIDEO6_MARKER):]):
                raise ValueError('Изменена привязка YouTube IPv6')
            continue
        if r.get('user') or (r.get('domain') and set(r['domain']) <= set(YOUTUBE)):
            return i
        if not set(r) - {'type', 'ruleTag', 'network', 'outboundTag', 'balancerTag'}:
            return i
    return len(rules)


def candidate(config, catalog, profile, mode, selected_family='node'):
    if any(r.get('ruleTag')==tag(profile)+'-reserve' for r in config['routing']['rules']):
        raise ValueError('Сначала отключите резерв WARP в карточке каскада')
    slots.validate(selected_family)
    if mode not in MODES:
        raise ValueError('Неизвестный режим WARP')
    emails = identities(config, catalog, profile)
    owned(config, profile, emails)
    import warp_region
    config=warp_region.change(config,profile,'auto')
    old_out=outbound(family(config,profile))
    old_rows=[o for o in config['outbounds'] if o.get('tag')==old_out['tag']]
    if old_rows and old_rows!=[old_out]:raise ValueError('Выход WARP изменён вне менеджера')
    result = copy.deepcopy(config)
    if mode != 'off':
        for inbound in result.get('inbounds', []):
            for client in inbound.get('settings', {}).get('clients', []):
                if client.get('id') == catalog[profile]['uuid'] and not client.get('email'):
                    # Attach a routing label, preserving UUID, flow and keys.
                    client['email'] = emails[0]
    rules = result['routing']['rules']
    rules[:] = [r for r in rules if r.get('ruleTag') != tag(profile)]
    selected_out=outbound(selected_family)
    existing = [o for o in result['outbounds'] if o.get('tag') == selected_out['tag']]
    if existing and existing != [selected_out]:
        raise ValueError('Выход WARP изменён вне менеджера')
    if mode != 'off':
        pos = boundary(rules)
        # A guard below the policy boundary would be bypassed. Unknown layouts
        # require review, not optimistic insertion at the top of the file.
        for r in rules[pos:]:
            constrained = set(r) - {'type', 'ruleTag', 'network', 'outboundTag', 'balancerTag'}
            if set(r.get('user', [])) & set(emails) and not str(r.get('ruleTag', '')).startswith(PREFIX):
                target = next((o for o in result['outbounds'] if o.get('tag') == r.get('outboundTag')), {})
                if target.get('protocol') == 'blackhole' or (constrained - {'user'} and not (r.get('domain') and set(r['domain']) <= set(YOUTUBE))):
                    raise ValueError('У профиля есть дополнительные ограничения после границы маршрутизации')
            if not r.get('user') and constrained and not (r.get('domain') and set(r['domain']) <= set(YOUTUBE)):
                raise ValueError('Защитное или прямое правило после границы маршрутизации: нужна проверка порядка')
        row = {'type': 'field', 'ruleTag': tag(profile), 'user': emails,
               'network': 'tcp,udp', 'outboundTag': selected_out['tag']}
        if mode == 'youtube':
            row['domain'] = YOUTUBE.copy()
        rules.insert(pos, row)
        if not existing:
            result['outbounds'].append(selected_out)
    # Keep assigned routing labels and a now-unused fixed outbound: deleting
    # them could break accounting or foreign
    # balancer/proxySettings references. It does not carry traffic by itself.
    return result


def inventory(config, catalog):
    rows = []
    # Exit nodes can still run the original single-profile subscription service.
    # Their native management must not depend on the RU subscription renderer.
    from connection_codec import profile_title
    def label(source, key):
        if source.get('warp_test'):
            return source['warp_test']['label']
        return profile_title(source)
    for key, source in catalog.items():
        row = {'id': key, 'label': label(source, key), 'mode': None, 'available': False, 'direct': direct(source)}
        try:
            emails = identities(config, catalog, key)
            import warp_region
            row.update(region=warp_region.current(config,key), available=True, mode=owned(config, key, emails) or 'off', accounts=len(emails), family=family(config,key))
        except ValueError as error:
            row['reason'] = str(error)
        rows.append(row)
    return rows
