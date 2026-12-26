"""Pure server-forward stage compiler; no live migration or raw-config RPC.

Each downstream stage MUST have its own allocated relay credential. Unlike
dialerProxy nesting, the next destination is selected on the current server,
so domain policy is available at every hop. The coordinator must authenticate
offers, reserve leases, validate all candidates and activate exit-to-entry.
"""
import copy
import hashlib
import ipaddress
import json

import relay_model
import warp_profiles
import warp_slot_model


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def prepare(config, catalog, profile, operation, choice, next_offer=None,
            next_family='v4', local_offer=None, via_warp='off'):
    """Compile ONE stage, returning its candidate and private integrity receipt.

    Entry uses a unique catalog profile. Later stages use a dedicated lease,
    verified against the actual local inbound, never the shared owner account.
    This function is not permission to change a working chain's topology.
    """
    relay_model.operation(operation)
    warp_slot_model.link_mode(via_warp)
    if next_offer is None and via_warp!='off':raise ValueError('У последней ступени нет следующей ноды')
    if not isinstance(choice, dict) or set(choice) != {'traffic', 'family'}:
        raise ValueError('Выберите трафик и режим WARP этой ступени')
    warp_slot_model.validate(choice['family'])
    if choice['traffic'] not in warp_profiles.MODES:
        raise ValueError('Неизвестный выбор трафика')
    if next_family not in ('v4', 'v6'):
        raise ValueError('Выберите семейство межсерверного перехода')
    if local_offer is not None:
        relay_model.operation(local_offer['operation'])
        client = local_offer['client']
        if client.get('email') != 'relay-' + local_offer['operation'] + '@dkbox':
            raise ValueError('Требуется выделенный межсерверный доступ')
        matches = [(i['tag'], c) for i in config['inbounds']
                   for c in i.get('settings', {}).get('clients', [])
                   if c.get('id') == client['id'] or c.get('email') == client['email']]
        if matches != [(local_offer['inbound'], client)]:
            raise ValueError('Выделенный доступ изменён или отсутствует')
        profile = 'stage-' + operation
        catalog = {profile: {'uuid': client['id']}}
        if any(client['email'] in r.get('user', []) for r in config['routing']['rules']):
            raise ValueError('У выделенного доступа уже есть политика')
    emails = warp_profiles.identities(config, catalog, profile)
    marker = 'dkbox-warp-stage-' + operation
    result = copy.deepcopy(config)
    if any(r.get('ruleTag', '').startswith(marker) for r in result['routing']['rules']):
        raise ValueError('Ступень уже подготовлена')
    # First run the conservative guard/order validator. No destination rule
    # may be inserted ahead of the existing protection/direct prefix.
    # Also attach an absent owner email in off mode; the forward rule still
    # needs a real Xray account label. Validate guard order before insertion.
    result = warp_profiles.candidate(result, catalog, profile,
                                     choice['traffic'] if choice['traffic'] != 'off' else 'youtube', choice['family'])
    if choice['traffic'] == 'off':
        result = warp_profiles.candidate(result, catalog, profile, 'off', choice['family'])
        # The temporary YouTube rule above validates guard order and adds
        # an owner label. Its socket is not part of an ordinary stage.
        slot = warp_profiles.outbound(choice['family'])
        if slot not in config['outbounds']:
            result['outbounds'].remove(slot)
    rules = result['routing']['rules']
    route_rows = []
    for r in rules:
        if not set(r.get('user', [])) & set(emails):
            continue
        if r.get('ruleTag') == warp_profiles.tag(profile):
            r['ruleTag'] = marker + '-warp'
            continue
        if (set(r) - {'type', 'ruleTag', 'user', 'network', 'outboundTag', 'balancerTag'}
                or set(r['user']) != set(emails)
                or r.get('network', 'tcp,udp') != 'tcp,udp'):
            raise ValueError('Нужен отдельный однозначный маршрут ступени')
        route_rows.append(r)
    if len(route_rows) > 1:
        raise ValueError('Неоднозначный маршрут ступени')
    if next_offer is None:
        direct = [o for o in result['outbounds'] if o['tag'] == 'direct']
        if direct != [{'tag': 'direct', 'protocol': 'freedom'}]:
            # Accept a configured freedom only when it is truly local.
            if (len(direct) != 1 or direct[0].get('protocol') != 'freedom'
                    or direct[0].get('proxySettings')
                    or direct[0].get('streamSettings', {}).get('sockopt', {}).get('dialerProxy')):
                raise ValueError('Локальный прямой выход не подтверждён')
        destination = 'direct'
    else:
        relay_model.operation(next_offer['operation'])
        if next_offer['client'].get('email') != 'relay-' + next_offer['operation'] + '@dkbox':
            raise ValueError('Следующей ступени нужен выделенный доступ')
        if next_offer['profile']['uuid'] != next_offer['client']['id']:
            raise ValueError('Профиль следующей ступени не соответствует доступу')
        address = str(ipaddress.IPv4Address(next_offer['profile']['dial_ipv4'])) if next_family == 'v4' else str(ipaddress.IPv6Address(next_offer['ipv6']))
        destination = marker + '-next'
        if any(o['tag'] == destination for o in result['outbounds']):
            raise ValueError('Выход ступени уже существует')
        selectors = [s for b in result.get('routing', {}).get('balancers', []) for s in b.get('selector', [])]
        selectors += result.get('observatory', {}).get('subjectSelector', [])
        if any(destination.startswith(s) for s in selectors):
            raise ValueError('Чужая группа захватит выход ступени')
        outbound = relay_model.outbound(next_offer, address, destination)
        if outbound.get('proxySettings') or outbound.get('streamSettings', {}).get('sockopt', {}).get('dialerProxy'):
            raise ValueError('Вложенный туннель запрещён для серверной ступени')
        result['outbounds'].append(outbound)
        warp_slot_model.attach_link(result,outbound,via_warp)
    row = {'type': 'field', 'ruleTag': marker + '-next', 'user': emails,
           'network': 'tcp,udp', 'outboundTag': destination}
    for old in route_rows:
        rules.remove(old)
    pos = warp_profiles.boundary(rules)
    # The stage's WARP rule must precede its ordinary forward rule.
    own = next((i for i, r in enumerate(rules) if r.get('ruleTag') == marker + '-warp'), None)
    if own is not None:
        pos = max(pos, own + 1)
    rules.insert(pos, row)
    return result, {'version': 1, 'operation': operation, 'profile': profile,
                    'before': digest(config), 'after': digest(result),
                    'choice': dict(choice), 'via_warp':via_warp, 'required_slot': choice['family'] if choice['traffic'] != 'off' else None}


def restore(current, original, receipt):
    if receipt.get('version') != 1 or digest(current) != receipt['after'] or digest(original) != receipt['before']:
        raise ValueError('Конфигурация изменилась: автоматический откат запрещён')
    return copy.deepcopy(original)


def update_choice(config, operation, previous_choice, choice):
    """Edit an owned forward stage without rebuilding its next-hop transport.

    Choices come from the durable stage receipt, not untrusted rule discovery.
    Caller must compare the complete current revision before committing.
    """
    relay_model.operation(operation)
    import warp_region
    if warp_region.current(config,'stage-'+operation)!='auto' and previous_choice!=choice:
        raise ValueError('Сначала верните регион в режим по умолчанию')
    for value in (previous_choice, choice):
        if not isinstance(value, dict) or set(value) != {'traffic', 'family'} or value['traffic'] not in warp_profiles.MODES:
            raise ValueError('Некорректная политика ступени')
        warp_slot_model.validate(value['family'])
    marker = 'dkbox-warp-stage-' + operation
    rules = config['routing']['rules']
    forward = [r for r in rules if r.get('ruleTag') == marker + '-next']
    if len(forward) != 1 or set(forward[0]) != {'type', 'ruleTag', 'user', 'network', 'outboundTag'}:
        raise ValueError('Маршрут ступени отсутствует или изменён')
    route = forward[0]
    if route['type'] != 'field' or route['network'] != 'tcp,udp' or not route['user'] or len(set(route['user'])) != len(route['user']):
        raise ValueError('Неоднозначные пользователи ступени')
    expected = {'type':'field','ruleTag':marker+'-warp','user':route['user'],
                'network':'tcp,udp','outboundTag':warp_slot_model.outbound(previous_choice['family'])['tag']}
    if previous_choice['traffic'] == 'youtube':expected['domain']=warp_profiles.YOUTUBE.copy()
    existing = [r for r in rules if r.get('ruleTag') == marker + '-warp']
    if existing != ([] if previous_choice['traffic'] == 'off' else [expected]):
        raise ValueError('Политика ступени изменена вне управления')
    result=copy.deepcopy(config);rows=result['routing']['rules']
    rows[:]=[r for r in rows if r.get('ruleTag') != marker+'-warp']
    if choice['traffic'] != 'off':
        # Keep the existing forward position and refuse overlapping policy
        # or late protection instead of moving a rule ahead of those guards.
        pos=rows.index(route)
        for r in rows[warp_profiles.boundary(rows):pos]:
            if set(r.get('user',[])) & set(route['user']):
                raise ValueError('Перед ступенью есть пересекающаяся персональная политика')
        for r in rows[pos+1:]:
            if r.get('outboundTag') in ('block','direct') and (r.get('ip') or r.get('domain')):
                raise ValueError('Защита после ступени требует проверки порядка')
        out=warp_slot_model.outbound(choice['family'])
        present=[o for o in result['outbounds'] if o.get('tag')==out['tag']]
        if present and present != [out]:raise ValueError('Выход WARP изменён вне управления')
        if not present:result['outbounds'].append(out)
        row=dict(expected,outboundTag=out['tag']);row.pop('domain',None)
        if choice['traffic']=='youtube':row['domain']=warp_profiles.YOUTUBE.copy()
        rows.insert(pos,row)
    return result
