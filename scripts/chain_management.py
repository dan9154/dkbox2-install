"""Primary coordinator for chains with any registered entry and 1-7 exits.

Every downstream credential is leased separately. The entry is published last;
uncertain replies are reconciled by durable operation IDs before recovery.
"""
import json
from pathlib import Path
import subprocess
import time
import uuid

import chain_entry
import connection_policy as policy
import native_transaction as tx
import relay_exit
import relay_management as relays
import relay_model
from node_config import load_node

BASE = Path('/var/lib/dkbox2/chain-management')


def folder(token):
    return BASE / relay_model.operation(token)


def read(token):
    return json.loads((folder(token) / 'state.json').read_text())


def save(token, state):
    tx.atomic(folder(token) / 'state.json', json.dumps(state).encode())


def public(state):
    return {key: state[key] for key in ('operation', 'intent', 'name', 'nodes', 'state', 'deadline', 'assignment_state', 'assignment_count', 'chain_operation', 'profile') if key in state}


def pending():
    return [public(json.loads(p.read_text())) for p in BASE.glob('*/state.json')
            if json.loads(p.read_text())['state'] not in ('committed', 'rolled_back', 'removed')]


def records():
    return [public(json.loads(p.read_text())) for p in sorted(BASE.glob('*/state.json'))]


def _local(node):
    return node == load_node(required=True)['node']


def relay_call(node, request):
    if _local(node):
        return relay_exit.handle(request)
    return relays.call(node, request)


def entry_call(node, request):
    if request.get('action') in ('status','accept','recover') and request.get('operation') and (folder(request['operation'])/'state.json').exists():
        if read(request['operation'])['intent']=='adopt':request={**request,'action':'existing-'+request['action']}
    if _local(node):
        return chain_entry.handle(request)
    if node not in relays.peers():
        raise ValueError('Entry has no registered restricted channel')
    result = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8',
                             '-F', str(relays.SSH), 'dkbox2-' + node, 'chain-entry'],
                            input=json.dumps(request), text=True, capture_output=True, timeout=235 if request.get('action') in ('link-set','warp-probe') else 150)
    if result.returncode or len(result.stdout) > 65536:
        raise RuntimeError('Entry did not confirm the chain operation')
    data = json.loads(result.stdout)
    if data.get('ok') is not True:
        raise RuntimeError('Entry refused the chain operation')
    return data


def inventory(node=None):
    local = load_node(required=True)['node']
    nodes = sorted(set(relays.peers()) | {local})
    if node is not None and node not in nodes:
        raise ValueError('Node is not registered')
    result = {'primary': True, 'nodes': nodes, 'operations': records()}
    if node:
        result['node'] = entry_call(node, {'action': 'inventory'})
        if result['node']['node'] != node:
            raise ValueError('Entry identity mismatch')
        result['relay'] = relay_call(node, {'action': 'inventory'})
        if result['relay']['node'] != node:
            raise ValueError('Relay identity mismatch')
    return result


def validate_spec(spec):
    if not isinstance(spec, dict) or not {'name','entry','source','hops'}<=set(spec) or set(spec)-{'name','entry','source','hops','users','warp','warp_template','region'}:
        raise ValueError('Invalid chain selection')
    from chain_assignments import selection
    selection(spec.get('users',[]))
    name = policy.identifier(spec['name'])
    nodes = [policy.identifier(spec['entry'])]
    if not isinstance(spec['source'], str) or not spec['source']:
        raise ValueError('Choose an entry transport')
    hops = spec['hops']
    if not isinstance(hops, list) or not 1 <= len(hops) < 8:
        raise ValueError('Select 2 to 8 distinct nodes')
    for hop in hops:
        if not isinstance(hop, dict) or set(hop)-{'via_warp'} != {'node', 'source', 'family', 'ipv6'}:
            raise ValueError('Invalid chain hop')
        from warp_slot_model import link_mode
        link_mode(hop.get('via_warp','off'))
        if hop.get('via_warp','off')!='off' and 'warp' not in spec:
            raise ValueError('Межсерверный WARP требует серверных ступеней каскада')
        node = policy.identifier(hop['node'])
        if node in nodes:
            raise ValueError('A chain cannot revisit a node')
        nodes.append(node)
        if not isinstance(hop['source'], str) or not hop['source']:
            raise ValueError('Choose a transport for each hop')
        if hop['family'] not in ('v4', 'v6', 'auto') or (hop['family'] == 'v4' and hop['ipv6'] is not None):
            raise ValueError('Choose IPv4, IPv6 or AUTO')
        if hop['family'] == 'auto' and (len(hops) != 1 or 'warp' in spec):
            raise ValueError('AUTO этого конструктора доступен для двух нод без межсерверного WARP')
        if hop['family'] in ('v6','auto'):
            import ipaddress
            ipaddress.IPv6Address(hop['ipv6'])
    if 'warp' in spec:
        from warp_chain_model import choices
        choices(spec['warp'],nodes)
    if 'region' in spec:
        import warp_region
        value=warp_region.validate(spec['region'])
        mode=spec.get('warp',{}).get(nodes[-1],{}).get('traffic')
        if spec.get('warp_template',{}).get('number')==8 or mode not in ('youtube','all') or value.startswith('all-') and mode!='all':
            raise ValueError('Проверьте назначение WARP на выходе')
    if 'warp_template' in spec:
        if len(hops)!=1 or spec.get('users') or 'warp' not in spec:raise ValueError('Шаблон только для владельца')
        from warp_test_templates import match
        match(spec)
    return name, nodes


def create(spec, *, defer_warp=False):
    if defer_warp and 'warp_template' not in spec:
        raise ValueError('Отложенная публикация доступна только для шаблонов WARP')
    with relays.locked():
        if pending() or relays.pending():
            raise ValueError('Recover the pending cascade operation first')
        from native_core_update import ensure_idle
        ensure_idle()
        name, nodes = validate_spec(spec)
        if not set(nodes) <= set(inventory()['nodes']):
            raise ValueError('Register every selected node before creating a chain')
        entry = inventory(nodes[0])['node']
        if spec['source'] not in {source['id'] for source in entry['sources']}:
            raise ValueError('Entry transport unavailable')
        if not set(spec.get('users',[]))<={u['id'] for u in entry.get('users',[])}:raise ValueError('Пользователь отсутствует на входной ноде')
        details = []
        for hop in spec['hops']:
            info = inventory(hop['node'])['relay']
            if hop['source'] not in {source['id'] for source in info['sources']}:
                raise ValueError('Hop transport unavailable')
            if hop['family'] in ('v6', 'auto') and hop['ipv6'] not in info['ipv6']:
                raise ValueError('Hop IPv6 address unavailable')
            details.append(info)
        token = uuid.uuid4().hex
        leases = [uuid.uuid4().hex for _ in spec['hops']]
        BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        BASE.chmod(0o700)
        folder(token).mkdir(mode=0o700)
        state = {'operation': token, 'intent': 'create', 'name': name, 'nodes': nodes,
                 'spec': spec, 'leases': leases, 'state': 'preparing',
                 'deadline': time.time() + 480, 'created': time.time(),
                 'assignment_state':'pending' if spec.get('users') else 'not_requested',
                 'assignment_count':len(spec.get('users',[]))}
        if defer_warp:state['defer_warp']=True
        save(token, state)
        try:
            offers = []
            lease_deadlines = []
            for index, hop in enumerate(spec['hops']):
                node = hop['node']
                ipv6 = hop['ipv6'] if hop['family'] in ('v6', 'auto') else None
                relay_call(node, {'action': 'prepare', 'operation': leases[index],
                                  'entry': nodes[index], 'source': hop['source'], 'ipv6': ipv6})
                reply = relay_call(node, {'action': 'offer', 'operation': leases[index]})
                offer = reply['offer']
                if (offer['exit'] != node or offer['operation'] != leases[index] or
                        offer['profile']['dial_ipv4'] != details[index]['ipv4'] or
                        offer.get('ipv6') != ipv6):
                    raise ValueError('Hop offer differs from preview')
                if hop['family']=='v4' and len(details[index]['ipv6'])==1:
                    offer=dict(offer,ipv6=details[index]['ipv6'][0])
                offers.append({'offer': offer, 'family': hop['family'],**({'via_warp':hop['via_warp']} if 'via_warp' in hop else {})})
                lease_deadlines.append(reply['deadline'])
                if time.time() + 330 >= reply['deadline']:
                    raise ValueError('Hop lease has insufficient acceptance time')
            if time.time() + 330 >= min(lease_deadlines):
                raise ValueError('Earlier hop lease expires before entry acceptance')
            if 'warp' in spec:
                # Prepare downstream policies while the entry is unpublished.
                # A failed creation withdraws only these dedicated leases.
                for index in reversed(range(len(offers))):
                    following=offers[index+1] if index+1<len(offers) else None
                    relay_call(nodes[index+1],{'action':'configure','operation':leases[index],
                        'choice':spec['warp'][nodes[index+1]],
                        **({'region':spec['region']} if following is None and 'region' in spec else {}),
                        **({'youtube_region':'RU'} if spec.get('warp_template',{}).get('number')==8 else {}),
                        'next':following['offer'] if following else None,
                        'family':following['family'] if following else 'v4',
                        **({'via_warp':following['via_warp']} if following and 'via_warp' in following else {})})
            if time.time() + 330 >= min(lease_deadlines):
                raise ValueError('Подготовка WARP заняла срок аренды ступеней; создание отменено')
            result = entry_call(nodes[0], {'action': 'create', 'operation': token,
                                            'entry': nodes[0], 'name': name,
                                            'source': spec['source'], 'hops': offers,
                                            **({'defer_warp':True} if defer_warp else {}),
                                            **({'users':spec['users']} if spec.get('users') else {}),
                                            **{k:spec[k] for k in ('warp','warp_template') if k in spec}})
            if result['state'] != 'awaiting_acceptance' or time.time() + 30 >= result['deadline']:
                raise ValueError('Entry did not publish an accept-ready profile')
            state.update(state='awaiting_acceptance', deadline=result['deadline'])
            save(token, state)
        except BaseException:
            try:
                recover(token)
            except Exception:
                pass
            raise
        return {**public(state), 'external_test_required': True,
                'existing_users_unchanged': True}


def check_pending(token):
    """Use the same private staged profile as enrollment, without publishing it."""
    from cascade_batch import private
    state = read(token)
    if (state['state'] != 'awaiting_acceptance' or state['intent'] != 'create'
            or state['deadline'] <= time.time()):
        raise ValueError('Окно проверки каскада закрыто')
    nodes = state['nodes']
    spec = state['spec']
    traffic = [spec.get('warp', {}).get(n, {}).get('traffic','off') for n in nodes]
    warp = 'all' in traffic
    last = traffic.index('all') if warp else len(nodes)-1
    exit_node = nodes[last]
    internal = inventory(exit_node)['relay']['ipv4']
    def observe():
        row = entry_call(exit_node, dict(action='relay-observation',lease=state['leases'][last-1]))
        if row['internal'] != internal or len(row['counts']) != 2:
            raise ValueError('Не удалось сверить выходную ноду')
        return row
    before = observe() if last and private(internal) else None
    expected = before['address'] if before else internal
    request = dict(action='probe', operation=token, expected_ipv4=expected)
    video = warp or 'youtube' in traffic or bool(spec.get('warp_template'))
    if video:
        request.update(action='warp-probe', exit_warp=warp)
    result = entry_call(nodes[0], request)
    if not (result.get('ok') and result.get('tcp') and result.get('udp')):
        raise ValueError('Проверка TCP или UDP не прошла')
    if video:
        if not (result.get('exit_verified') and result.get('exit_warp') is warp
                and result.get('youtube_api',{}).get('ok')
                and [r.get('http') for r in result.get('checks',())] == [200,204,200]):
            raise ValueError('Не подтверждены выход или ответ YouTube')
    elif result.get('https') != 200 or result.get('exit_ipv4') != expected:
        raise ValueError('Не подтверждены HTTPS или адрес выхода')
    if before:
        after = observe()
        if after['address'] != expected or not all(a>b for a,b in zip(after['counts'],before['counts'])):
            raise ValueError('Не подтверждён трафик выбранной ноды за NAT')
    if read(token)['state'] != 'awaiting_acceptance' or state['deadline'] <= time.time():
        raise ValueError('Проверка завершилась после закрытия окна')
    return dict(exit=exit_node, warp=warp, video=video)


def recover(token):
    state = read(token)
    if state['state'] in ('committed', 'rolled_back', 'removed'):
        return public(state)
    entry = state['nodes'][0]
    if state['intent'] == 'remove':
        entry_state = entry_call(entry, {'action': 'status', 'operation': token})
        if entry_state['state'] == 'absent':
            state['state'] = 'rolled_back'
            save(token, state)
            return public(state)
        if entry_state['state'] == 'committed':
            for node, lease in zip(state['nodes'][1:], state['leases']):
                relay_call(node, {'action': 'withdraw', 'operation': lease})
            state['state'] = 'removed'
            save(token, state)
            return public(state)
        entry_call(entry, {'action': 'recover', 'operation': token})
        state['state'] = 'rolled_back'
        save(token, state)
        return public(state)
    entry_state = entry_call(entry, {'action': 'status', 'operation': token})
    if entry_state['state'] == 'committed':
        for node, lease in zip(state['nodes'][1:], state['leases']):
            if relay_call(node, {'action': 'status', 'operation': lease})['state'] != 'committed':
                raise ValueError('Committed entry has an uncommitted hop; manual recovery required')
        state['state'] = 'committed'
        save(token, state)
        return public(state)
    if entry_state['state'] != 'absent':
        entry_call(entry, {'action': 'recover', 'operation': token})
    for node, lease in zip(state['nodes'][1:], state['leases']):
        relay_call(node, {'action': 'withdraw', 'operation': lease})
    state['state'] = 'rolled_back'
    save(token, state)
    return public(state)


def accept(token, external_tested):
    if external_tested is not True:
        raise ValueError('Test the new chain and existing subscriptions externally first')
    with relays.locked():
        state = read(token)
        if state['state']=='committed':
            return finish_assignments(token)
        if state['state'] != 'awaiting_acceptance' or state['deadline'] <= time.time():
            raise ValueError('Acceptance window closed')
        try:
            if state['intent'] in ('create','adopt'):
                for node, lease in zip(state['nodes'][1:], state['leases']):
                    relay_call(node, {'action': 'accept', 'operation': lease})
            entry_call(state['nodes'][0], {'action': 'accept', 'operation': token})
            recover(token)
            return finish_assignments(token)
        except BaseException:
            try:
                recover(token)
            except Exception:
                pass
            raise


def finish_assignments(token):
    state=read(token)
    if state['intent'] in ('create','adopt') and state['state']=='committed' and 'warp' in state.get('spec',{}):
        __import__('chain_warp').sync_label(token)
    if state.get('assignment_state')=='assigned' or state['intent']!='create' or not state.get('spec',{}).get('users'):
        return public(state)
    if state['state']!='committed':raise ValueError('Каскад ещё не подтверждён')
    # Assignment is a separate atomic registry+Xray transaction. A lost reply
    # is retried additively; never roll back an already accepted working chain.
    state['assignment_state']='pending';save(token,state)
    try:
        result=entry_call(state['nodes'][0],{'action':'assign-users','operation':token})
        if result.get('state')!='assigned' or result.get('count')!=len(state['spec']['users']):
            raise ValueError('Назначения не подтверждены')
        state['assignment_state']='assigned';save(token,state)
    except Exception:
        state['assignment_state']='needs_retry';save(token,state)
    return public(state)


def remove(name):
    with relays.locked():
        if pending() or relays.pending():
            raise ValueError('Recover the pending cascade operation first')
        name = policy.identifier(name)
        matches = [read(p.parent.name) for p in BASE.glob('*/state.json')
                   if json.loads(p.read_text()).get('intent') == 'create' and
                   json.loads(p.read_text()).get('name') == name and
                   json.loads(p.read_text()).get('state') == 'committed']
        retired = {json.loads(p.read_text()).get('chain_operation') for p in BASE.glob('*/state.json')
                   if json.loads(p.read_text()).get('intent') == 'remove' and
                   json.loads(p.read_text()).get('state') == 'removed'}
        matches = [item for item in matches if item['operation'] not in retired]
        if len(matches) != 1:
            raise ValueError('No unique active managed chain found')
        previous = matches[0]
        token = uuid.uuid4().hex
        folder(token).mkdir(mode=0o700)
        state = {'operation': token, 'intent': 'remove', 'name': name,
                 'nodes': previous['nodes'], 'leases': previous['leases'],
                 'chain_operation': previous['operation'],
                 'state': 'preparing', 'deadline': time.time() + 300}
        save(token, state)
        try:
            result = entry_call(state['nodes'][0], {'action': 'remove', 'operation': token,
                                                    'entry': state['nodes'][0], 'name': name})
            if result['state'] != 'awaiting_acceptance':
                raise ValueError('Entry removal not ready for confirmation')
            state.update(state='awaiting_acceptance', deadline=result['deadline'])
            save(token, state)
        except BaseException:
            try:
                recover(token)
            except Exception:
                pass
            raise
        return public(state)


def recover_due():
    import cascade_batch
    result = cascade_batch.recover_due()
    with relays.locked():
        for item in pending():
            if item['deadline'] > time.time():
                continue
            try:
                result.append(recover(item['operation']))
            except Exception:
                result.append({'operation': item['operation'], 'state': 'recovery_needed'})
    return result
