"""Pure, bounded Xray route composition for a dedicated multi-node chain.

Each downstream hop has a separate leased identity. Only the entry node gets
new outbounds; each later outbound dials through the previous hop. This module
does not publish a profile or commit a lease on any live node.
"""
import copy
import hashlib
import ipaddress
import json

import connection_policy as connections
import relay_model as relay


MAX_NODES = 8


def _digest(outbounds):
    return hashlib.sha256(json.dumps(outbounds, sort_keys=True).encode()).hexdigest()


def _address(offer, family):
    if family == 'v4':
        return str(ipaddress.IPv4Address(offer['profile']['dial_ipv4']))
    if family == 'v6':
        return str(ipaddress.IPv6Address(offer['ipv6']))
    raise ValueError('Each chain hop must select IPv4 or IPv6 explicitly')


def compose(config, catalog, entry, name, source, hops):
    """Return a candidate entry config and private profile for ordered hops.

    ``hops`` contains ``{'offer': dedicated_offer, 'family': 'v4'|'v6'}``.
    The last offer is the actual exit; intermediates only forward the next
    connection. The caller must stage and confirm every lease transactionally.
    """
    connections.identifier(name)
    if not isinstance(hops, list) or not 1 <= len(hops) < MAX_NODES:
        raise ValueError('A chain needs 2 to 8 distinct nodes')
    entry_id = connections.identifier(entry['node'])
    if len(hops) == 1 and hops[0].get('family') == 'auto':
        if set(hops[0]) != {'offer', 'family'}:
            raise ValueError('Invalid AUTO chain hop')
        offer = hops[0]['offer']
        result, profile = relay.compose(config, catalog, entry, name, source, offer, 'auto')
        profile['managed_route']['chain'] = {
            'mode': 'dual-stack-relay', 'nodes': [entry_id, offer['exit']],
            'hops': [{'node': offer['exit'], 'operation': offer['operation'],
                      'family': 'auto', 'tag': 'managed-relay-' + name}],
        }
        return result, profile
    nodes = [entry_id]
    operations = set()
    tags = []
    result = copy.deepcopy(config)
    known = {o['tag'] for o in result['outbounds']}
    selectors = [s for b in result.get('routing', {}).get('balancers', [])
                 for s in b.get('selector', [])]
    selectors += result.get('observatory', {}).get('subjectSelector', [])
    for index, hop in enumerate(hops, 1):
        if not isinstance(hop, dict) or set(hop) != {'offer', 'family'}:
            raise ValueError('Invalid chain hop')
        offer = hop['offer']
        if not isinstance(offer, dict):
            raise ValueError('Invalid dedicated relay offer')
        node_id = connections.identifier(offer['exit'])
        operation = relay.operation(offer['operation'])
        if node_id in nodes or operation in operations:
            raise ValueError('A chain cannot revisit a node or reuse a lease')
        nodes.append(node_id)
        operations.add(operation)
        address = _address(offer, hop['family'])
        tag = f'managed-chain-{name}-hop-{index}'
        if tag in known or any(tag.startswith(selector) for selector in selectors):
            raise ValueError('A chain outbound tag is already selected')
        outbound = relay.outbound(offer, address, tag)
        if index > 1:
            sockopt = outbound.setdefault('streamSettings', {}).setdefault('sockopt', {})
            if sockopt.get('dialerProxy') or outbound.get('proxySettings', {}).get('tag'):
                raise ValueError('Relay transport already has a proxy dependency')
            sockopt['dialerProxy'] = tags[-1]
        result['outbounds'].append(outbound)
        tags.append(tag)
    result, profile = connections.create(result, catalog, entry, name, source, 'out:' + tags[-1])
    owned = [o for o in result['outbounds'] if o['tag'] in tags]
    profile['managed_route']['label'] = ' → '.join(n.upper() for n in nodes[1:])
    profile['managed_route']['chain'] = {
        'nodes': nodes,
        'hops': [{'node': nodes[i + 1], 'operation': hops[i]['offer']['operation'],
                  'family': hops[i]['family'], 'tag': tags[i]} for i in range(len(hops))],
        'outbounds_hash': _digest(owned),
    }
    return result, profile


def detach(config, meta):
    """Remove only owned outbounds after removing the chain's route/client."""
    chain = meta.get('chain')
    if not isinstance(chain, dict) or not 1 <= len(chain.get('hops', [])) < MAX_NODES:
        raise ValueError('Missing managed chain')
    name = connections.identifier(meta['id'])
    if chain.get('mode') == 'dual-stack-relay':
        if len(chain['hops']) != 1 or chain['hops'][0]['tag'] != 'managed-relay-' + name:
            raise ValueError('Invalid AUTO chain ownership')
        return relay.detach(config, meta)
    tags = [hop['tag'] for hop in chain['hops']]
    if len(set(tags)) != len(tags) or tags != [f'managed-chain-{name}-hop-{i}' for i in range(1, len(tags) + 1)]:
        raise ValueError('Invalid managed chain tags')
    if chain.get('mode')=='server-forward':
        if chain.get('owned_outbounds')!=[tags[-1]]:raise ValueError('Invalid forward chain ownership')
        tags=chain['owned_outbounds']
    result = copy.deepcopy(config)
    owned = [o for o in result['outbounds'] if o['tag'] in tags]
    if len(owned) != len(tags) or [o['tag'] for o in owned] != tags or _digest(owned) != chain['outbounds_hash']:
        raise ValueError('Managed chain outbounds changed externally')
    for rule in result.get('routing', {}).get('rules', []):
        if rule.get('outboundTag') in tags:
            raise ValueError('Managed chain still has a routing rule')
    for outbound in result['outbounds']:
        if outbound['tag'] in tags:
            continue
        via = outbound.get('streamSettings', {}).get('sockopt', {}).get('dialerProxy')
        if via in tags or outbound.get('proxySettings', {}).get('tag') in tags:
            raise ValueError('Another outbound depends on the chain')
    for balancer in result.get('routing', {}).get('balancers', []):
        if balancer.get('fallbackTag') in tags or any(t.startswith(s) for t in tags for s in balancer.get('selector', [])):
            raise ValueError('A balancer depends on the chain')
    if any(t.startswith(s) for t in tags for s in result.get('observatory', {}).get('subjectSelector', [])):
        raise ValueError('An observer depends on the chain')
    result['outbounds'] = [o for o in result['outbounds'] if o['tag'] not in tags]
    return result
