"""Pure, schema-specific retirement transformations. No writes or restarts.

These are building blocks for the distributed transaction, not authorization
to apply a partial plan. All affected documents must be committed together.
"""
import copy
import ipaddress
from urllib.parse import urlsplit
import client_dns_settings
import user_registry
from peer_registration import identifier


def remove_dns_node(inventory, document, node):
    """Remove a DNS provider from both shared inventory and personal overrides."""
    identifier(node)
    inventory = copy.deepcopy(inventory)
    document = copy.deepcopy(client_dns_settings.document(document))
    inventory.pop(node, None)
    affected = []
    for user, policy in document['users'].items():
        retained = [item for item in policy['nodes'] if item['id'] != node]
        if retained == policy['nodes']:
            continue
        affected.append(user)
        policy['nodes'] = retained
        if not retained:
            # Keep the already configured, validated public fallback providers.
            policy['mode'] = 'public'
    return inventory, client_dns_settings.document(document), affected


def endpoint_matches(value, addresses, hosts):
    if not isinstance(value, str): return False
    raw = value.removeprefix('full:').removeprefix('domain:')
    if '://' in raw:
        raw = urlsplit(raw).hostname or ''
    raw = raw.strip('[]').rstrip('.').lower()
    try: return str(ipaddress.ip_address(raw)) in addresses
    except ValueError: return raw in hosts


def remove_dns_references(config, identity):
    """Clean Xray/client DNS endpoints, bootstrap hosts and DNS-only routes.

    Refuse to invent fallback or edit unrelated general routing. Caller must
    validate the resulting core configuration and confirm remaining resolvers.
    """
    result = copy.deepcopy(config)
    addresses = {str(ipaddress.ip_address(v)) for v in [identity['ipv4'], *identity.get('ipv6', [])]}
    hosts = {identity[k].lower().rstrip('.') for k in ('site','address','dns_host') if identity.get(k)}
    matches = lambda value: endpoint_matches(value, addresses, hosts)
    dns = result.get('dns')
    if not isinstance(dns, dict): return result
    servers = dns.get('servers', [])
    retained = [s for s in servers if not matches(s.get('address') if isinstance(s,dict) else s)]
    if servers and not retained: raise ValueError('После удаления не осталось DNS; сначала назначьте резерв')
    if retained != servers: dns['servers'] = retained
    for host, value in list(dns.get('hosts', {}).items()):
        if matches(host):
            del dns['hosts'][host]
        elif isinstance(value, list):
            kept = [v for v in value if not matches(v)]
            if kept: dns['hosts'][host] = kept
            else: del dns['hosts'][host]
        elif matches(value): del dns['hosts'][host]
    rules=[]
    for rule in result.get('routing', {}).get('rules', []):
        if rule.get('inboundTag') != ['client-dns']:
            rules.append(rule); continue
        for key in ('domain','ip'):
            if key in rule:
                kept=[v for v in rule[key] if not matches(v)]
                if not kept: break
                rule[key]=kept
        else:
            rules.append(rule)
    if 'routing' in result and 'rules' in result['routing']: result['routing']['rules']=rules
    return result


def remove_profile_assignments(registry, profile_ids):
    """Preserve people, URLs, enabled flags and surviving UUIDs; revoke mapping."""
    result=copy.deepcopy(user_registry.validate(registry))
    removed=set(profile_ids)
    changed=[]
    stranded=[]
    for user in result['users']:
        affected=sorted(set(user['assignments']) & removed)
        if not affected: continue
        for key in affected: del user['assignments'][key]
        changed.append({'user':user['id'],'profiles':affected})
        if user['enabled'] and not user['assignments']: stranded.append(user['id'])
    # Empty assignments do not delete or disable a person: service-only accounts
    # are valid, but the preview must explicitly warn that VPN becomes empty.
    return user_registry.validate(result),changed,stranded


def revoke_profile_clients(config, catalog, registry, profile_ids):
    """Revoke imported personal/owner UUIDs, not just subscription visibility.

    One entry-core document at a time; the coordinator must locate every core
    serving a profile. Shared owner UUIDs are ambiguous and require migration.
    Server-to-server outbound credentials are handled by cascade cleanup.
    """
    removed=set(profile_ids)
    if not removed <= set(catalog): raise ValueError('Не все удаляемые профили найдены в каталоге')
    remaining={key:copy.deepcopy(value) for key,value in catalog.items() if key not in removed}
    owner_ids={catalog[key]['uuid'] for key in removed}
    if owner_ids & {item['uuid'] for item in remaining.values()}:
        raise ValueError('Удаляемые и сохраняемые профили используют общий UUID; сначала разделите доступы')
    updated,changed,stranded=remove_profile_assignments(registry,removed)
    personal_ids={ident for user in registry['users'] for key,ident in user['assignments'].items() if key in removed}
    credentials=owner_ids | personal_ids
    result=copy.deepcopy(config)
    found=set()
    emails=set()
    for inbound in result.get('inbounds',[]):
        settings=inbound.get('settings',{})
        for client in settings.get('clients',[]):
            if client.get('id') in credentials:
                found.add(client['id'])
                if client.get('email'):emails.add(client['email'])
        if 'clients' in settings:
            settings['clients']=[c for c in settings['clients'] if c.get('id') not in credentials]
    if not owner_ids <= found:
        raise ValueError('Не найдены все входные UUID: проверьте отдельные тестовые ядра и входные ноды')
    # Duplicate emails would make route cleanup affect surviving clients.
    if any(c.get('email') in emails for i in result.get('inbounds',[]) for c in i.get('settings',{}).get('clients',[])):
        raise ValueError('Общий email маршрутизации у сохраняемого клиента')
    rules=[]
    for rule in result.get('routing',{}).get('rules',[]):
        if 'user' in rule:
            rule['user']=[email for email in rule['user'] if email not in emails]
            if not rule['user']:continue
        rules.append(rule)
    if 'routing' in result and 'rules' in result['routing']: result['routing']['rules']=rules
    active_required={ident for user in registry['users'] if user['enabled'] for key,ident in user['assignments'].items() if key in removed}
    if not active_required <= found:
        raise ValueError('Активные клиентские UUID отсутствуют в этом ядре; отзыв на всех ядрах не подтверждён')
    return {'config':result,'catalog':remaining,'registry':updated,'changed_users':changed,
            'users_without_vpn':stranded,'revoked_credentials':len(found)}


def remove_monitor_target(config,node):
    from link_monitor import targets
    identifier(node)
    result=copy.deepcopy(config)
    result['targets']=[t for t in targets(config) if t['id'] not in (node+'-ipv4',node+'-ipv6')]
    return result


def dependent_profiles(catalog, identity):
    """Use topology/endpoint fields, never a display-name substring."""
    node = identity['node']
    hosts = {identity[k].lower() for k in ('address', 'site', 'dns_host') if identity.get(k)}
    addresses = {identity['ipv4'], *identity.get('ipv6', [])}
    found = []
    for key, profile in catalog.items():
        chain = profile.get('managed_route', {}).get('chain', {})
        if (endpoint_matches(profile.get('address'), addresses, hosts)
                or node in profile.get('cascade', '').split('-')
                or node in chain.get('nodes', [])):
            found.append(key)
    return sorted(found)


def prune_core(config, identity, revoked_ids=(), extra_outbounds=(), retired_groups=()):
    """Remove a dependency closure; refuse surviving routes into that closure.

    In particular, never turn a removed user's rule into an unrestricted rule,
    nor silently send a surviving cascade through the default direct outbound.
    """
    result = remove_dns_references(config, identity)
    addresses = {identity['ipv4'], *identity.get('ipv6', [])}
    hosts = {identity[k].lower() for k in ('address', 'site', 'dns_host') if identity.get(k)}
    removed = set(extra_outbounds)
    outs = result.get('outbounds', [])
    # These groups are derived from exact removed catalog keys. An orphaned
    # primary would otherwise be selected as its own fallback after retirement.
    groups = {b['tag'] for b in result.get('routing',{}).get('balancers',[])
              if b.get('tag') in retired_groups}
    returns = {group+'-return' for group in groups}
    for group in groups:
        import warp_region_pool
        owned = {group+suffix for suffix in ('-primary','-fallback','-closed')}
        owned.update(o['tag'] for o in warp_region_pool.attached(result,group).values())
        removed.update(o['tag'] for o in outs if o.get('tag') in owned)
    for out in outs:
        settings = out.get('settings', {})
        endpoints = [s.get('address') for key in ('vnext', 'servers') for s in settings.get(key, [])]
        if any(endpoint_matches(value, addresses, hosts) for value in endpoints):
            removed.add(out['tag'])
    while True:
        dependents = {out['tag'] for out in outs if
                      out.get('proxySettings', {}).get('tag') in removed or
                      out.get('streamSettings', {}).get('sockopt', {}).get('dialerProxy') in removed}
        if dependents <= removed: break
        removed |= dependents
    if outs and outs[0].get('tag') in removed:
        raise ValueError('Удаляемая нода — маршрут по умолчанию; сначала перенесите его')
    revoked = set(revoked_ids)
    emails = {c['email'] for i in result.get('inbounds', [])
              for c in i.get('settings', {}).get('clients', [])
              if c.get('id') in revoked and c.get('email')}
    for inbound in result.get('inbounds', []):
        settings = inbound.get('settings', {})
        if 'clients' in settings:
            settings['clients'] = [c for c in settings['clients'] if c.get('id') not in revoked]
    if any(c.get('email') in emails for i in result.get('inbounds', [])
           for c in i.get('settings', {}).get('clients', [])):
        raise ValueError('Общий email сохраняемого и удаляемого доступа')
    rules = []
    for rule in result.get('routing', {}).get('rules', []):
        if rule.get('ruleTag') in returns and (
                rule.get('inboundTag')==[rule['ruleTag']] and not rule.get('user')):
            continue
        if 'user' in rule:
            rule['user'] = [email for email in rule['user'] if email not in emails]
            if not rule['user']: continue
        if rule.get('outboundTag') in removed:
            raise ValueError('Сохраняемое правило ссылается на удаляемый выход')
        if rule.get('balancerTag') in groups:
            raise ValueError('Сохраняемое правило использует резерв удаляемого профиля')
        rules.append(rule)
    # Keep only previously selected exits: retirement must never broaden an
    # AUTO group or turn it into DIRECT. Xray selectors are prefixes, so an
    # exact retained tag which also matches an unrelated tag is ambiguous.
    balancers=[]
    for balancer in result.get('routing', {}).get('balancers', []):
        if balancer.get('tag') in groups:continue
        selectors=balancer.get('selector', [])
        affected=balancer.get('fallbackTag') in removed or any(
            tag.startswith(prefix) for tag in removed for prefix in selectors)
        if not affected:
            balancers.append(balancer);continue
        retained=[o['tag'] for o in outs if o['tag'] not in removed and
                  any(o['tag'].startswith(prefix) for prefix in selectors)]
        used=any(r.get('balancerTag')==balancer.get('tag') for r in rules)
        if not retained:
            if used:raise ValueError('У AUTO не осталось выходов; сначала назначьте замену')
            continue
        if any(o['tag'] not in removed and o['tag'] not in retained and
               any(o['tag'].startswith(tag) for tag in retained) for o in outs):
            raise ValueError('Неоднозначные префиксы AUTO; сохранение маршрута не подтверждено')
        balancer['selector']=retained
        if balancer.get('fallbackTag') in removed:
            safe=[o['tag'] for o in outs if o['tag'] in retained and
                  o.get('protocol') not in ('freedom','blackhole','dns',None)]
            if not safe:raise ValueError('Нет безопасного резервного выхода AUTO')
            balancer['fallbackTag']=safe[0]
        balancers.append(balancer)
    if 'routing' in result:
        result['routing']['rules'] = rules
        if 'balancers' in result['routing']:result['routing']['balancers']=balancers
    result['outbounds'] = [o for o in outs if o['tag'] not in removed]
    for name in ('observatory', 'burstObservatory'):
        if name in result and 'subjectSelector' in result[name]:
            selectors = result[name]['subjectSelector']
            # A broad selector is safe only while it still selects a live exit.
            result[name]['subjectSelector'] = [s for s in selectors if
                any(o['tag'].startswith(s) for o in result['outbounds'])]
            if not result[name]['subjectSelector']: result.pop(name)
    return result
