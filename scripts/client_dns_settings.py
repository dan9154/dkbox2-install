"""Optional per-user subscription DNS. Missing override preserves legacy output."""
import copy
import ipaddress
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit
from xray_dns_policy import PROVIDERS

POLICY = Path(os.environ.get('DKBOX_CLIENT_DNS_POLICY', '/var/lib/dkbox2/users/client-dns.json'))
BASE_POLICY = Path(os.environ.get('DKBOX_CLIENT_DNS_BASE_FILE','/etc/dkbox2/client-dns-base.json'))
from coordinator_dns import path as coordinator_path
if 'DKBOX_CLIENT_DNS_POLICY' not in os.environ:POLICY=coordinator_path(POLICY)
if 'DKBOX_CLIENT_DNS_BASE_FILE' not in os.environ:BASE_POLICY=coordinator_path(BASE_POLICY)


def native_base():
    if not BASE_POLICY.exists():return False
    value=json.loads(BASE_POLICY.read_text())
    if value=={'mode':'legacy'}:return False
    if value!={'mode':'native'}:raise ValueError('Unknown base client DNS mode')
    return True


def validate(value):
    if not isinstance(value, dict) or set(value) != {'mode', 'providers', 'nodes', 'timeout_ms'}:
        raise ValueError('Invalid client DNS policy fields')
    if value['mode'] not in ('public', 'own'):raise ValueError('Choose public or own client DNS')
    providers = value['providers']
    if not isinstance(providers, list) or not 2 <= len(providers) <= len(PROVIDERS) or any(not isinstance(p, str) or p not in PROVIDERS for p in providers) or len(set(providers)) != len(providers):
        raise ValueError('At least two distinct supported public DoH reserves required')
    if type(value['timeout_ms']) is not int or not 500 <= value['timeout_ms'] <= 10000:raise ValueError('Invalid client DNS timeout')
    nodes = value['nodes']
    if not isinstance(nodes, list) or len(nodes) > 16 or (value['mode'] == 'own') != bool(nodes):raise ValueError('Own mode requires selected DNS nodes; public mode cannot select own nodes')
    seen = set()
    for node in nodes:
        if not isinstance(node, dict) or set(node) != {'id', 'host', 'ipv4'}:raise ValueError('Invalid DNS node')
        if not re.fullmatch('[a-z][a-z0-9-]{0,20}', node['id']) or node['id'] in seen:raise ValueError('Invalid or duplicate DNS node')
        seen.add(node['id'])
        host = node['host']
        if not isinstance(host, str) or len(host) > 253 or not re.fullmatch('[a-z0-9][a-z0-9.-]*', host) or any(not p or len(p)>63 or p.startswith('-') or p.endswith('-') for p in host.split('.')):raise ValueError('Invalid DNS host')
        ipaddress.IPv4Address(node['ipv4'])
    return value


def document(value):
    if not isinstance(value, dict) or set(value) not in ({'version','users'},{'version','users','default'}) or value['version'] != 1 or not isinstance(value['users'], dict):raise ValueError('Invalid client DNS document')
    if 'default' in value:
        validate(value['default'])
        if value['default']['mode']!='public':raise ValueError('A shared default cannot issue an owner DNS key to users')
    for user, policy in value['users'].items():
        if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}', user):raise ValueError('Invalid client DNS user')
        validate(policy)
    return value


def load():
    return document(json.loads(POLICY.read_text())) if POLICY.exists() else {'version': 1, 'users': {}}


def policy_for(user, key):
    state=load();policy = state['users'].get(user,state.get('default'))
    if policy and policy['mode'] == 'own' and (not isinstance(key, str) or not re.fullmatch('[a-f0-9]{64}', key)):
        raise ValueError('Personal key for selected own DNS nodes is missing')
    return policy


def render(config, key, policy):
    if policy is None:
        if native_base():
            result=copy.deepcopy(config)
            from dns_policy import FLEET_FILE,subscription_order
            fleet=FLEET_FILE
            if fleet.exists() and key:
                import hashlib
                state=json.loads(fleet.read_text())
                if state.get('enabled') and hashlib.sha256(key.encode()).hexdigest() in state.get('keys',[]):
                    from dns_policy import nodes
                    from dns_enrollment_policy import append_servers
                    inventory=nodes()
                    result=append_servers(result,[{'id':n,**inventory[n]} for n in subscription_order(inventory)],key)
            return result
        from dns_policy import apply
        return apply(config, key)
    validate(policy)
    from dns_policy import apply as legacy_dns
    # Fresh installations explicitly use their own inventory. Legacy behavior is
    # retained only on existing deployments, including their Direct DNS sources.
    result = copy.deepcopy(config) if native_base() else legacy_dns(copy.deepcopy(config), key)
    dns = result['dns']; hosts = dns.setdefault('hosts', {})
    # Keep Direct's domain-scoped sources and every existing route/outbound.
    servers = [copy.deepcopy(s) for s in dns.get('servers', []) if isinstance(s, dict) and s.get('domains')]
    if policy['mode'] == 'own':
        if not isinstance(key, str) or not re.fullmatch('[a-f0-9]{64}', key):raise ValueError('Own DNS key required')
        for node in policy['nodes']:
            hosts[node['host']] = node['ipv4']
            servers.append({'address': 'https://' + node['host'] + '/resolve/' + key, 'timeoutMs': policy['timeout_ms']})
    for name in policy['providers']:
        url, ip = PROVIDERS[name]; hosts[urlsplit(url).hostname] = ip
        servers.append({'address': url, 'timeoutMs': policy['timeout_ms']})
    dns.update(servers=servers, enableParallelQuery=False, disableFallback=False)
    return result


def extend_subscription(source):
    marker = '# dkbox-client-dns-settings-v1'
    if marker in source:return source
    old_try = '            try:key=dns_key_for(user_id)'
    old_managed = "            managed=bool(key) and ('incy' in ua or full) and formats[0]!='base64'"
    old_render = 'apply_dns(full_config(item),key if managed else None)'
    for text in (old_try, old_managed, old_render):
        if source.count(text) != 1:raise ValueError('Unsupported subscription renderer; no source changed')
    source = source.replace(old_try, '            try:\n                key=dns_key_for(user_id)\n                override=client_dns_policy_for(user_id,key)')
    source = source.replace(old_managed, "            managed=(bool(key) or override is not None) and ('incy' in ua or full) and formats[0]!='base64'")
    source = source.replace(old_render, 'client_dns_render(full_config(item),key if managed else None,override if managed else None)')
    # The canonical source has no future imports. A changed import contract is
    # rejected by compile rather than rewriting arbitrary Python.
    source = marker + '\nfrom client_dns_settings import policy_for as client_dns_policy_for, render as client_dns_render\n' + source
    compile(source, 'subscription.py', 'exec')
    return source
