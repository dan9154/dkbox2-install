"""Shared, secret-free WARP transport policy. IPv6 is opt-in, never required.

This selects the OUTER Cloudflare path, not client routes or Internet IP family.
It does not prove endpoint health; installers/recovery must probe the tunnel.
"""
import copy
import ipaddress
import json
from pathlib import Path

DEFAULTS = {
    'version': 1,
    'outer_mode': 'ipv4-only',
    'ipv4_endpoints': ['162.159.192.1:500', '162.159.192.1:2408'],
    'ipv6_endpoints': ['[2606:4700:d0::a29f:c001]:2408'],
    'cpu_quota_percent': 40,
}
MODES = ('ipv4-only', 'ipv6-only', 'auto', 'prefer-ipv4', 'prefer-ipv6')
NETWORKS = (ipaddress.ip_network('162.159.192.0/23'),
            ipaddress.ip_network('2606:4700:d0::/48'))


def endpoint_family(value):
    if not isinstance(value, str):
        raise ValueError('Адрес WARP должен быть строкой')
    try:
        host, port = value.rsplit(':', 1)
        ip = ipaddress.ip_address(host.strip('[]'))
        if ip.version == 6 and not (host.startswith('[') and host.endswith(']') and host.count('[')==host.count(']')==1):
            raise ValueError()
        if ip.version == 4 and ('[' in host or ']' in host):
            raise ValueError()
        if not port.isdecimal() or not 1 <= int(port) <= 65535 or not any(ip in n for n in NETWORKS if ip.version == n.version):
            raise ValueError()
        return ip.version
    except ValueError:
        raise ValueError('Нужен числовой адрес Cloudflare WARP с портом') from None


def validate(value):
    if not isinstance(value, dict) or set(value) - set(DEFAULTS):
        raise ValueError('Неизвестные настройки WARP')
    c = copy.deepcopy(DEFAULTS)
    c.update(copy.deepcopy(value))
    if type(c['version']) is not int or c['version'] != 1 or c['outer_mode'] not in MODES:
        raise ValueError('Неизвестная версия или режим внешнего соединения WARP')
    quota = c['cpu_quota_percent']
    if type(quota) is not int or not 10 <= quota <= 100:
        raise ValueError('Лимит CPU: целое число от 10 до 100% одного ядра')
    for family, key in ((4, 'ipv4_endpoints'), (6, 'ipv6_endpoints')):
        entries = c[key]
        if not isinstance(entries, list) or not 1 <= len(entries) <= 8:
            raise ValueError('Укажите от 1 до 8 адресов для каждого семейства')
        if any(endpoint_family(e) != family for e in entries) or len(set(entries)) != len(entries):
            raise ValueError('Повторы или неверное семейство адресов WARP')
    return c


def load(path):
    p = Path(path)
    return validate(json.loads(p.read_text()) if p.exists() else {})


def endpoints(settings, ipv6_available=False):
    c = validate(settings)
    v4, v6 = c['ipv4_endpoints'], c['ipv6_endpoints']
    if c['outer_mode'] == 'ipv6-only':
        return v6 if ipv6_available else []
    if c['outer_mode'] == 'ipv4-only' or not ipv6_available:
        return v4
    if c['outer_mode'] == 'auto':
        return [v4[0], v6[0], *v4[1:], *v6[1:]]
    return v6 + v4 if c['outer_mode'] == 'prefer-ipv6' else v4 + v6


def next_endpoint(settings, current, attempt, ipv6_available=False):
    """Keep healthy selection outside this function; called after failure gates."""
    allowed = endpoints(settings, ipv6_available)
    if not allowed:
        return None
    if validate(settings)['outer_mode'] in ('ipv6-only', 'auto'):
        return allowed[(allowed.index(current)+1) % len(allowed)] if current in allowed else allowed[0]
    # A failed IPv6 path immediately gets an IPv4 reserve, including on hosts
    # whose route vanished. IPv4-only never silently selects an IPv6 endpoint.
    if endpoint_family(current) == 6:
        return validate(settings)['ipv4_endpoints'][0]
    if current not in allowed:
        return allowed[0]
    if attempt < 3:
        return current
    return next((e for e in allowed if e != current), current)
