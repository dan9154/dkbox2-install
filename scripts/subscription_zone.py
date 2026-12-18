"""Pilot: render a delegated subscription zone from verified replica probes.

No DNS API, credentials, or network writes. One priority target per family.
"""
import ipaddress
import re


def fqdn(value):
    if not 1 <= len(value) <= 253 or not all(
        re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
        for label in value.split('.')
    ):
        raise ValueError('Invalid DNS name')
    return value + '.'


def render(zone, nameservers, serial, endpoints, expected, observations):
    """Only take fresh consecutive observations of an independently trusted version."""
    if len(set(nameservers)) != len(nameservers) or not 2 <= len(nameservers) <= 7:
        raise ValueError('Need distinct authoritative servers')
    if type(serial) is not int or not 0 < serial < 2**32:
        raise ValueError('Invalid SOA serial')
    if (len(expected) != 3 or not all(type(v) is int and v > 0 for v in expected[:2])
            or not re.fullmatch('[a-f0-9]{64}', expected[2])):
        raise ValueError('Need an accepted snapshot')
    domain = fqdn(zone)
    servers = [fqdn(n) for n in nameservers]
    if any(n == domain or n.endswith('.' + domain) for n in servers):
        raise ValueError('Use names outside the delegated zone')
    lines = [f'$ORIGIN {domain}', '$TTL 60',
             f'@ IN SOA {servers[0]} hostmaster.{domain} {serial} 60 30 3600 30']
    lines.extend('@ 300 IN NS ' + n for n in servers)
    selected = {}
    for family, version in [('A', 4), ('AAAA', 6)]:
        for e in endpoints:
            if family not in e['addresses']:
                continue
            ip = ipaddress.ip_address(e['addresses'][family])
            if ip.version != version or not ip.is_global:
                raise ValueError('Invalid public IP')
            samples = observations.get((e['node'], family), [])
            if len(samples) >= 3 and all(s == expected for s in samples[-3:]):
                lines.append(f'@ IN {family} {ip}')
                selected[family] = e['node']
                break
    return '\n'.join(lines) + '\n', selected
