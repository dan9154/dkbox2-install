"""Resolve only Lampac catalogue origins with independent encrypted providers."""
import copy


def candidate(config):
    result = copy.deepcopy(config)
    tags = {'lampac_origins', 'lampac_resolver', 'lampac_resolve_path'}
    plugins = [p for p in result['plugins'] if p['tag'] not in tags]
    result['plugins'] = [
        {'tag': 'lampac_origins', 'type': 'domain_set', 'args': {'exps': [
            'domain:themoviedb.org', 'domain:tmdb.org',
            'full:tmdb-image-prod.b-cdn.net', 'domain:cub.rip']}},
        {'tag': 'lampac_resolver', 'type': 'forward', 'args': {
            'concurrent': 2, 'upstreams': [
                {'addr': 'https://1.1.1.1/dns-query', 'dial_addr': '1.1.1.1', 'timeout': '3s'},
                {'addr': 'https://8.8.8.8/dns-query', 'dial_addr': '8.8.8.8', 'timeout': '3s'}]}},
        {'tag': 'lampac_resolve_path', 'type': 'sequence', 'args': [
            {'exec': '$lampac_resolver'}, {'exec': 'accept'}]},
    ] + plugins
    dispatch = next(p for p in plugins if p['tag'] == 'geo_dispatch')['args']
    rule = {'matches': 'qname $lampac_origins', 'exec': '$lampac_resolve_path'}
    dispatch[:] = [rule] + [r for r in dispatch if r != rule]
    return result

# Only needed when the OS resolver returns a sinkhole for the catalogue.
# The additional listener is loopback-only, separate from the OS DNS switch.
MEDIA_DNS = '127.0.0.2'


def private_resolver(config):
    result = copy.deepcopy(config)
    for kind in ('udp_server', 'tcp_server'):
        tag = 'lampac_' + kind
        addr = MEDIA_DNS + ':53'
        wanted = {'tag': tag, 'type': kind, 'args': {'listen': addr, 'entry': 'main'}}
        matches = [p for p in result['plugins'] if p.get('tag') == tag or
                   (p.get('type') == kind and p.get('args', {}).get('listen') == addr)]
        if not matches:
            result['plugins'].append(wanted)
        elif matches != [wanted]:
            raise ValueError('Conflicting Lampac DNS listener')
    return result
