"""OxiDNS configuration; independent of x-ui and VPN credentials."""
UPSTREAMS = [
    ('cloudflare', 'https://1.1.1.1/dns-query', '1.1.1.1'),
    ('google', 'https://8.8.8.8/dns-query', '8.8.8.8'),
    ('quad9', 'https://dns10.quad9.net/dns-query', '9.9.9.10'),
    ('adguard', 'https://dns-unfiltered.adguard.com/dns-query', '94.140.14.140'),
    ('controld', 'https://freedns.controld.com/p0', '76.76.2.0'),
    ('dnssb', 'https://doh.dns.sb/dns-query', '185.222.222.222'),
]


def config(node, dot=False):
    sources = list(UPSTREAMS)
    if node == 'ru':
        sources.insert(0, ('yandex', 'https://77.88.8.8/dns-query', '77.88.8.8'))
    plugins = []
    for name, addr, ip in sources:
        plugins.append({'tag': name, 'type': 'forward', 'args': {'upstreams': [
            {'tag': name, 'addr': addr, 'dial_addr': ip, 'timeout': '3s'}]}})
    current = sources[0][0]
    for i, source in enumerate(sources[1:], 1):
        tag = 'fallback' + str(i)
        plugins.append({'tag': tag, 'type': 'fallback', 'args': {
            'primary': current, 'secondary': source[0], 'threshold': i * 400,
            'always_standby': False}})
        current = tag
    plugins.extend([
        {'tag': 'recovery', 'type': 'forward', 'args': {'concurrent': len(sources)-1,
            'response_selection': 'balanced', 'upstreams': [
                {'tag': n, 'addr': a, 'dial_addr': ip, 'timeout': '3s'} for n,a,ip in sources[1:]]}},
        {'tag': 'cache', 'type': 'cache', 'args': {'size': 2048, 'short_circuit': True,
            'cache_negative': True, 'max_negative_ttl': 60, 'max_positive_ttl': 300}},
        {'tag': 'main', 'type': 'sequence', 'args': [
            {'exec': '$cache'}, {'matches': '!has_resp', 'exec': '$'+current},
            {'matches': 'rcode SERVFAIL,REFUSED', 'exec': 'drop_resp'},
            {'matches': '!has_resp', 'exec': '$recovery'}, {'exec': 'accept'}]},
        {'tag': 'doh', 'type': 'http_server', 'args': {'listen': '127.0.0.1:18080',
            'entries': [{'path': '/dns-query', 'exec': 'main', 'json_api': False}]}},
        {'tag': 'local_udp', 'type': 'udp_server', 'args': {'listen': '127.0.0.1:5354', 'entry': 'main'}},
        {'tag': 'local_tcp', 'type': 'tcp_server', 'args': {'listen': '127.0.0.1:5354', 'entry': 'main'}},
    ])
    if dot:
        plugins.extend([
            {'tag': 'dot_rate', 'type': 'rate_limiter', 'args': {'qps': 100, 'burst': 200, 'mask4': 32, 'mask6': 64}},
            {'tag': 'dot_global', 'type': 'rate_limiter', 'args': {'qps': 500, 'burst': 1000, 'mask4': 0, 'mask6': 0}},
            {'tag': 'dot_main', 'type': 'sequence', 'args': [
                {'matches': '!$dot_rate', 'exec': 'reject 5'},
                {'matches': '!$dot_global', 'exec': 'reject 5'}, {'exec': '$main'}]},
        ])
        plugins.append({'tag': 'dot', 'type': 'tcp_server', 'args': {
            'listen': '0.0.0.0:853', 'entry': 'dot_main', 'idle_timeout': 10,
            'cert': '/etc/dkbox2-dns/tls/fullchain.pem', 'key': '/etc/dkbox2-dns/tls/privkey.pem'}})
    from dns_reserves import upgrade
    return upgrade({'log': {'level': 'warn'}, 'api': {'http': {'listen': '127.0.0.1:19199'}}, 'plugins': plugins})
