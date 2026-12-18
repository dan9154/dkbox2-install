"""Render a separate subscription vhost using the EXISTING native TLS layout.

No DNS, certificates, Xray changes, installation or reload are performed here.
"""
from pathlib import Path
import re
from node_config import validate_node


def existing_route(cover, local_owner, coordinator_owner):
    """Move only the subscription upstream; retain a distinct local owner URL.

    Never fall back on 404: that could resurrect a revoked personal key from
    the previous coordinator's registry. Only the exact local owner is exempt.
    """
    for path in (local_owner, coordinator_owner):
        if not isinstance(path,str) or not re.fullmatch(r'/sub/[a-zA-Z0-9_-]{20,256}',path):
            raise ValueError('Validated owner subscription paths required')
    old='proxy_pass http://127.0.0.1:2097;'
    new='proxy_pass $dkbox2_subscription_upstream;'
    if cover.count(old)+cover.count(new)!=1 or 'location ^~ /sub/ {' not in cover:
        raise ValueError('Ambiguous existing subscription vhost; preserve it')
    mapping=['map $uri $dkbox2_subscription_upstream {','    default http://127.0.0.1:2098;']
    if local_owner!=coordinator_owner:
        for path in (local_owner,local_owner+'/open'):
            mapping.append('    '+path+' http://127.0.0.1:2097;')
    mapping.append('}')
    return cover.replace(old,new), '\n'.join(mapping)+'\n'


def render(node,cover):
    validate_node(node)
    host=node.get('subscription_address')
    if not host:raise ValueError('Нужно отдельное имя подписки')
    listeners=re.findall(r'(?m)^\s*listen 127\.0\.0\.1:(\d+) ssl((?: [a-z0-9_]+)*);\s*$',cover)
    plain=set();proxy=set()
    for port,options in listeners:
        flags=set(options.split())
        if not flags<={'http2','proxy_protocol'}:raise ValueError('Неизвестный вариант TLS-входа')
        (proxy if 'proxy_protocol' in flags else plain).add(int(port))
    if len(plain)!=1 or len(proxy)!=1 or not plain<={8443,8444} or not proxy<={18443,18444}:raise ValueError('Нельзя однозначно определить локальные TLS-входы')
    for names in re.findall(r'(?m)^\s*server_name\s+([^;]+);',cover):
        for name in names.split():
            if name==host or name.startswith('~') or (name.startswith('*.') and host.endswith(name[1:])):raise ValueError('Имя подписки уже занято в существующем сайте')
    template=(Path(__file__).resolve().parents[1]/'templates/subscription-replica.nginx.conf.in').read_text()
    origin=node.get('subscription_origin',node['address'])
    if not any(origin==z or origin.endswith('.'+z) for z in node['own_zones']) or not re.fullmatch(r'[a-z0-9.-]+',origin):
        raise ValueError('Invalid subscription origin')
    template=template.replace('@@ORIGIN@@',origin)
    if node.get('subscription_lampac_redirect'):
        if node.get('subscription_website') is not None:
            raise ValueError('Choose one root handler')
        template=template.replace('location / { return 404; }',
            'location = / { return 302 https://'+node['site']+'/; }\n    location / { return 404; }')
    if node.get('subscription_website') is not None:
        # Only the ordinary root changes. Personal /sub/, health and geodata
        # locations remain intact; Lampac and transport vhosts are untouched.
        template=template.replace('location / { return 404; }',
            'location / {\n        root /var/www/dkbox2-subscription;\n        index index.html;\n        try_files $uri $uri/ =404;\n    }')
    return template.replace('@@SUBSCRIPTION_HOST@@',host).replace('@@TLS_PORT@@',str(next(iter(plain)))).replace('@@PROXY_TLS_PORT@@',str(next(iter(proxy)))).encode()
