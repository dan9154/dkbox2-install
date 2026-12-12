"""Render a separate subscription vhost using the EXISTING native TLS layout.

No DNS, certificates, Xray changes, installation or reload are performed here.
"""
from pathlib import Path
import re
from node_config import validate_node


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
    if node.get('subscription_website') is not None:
        # Only the ordinary root changes. Personal /sub/, health and geodata
        # locations remain intact; Lampac and transport vhosts are untouched.
        template=template.replace('location / { return 404; }',
            'location / {\n        root /var/www/dkbox2-subscription;\n        index index.html;\n        try_files $uri $uri/ =404;\n    }')
    return template.replace('@@SUBSCRIPTION_HOST@@',host).replace('@@TLS_PORT@@',str(next(iter(plain)))).replace('@@PROXY_TLS_PORT@@',str(next(iter(proxy)))).encode()
