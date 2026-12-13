"""Candidate-only SNI routing behind the existing REALITY listener.

Xray keeps public 443 and its target 18443. This module does not apply changes.
Only a dedicated own-site SNI enters MTG; ordinary VPN/web TLS retains its route.
"""
import re
from mtproto_model import hostname


def build(cover, site_host, certificate, private_key):
    hostname(site_host)
    if not isinstance(cover, str) or len(cover) > 1024 * 1024:
        raise ValueError('Invalid native cover configuration')
    # Accept only the known native real-IP listener, never silently process a
    # different gateway layout or reapply over an existing stream front.
    expression = r'(?m)^([ \t]*)listen 127\.0\.0\.1:18443 ssl( http2)? proxy_protocol;[ \t]*$'
    if len(re.findall(expression, cover)) != 1 or re.search(r':(?:18444|1443)\b', cover):
        raise ValueError('Native real-IP layout differs or MTProto ingress already exists')
    for line in cover.splitlines():
        if re.match(r'\s*server_name\s', line):
            for existing in line.strip().rstrip(';').split()[1:]:
                if existing.startswith('~') or existing.lower() == site_host or existing.startswith('*.') and site_host.endswith(existing[1:]):
                    raise ValueError('MTProto needs its own SNI, distinct from the existing cover')
    for path in (certificate, private_key):
        if not isinstance(path, str) or not re.fullmatch(r'/[A-Za-z0-9_./-]+', path) or '..' in path.split('/'):
            raise ValueError('Invalid certificate path')
    updated = re.sub(expression, lambda match: match[0].replace(':18443', ':18444'), cover)
    stream = '''stream {
    map $ssl_preread_server_name $dkbox2_mtproto_target {
        default 127.0.0.1:18444;
        HOSTNAME 127.0.0.1:31004;
    }
    server {
        listen 127.0.0.1:18443 proxy_protocol;
        set_real_ip_from 127.0.0.1;
        ssl_preread on;
        proxy_protocol on;
        proxy_connect_timeout 5s;
        proxy_timeout 1h;
        proxy_pass $dkbox2_mtproto_target;
    }
}
'''.replace('HOSTNAME', site_host)
    fallback = '''log_format dkbox_mtg_source "$remote_addr $realip_remote_addr $proxy_protocol_addr $status";
server {
    listen 127.0.0.1:1443 ssl proxy_protocol;
    server_name HOSTNAME;
    ssl_certificate CERTIFICATE;
    ssl_certificate_key PRIVATE_KEY;
    ssl_protocols TLSv1.2 TLSv1.3;
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    access_log /var/log/nginx/dkbox-source.log dkbox_mtg_source;
    include /etc/nginx/dkbox-web-guard/server.conf;
    location ~* ^/(admin|dashboard|weblog|stats|settings|passwd|ts|torrserver)(/|$) { return 404; }
    location / {
        if ($dkbox_guard_web_banned) { return 403; }
        limit_except GET HEAD { deny all; }
        proxy_pass http://127.0.0.1:9118;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
'''.replace('HOSTNAME', site_host).replace('CERTIFICATE', certificate).replace('PRIVATE_KEY', private_key)
    return updated, stream, fallback
