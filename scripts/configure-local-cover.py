#!/usr/bin/env python3
"""Fresh-node local cover stage; no Xray start and no remote-node modification."""
import json, os, pathlib, socket, ssl, subprocess
from node_config import load_node
NODE=load_node(required=True)

def run(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True).stdout

def prepare_acme_webroot(root):
    # The installer runs with umask 0077. Only public ACME directories need
    # traversal by nginx; never relax the installer or certificate-key umask.
    for directory in (root, root/'.well-known', root/'.well-known/acme-challenge'):
        directory.mkdir(mode=0o755, parents=True, exist_ok=True)
        directory.chmod(0o755)

def domain_only(ipv6):
    # The named servers still own ACME, subscriptions and the transport paths.
    # Neither a numeric Host nor an unknown/missing SNI selects a service.
    v6 = '    listen [::]:80 default_server;\n' if ipv6 else ''
    return ("""# DKBOX managed domain-only web listeners
server {
    listen 80 default_server;
""" + v6 + r"""    server_name "" ~^[0-9.]+$ ~^\[;
    return 444;
}
server {
    listen 127.0.0.1:8443 ssl http2 default_server;
    listen 127.0.0.1:18443 ssl http2 proxy_protocol default_server;
    server_name "" ~^[0-9.]+$ ~^\[;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_reject_handshake on;
    return 444;
}
""")


def main():
    if os.geteuid() != 0: raise SystemExit('root required')
    for host in [NODE['site'], NODE['address'], *([NODE['dns_host']] if NODE.get('dns_host') else [])]:
        if socket.gethostbyname(host) != NODE['ipv4']: raise SystemExit('Unexpected DNS: '+host)
    run('systemctl','is-active','lampac')
    cfg=pathlib.Path('/etc/nginx/conf.d/dkbox-local-cover.conf')
    root=pathlib.Path('/var/lib/dkbox-acme');prepare_acme_webroot(root)
    http='server {\n    listen 80;\n    server_name __COVER_HOST__ __DIAL_HOSTS__;\n    location ^~ /.well-known/acme-challenge/ { root /var/lib/dkbox-acme; }\n    location / { return 301 https://$host$request_uri; }\n}\n'
    http=http.replace('__COVER_HOST__',NODE['site']).replace('__DIAL_HOSTS__',NODE['address']+(' '+NODE['dns_host'] if NODE.get('dns_host') else ''))
    if cfg.exists() and cfg.read_text()!=http:
        raise SystemExit('Existing cover config differs from the unfinished HTTP-only stage')
    guard=cfg.with_name('00-dkbox2-domain-only.conf')
    expected=domain_only(socket.has_ipv6 and pathlib.Path('/proc/net/if_inet6').exists())
    if guard.is_symlink() or (guard.exists() and guard.read_text()!=expected):
        raise SystemExit('Existing default web listener differs from DKBOX')
    if not guard.exists():
        with guard.open('x') as out:
            out.write(expected)
    cfg.write_text(http)
    run('nginx','-t');run('systemctl','reload','nginx')
    domains=[value for host in [NODE['site'],NODE['address'],NODE.get('dns_host')] if host for value in ('-d',host)]
    run('certbot','certonly','--webroot','-w',str(root),'--cert-name','dkbox-'+NODE['node'],*domains,'--non-interactive','--agree-tos','--register-unsafely-without-email')
    tls='server {\n    listen 127.0.0.1:8443 ssl;\n    http2 on;\n    server_name __COVER_HOST__ __DIAL_HOSTS__;\n    ssl_certificate /etc/letsencrypt/live/__CERT_NAME__/fullchain.pem;\n    ssl_certificate_key /etc/letsencrypt/live/__CERT_NAME__/privkey.pem;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    location ~* ^/(admin|dashboard|weblog|stats|settings|passwd)(/|$) { return 404; }\n    location / {\n        proxy_pass http://127.0.0.1:9118;\n        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-Proto https;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $remote_addr;\n    }\n}\n'
    tls=tls.replace('__COVER_HOST__',NODE['site']).replace('__DIAL_HOSTS__',NODE['address']+(' '+NODE['dns_host'] if NODE.get('dns_host') else '')).replace('__CERT_NAME__','dkbox-'+NODE['node'])
    # Compatible with Ubuntu 24 nginx as well as newer releases.
    tls=tls.replace('listen 127.0.0.1:8443 ssl;','listen 127.0.0.1:8443 ssl http2;').replace('    http2 on;\n','')
    cfg.write_text(http+tls);run('nginx','-t');run('systemctl','reload','nginx')
    ctx=ssl.create_default_context();ctx.set_alpn_protocols(['h2'])
    with socket.create_connection(('127.0.0.1',8443),10) as s:
        with ctx.wrap_socket(s,server_hostname=NODE['site']) as t:
            assert t.version()=='TLSv1.3' and t.selected_alpn_protocol()=='h2'
    hook=pathlib.Path('/etc/letsencrypt/renewal-hooks/deploy/dkbox-nginx')
    hook.write_text('#!/bin/sh\nnginx -t && systemctl reload nginx\n');hook.chmod(0o755)
    print('Local Lampac TLS ready; Xray not started')

if __name__=='__main__':main()
