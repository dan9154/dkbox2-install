#!/usr/bin/env python3
"""Add a compatible HTTPS alias to an existing TorrServer or root redirect."""
import argparse
import json
import os
from pathlib import Path
import re
import socket
import time
from domain_transition import hostname, service_candidate
import native_transaction as tx


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kind',choices=['torrserver','root'],required=True)
    p.add_argument('--old',required=True);p.add_argument('--new',required=True)
    p.add_argument('--redirect');p.add_argument('--apply',action='store_true')
    a=p.parse_args()
    for host in (a.old,a.new):hostname(host)
    if (a.kind=='root') != bool(a.redirect):raise ValueError('Root migration requires a redirect target')
    target=Path('/etc/nginx/conf.d')/('25-dkbox2-torrserver.conf' if a.kind=='torrserver' else '26-dkbox2-root-alias.conf')
    original=target.read_bytes();desired=service_candidate(original,a.old,a.new,a.new,a.redirect)
    if not a.apply:print(json.dumps({'service':a.kind,'alias':a.new,'old_retained':a.old}));return
    if os.geteuid()!=0:raise ValueError('Root required')
    import fcntl
    with open('/run/dkbox-domain-stage.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        node=json.loads(Path('/opt/dkbox2/config/node.json').read_text())
        if {v[4][0] for v in socket.getaddrinfo(a.new,443,type=socket.SOCK_STREAM)}!={node['ipv4']}:raise ValueError('DNS mismatch')
        acme=target.parent/'28-dkbox-domain-stage.conf'
        if acme.exists():raise ValueError('Previous ACME stage exists')
        effective=tx.run(['nginx','-T']).stdout.decode()
        if any(a.new in s.split() for s in re.findall(r'(?m)^\s*server_name\s+([^;]+);',effective)):raise ValueError('Alias already served')
        backup=Path('/var/backups/dkbox2/domain-stage')/(time.strftime('%Y%m%d-%H%M%S')+'-'+a.kind)
        backup.mkdir(mode=0o700,parents=True)
        tx.atomic(backup/'before.conf',original);tx.atomic(backup/'after.conf',desired)
        http=('server {\n listen 80;\n server_name '+a.new+';\n location ^~ /.well-known/acme-challenge/ { root /var/lib/dkbox-acme; }\n location / { return 404; }\n}\n').encode()
        receipt={'state':'preparing','target':str(target),'new_host':a.new,'old_retained':a.old}
        def mark(state):receipt['state']=state;tx.atomic(backup/'state.json',json.dumps(receipt).encode())
        mark('preparing')
        try:
            tx.atomic(acme,http);acme.chmod(0o644)
            tx.run(['nginx','-t']);tx.run(['systemctl','reload','nginx'])
            import subprocess
            r=subprocess.run(['certbot','certonly','--webroot','-w','/var/lib/dkbox-acme','--cert-name',a.new,'-d',a.old,'-d',a.new,
                              '--non-interactive','--agree-tos','--register-unsafely-without-email'],capture_output=True,timeout=300)
            tx.atomic(backup/'acme.log',r.stdout+r.stderr)
            if r.returncode:raise ValueError('Certificate issuance failed; inspect private log')
            if target.read_bytes()!=original:raise ValueError('Service changed during preparation')
            tx.atomic(target,desired,target.stat());acme.unlink()
            tx.run(['nginx','-t']);tx.run(['systemctl','reload','nginx'])
            time.sleep(1)
            if a.kind=='torrserver':
                import torrserver_native as ts
                from torrserver_https import check,cover_port
                registry=ts.load();owner=registry['owner']
                port=cover_port(Path('/etc/nginx/conf.d/dkbox-local-cover.conf').read_text())
                checks={host:check('127.0.0.1',port,host,owner,registry['users'][owner]) for host in (a.old,a.new)}
                receipt['checks']=checks
            else:
                import http.client,ssl
                for host in (a.old,a.new):
                    with socket.create_connection(('127.0.0.1',8443),10) as raw:
                        with ssl.create_default_context().wrap_socket(raw,server_hostname=host) as stream:
                            stream.sendall(('GET / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode())
                            response=http.client.HTTPResponse(stream);response.begin()
                            if response.status!=308 or response.getheader('Location')!='https://'+a.redirect+'/':raise ValueError('Root redirect verification failed')
                receipt['redirect_verified']=True
            mark('verified');print(json.dumps({**receipt,'backup':str(backup)}))
        except BaseException:
            if target.read_bytes() not in (original,desired):mark('conflict');raise
            tx.atomic(target,original,target.stat())
            if acme.exists():
                if acme.read_bytes()!=http:mark('conflict');raise
                acme.unlink()
            tx.run(['nginx','-t']);tx.run(['systemctl','reload','nginx']);mark('rolled_back');raise


if __name__=='__main__':main()
