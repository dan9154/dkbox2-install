#!/usr/bin/env python3
"""Add a parallel cover hostname; retain old SNI, VPN settings and client links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import time


def command(args,log=None):
    result=subprocess.run(args,capture_output=True,timeout=300)
    if log is not None:
        with log.open('ab') as out:out.write(result.stdout+result.stderr)
    if result.returncode:raise ValueError('Command failed: '+args[0])
    return result.stdout


def atomic(path,data):
    temp=path.with_name(path.name+'.stage-new')
    with temp.open('wb') as out:out.write(data);out.flush();os.fsync(out.fileno())
    temp.chmod(0o644);os.replace(temp,path)


def candidate(original,host,cert):
    text=original.decode()
    if not re.search(r'listen 127\.0\.0\.1:8443 ssl',text) or not re.search(r'listen 127\.0\.0\.1:18443 ssl',text):
        raise ValueError('Unsupported local HTTPS layout')
    count=0
    def names(match):
        nonlocal count
        values=match[2].split()
        if values==['_']:return match[0]
        if any(not re.fullmatch(r'[a-z0-9.-]+',x) for x in values):raise ValueError('Complex names require manual migration')
        count+=1
        return match[1]+' '.join(dict.fromkeys([*values,host]))+';'
    text=re.sub(r'(?m)^(\s*server_name\s+)([^;]+);',names,text)
    if count!=2:raise ValueError('Expected exactly HTTP and HTTPS cover names')
    text,n=re.subn(r'(?m)^(\s*ssl_certificate\s+)[^;]+;',lambda m:m[1]+'/etc/letsencrypt/live/'+cert+'/fullchain.pem;',text)
    if n!=1:raise ValueError('Ambiguous cover certificate')
    text,n=re.subn(r'(?m)^(\s*ssl_certificate_key\s+)[^;]+;',lambda m:m[1]+'/etc/letsencrypt/live/'+cert+'/privkey.pem;',text)
    if n!=1:raise ValueError('Ambiguous cover private key')
    return text.encode()


def main():
    p=argparse.ArgumentParser();p.add_argument('--host',required=True);p.add_argument('--apply',action='store_true');args=p.parse_args()
    host=args.host
    if not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*\.[a-z]{2,}',host):raise ValueError('Invalid hostname')
    node=json.loads(Path('/opt/dkbox2/config/node.json').read_text())
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}',node['node']):raise ValueError('Invalid node identity')
    cover=Path('/etc/nginx/conf.d/dkbox-local-cover.conf');original=cover.read_bytes()
    cert='dkbox-next-'+node['node'];desired=candidate(original,host,cert)
    if not args.apply:print(json.dumps({'node':node['node'],'new_host':host,'old_names_retained':True,'xray_restart':False}));return
    if os.geteuid()!=0:raise ValueError('Root required')
    import fcntl
    with open('/run/dkbox-domain-stage.lock','w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        addresses={x[4][0] for x in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
        if addresses!={node['ipv4']}:raise ValueError('New DNS must point only to this node IPv4')
        acme=cover.parent/'28-dkbox-domain-stage.conf'
        if acme.exists():raise ValueError('Unfinished staging file; inspect before retry')
        effective=command(['nginx','-T']).decode()
        if any(host in names.split() for names in re.findall(r'(?m)^\s*server_name\s+([^;]+);',effective)):
            raise ValueError('New hostname already served; inspect existing stage')
        before_vpn=Path('/etc/dkbox-xray/server.json').read_bytes()
        before_pid=command(['systemctl','show','dkbox-xray','--property=MainPID','--value']).strip()
        backup=Path('/var/backups/dkbox2/domain-stage')/(time.strftime('%Y%m%d-%H%M%S')+'-'+node['node'])
        backup.mkdir(parents=True,mode=0o700);(backup/'cover.before').write_bytes(original)
        log=backup/'commands.log';log.touch(mode=0o600)
        state=backup/'state.json'
        def mark(value):state.write_text(json.dumps({'state':value,'host':host,'vpn_sha256':hashlib.sha256(before_vpn).hexdigest()}))
        http=('server {\n listen 80;\n server_name '+host+';\n location ^~ /.well-known/acme-challenge/ { root /var/lib/dkbox-acme; }\n location / { return 308 https://'+host+'$request_uri; }\n}\n').encode()
        mark('certificate')
        try:
            atomic(acme,http);command(['nginx','-t'],log);command(['systemctl','reload','nginx'],log)
            domains=sorted(set([host,*re.findall(r'(?m)^\s*server_name\s+([^;]+);',original.decode())[0].split()]))
            command(['certbot','certonly','--webroot','-w','/var/lib/dkbox-acme','--cert-name',cert,
                *[v for d in domains for v in ('-d',d)],'--non-interactive','--agree-tos','--register-unsafely-without-email'],log)
            command(['openssl','x509','-in','/etc/letsencrypt/live/'+cert+'/fullchain.pem','-noout','-checkhost',host],log)
            if cover.read_bytes()!=original:raise ValueError('Cover changed during certificate preparation')
            mark('publishing');atomic(cover,desired);acme.unlink()
            command(['nginx','-t'],log);command(['systemctl','reload','nginx'],log)
            context=ssl.create_default_context()
            for attempt in range(10):
                try:
                    with socket.create_connection(('127.0.0.1',8443),5) as raw:
                        with context.wrap_socket(raw,server_hostname=host) as connection:
                            connection.sendall(('GET / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode())
                            status=connection.recv(4096).split(b'\r\n',1)[0]
                            if not re.match(rb'HTTP/1\.[01] (200|401)\b',status):raise ValueError('Unexpected HTTPS root')
                    break
                except (OSError,ValueError):
                    if attempt==9:raise
                    time.sleep(.5)
            if Path('/etc/dkbox-xray/server.json').read_bytes()!=before_vpn or command(['systemctl','show','dkbox-xray','--property=MainPID','--value']).strip()!=before_pid:
                raise ValueError('VPN state changed externally during staging')
            mark('local_https_verified')
            print(json.dumps({'node':node['node'],'host':host,'local_tls':True,'old_names_retained':True,'xray_unchanged':True,'backup':str(backup)}))
        except BaseException:
            if cover.read_bytes() not in (original,desired):mark('conflict');raise
            atomic(cover,original)
            if acme.exists():
                if acme.read_bytes()!=http:mark('conflict');raise
                acme.unlink()
            command(['nginx','-t'],log);command(['systemctl','reload','nginx'],log);mark('rolled_back');raise


if __name__=='__main__':main()
