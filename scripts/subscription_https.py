"""Opt-in HTTPS publication of an already running subscription replica.

DNS-01 avoids moving the common A/AAAA record to each certificate applicant.
Only a dedicated new vhost is changed; public 443 stays owned by Xray.
"""
import argparse
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import uuid
import time

from cluster_native import atomic, safe
from node_config import validate_node, load_node
from subscription_replica_site import render

FRONT='etc/nginx/conf.d/29-dkbox2-subscription.conf'
HOOK='etc/letsencrypt/renewal-hooks/deploy/dkbox2-subscription-nginx'
HOOK_BODY=b'#!/bin/sh\nset -eu\n/usr/sbin/nginx -t\n/bin/systemctl reload nginx\n'


def run(args):
    return subprocess.run(args,check=True,capture_output=True,timeout=300)


def credentials(path):
    path=Path(path)
    if not path.is_absolute() or path.is_symlink() or not path.is_file() or path.stat().st_mode&0o077:
        raise ValueError('Нужен приватный файл Certbot Cloudflare с правами 600')
    if path.stat().st_size>4096:
        raise ValueError('Некорректный файл доступа к DNS')
    text=path.read_text()
    lines=[x.strip() for x in text.splitlines() if x.strip() and not x.lstrip().startswith('#')]
    if len(lines)!=1 or not re.fullmatch(r'dns_cloudflare_api_token\s*=\s*[^\s]+',lines[0]):
        raise ValueError('Нужен ограниченный API-токен DNS, не Global API Key')
    return path


@contextmanager
def locked(root):
    import fcntl
    path=safe(root,'var/lib/dkbox2/cluster/https.lock')
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with path.open('a') as handle:
        fcntl.flock(handle,fcntl.LOCK_EX)
        yield


def check_certificate(host,command=run):
    base='/etc/letsencrypt/live/'+host+'/'
    value=command(['openssl','x509','-in',base+'fullchain.pem','-noout','-checkhost',host]).stdout
    if b'does match certificate' not in value:
        raise ValueError('Сертификат не соответствует имени подписки')
    command(['openssl','x509','-in',base+'fullchain.pem','-noout','-checkend','604800'])
    cert=command(['openssl','x509','-in',base+'fullchain.pem','-pubkey','-noout']).stdout
    key=command(['openssl','pkey','-in',base+'privkey.pem','-pubout']).stdout
    if cert!=key:raise ValueError('Ключ и сертификат не совпадают')


class LocalHTTPS(http.client.HTTPSConnection):
    def connect(self):
        sock=socket.create_connection(('127.0.0.1',self.port),5)
        try:self.sock=self._context.wrap_socket(sock,server_hostname=self.host)
        except BaseException:sock.close();raise


def probe(node,port,key,expected):
    conn=LocalHTTPS(node['subscription_address'],port,timeout=5,context=ssl.create_default_context())
    try:
        conn.request('GET','/_dkbox/replica-health',headers={'Authorization':'Bearer '+key})
        response=conn.getresponse();data=response.read(32769)
        if response.status!=200 or len(data)>32768:raise ValueError('Адаптер не прошёл HTTPS-проверку')
        value=json.loads(data)
        if value.get('node')!=node['node'] or value.get('state')!=expected:
            raise ValueError('HTTPS ведёт на другую ноду или версию подписок')
        for path in ('/geo/geosite.dat','/geo/geoip.dat'):
            conn.request('HEAD',path);response=conn.getresponse();response.read()
            if response.status!=200 or int(response.getheader('Content-Length','0'))<=0:
                raise ValueError('Геофайлы подписки недоступны')
        conn.request('GET','/');response=conn.getresponse();response.read(1048576)
        if response.status!=(302 if node.get('subscription_lampac_redirect') else 200 if node.get('subscription_website') else 404):
            raise ValueError('Неверное назначение корня сайта')
        conn.close()
        # A public health endpoint must not disclose state without its credential.
        conn=LocalHTTPS(node['subscription_address'],port,timeout=5,context=ssl.create_default_context())
        conn.request('GET','/_dkbox/replica-health');response=conn.getresponse();response.read()
        if response.status!=404:raise ValueError('Служебное состояние раскрывается без ключа')
    finally:conn.close()


def install(node,credential_file,expected,root=Path('/'),command=run,verify=probe,certcheck=check_certificate):
    validate_node(node)
    if credential_file is not None:credential_file=credentials(credential_file)
    root=Path(root)
    with locked(root):
        cover=safe(root,'etc/nginx/conf.d/dkbox-local-cover.conf').read_text()
        candidate=render(node,cover)
        port=int(re.findall(rb'listen 127\.0\.0\.1:(\d+) ssl;',candidate)[0])
        front=safe(root,FRONT);hook=safe(root,HOOK)
        if front.exists() and front.read_bytes()!=candidate:
            raise ValueError('Существующий сайт отличается; нужна отдельная миграция')
        if hook.exists() and hook.read_bytes()!=HOOK_BODY:
            raise ValueError('Существующий обработчик продления сохранён')
        if node.get('subscription_website') and not safe(root,'var/www/dkbox2-subscription/index.html').is_file():
            raise ValueError('Материалы сайта ещё не подготовлены')
        key=safe(root,'etc/dkbox2/cluster-health.key').read_text().strip()
        if not 32<=len(key)<=128:raise ValueError('Служебный ключ не подготовлен')
        # Never adopt another active vhost for this hostname.
        for path in safe(root,'etc/nginx').rglob('*'):
            if path==front or not path.is_file():continue
            for names in re.findall(r'(?m)^\s*server_name\s+([^;]+);',path.read_text(errors='ignore')):
                if node['subscription_address'] in names.split():
                    raise ValueError('Имя уже используется другим vhost')
        transaction=safe(root,'var/lib/dkbox2/cluster/https/'+uuid.uuid4().hex)
        transaction.mkdir(parents=True,mode=0o700)
        before=front.read_bytes() if front.exists() else None
        if before is not None:atomic(transaction/'vhost.before',before)
        def state(value):atomic(transaction/'state.json',json.dumps({'state':value,'host':node['subscription_address']}).encode())
        state('certificate')
        if credential_file is not None:
            command(['certbot','certonly','--dns-cloudflare','--dns-cloudflare-credentials',str(credential_file),
                     '--dns-cloudflare-propagation-seconds','60','--cert-name',node['subscription_address'],
                     '-d',node['subscription_address'],'--non-interactive','--agree-tos','--register-unsafely-without-email'])
        certcheck(node['subscription_address'],command)
        state('publishing')
        from reissue_install import provision
        undo_gateway=provision(root,command)
        try:
            atomic(front,candidate);front.chmod(0o644)
            command(['nginx','-t']);command(['systemctl','reload','nginx'])
            # A graceful reload can leave old TLS workers accepting briefly.
            for attempt in range(12):
                try:
                    verify(node,port,key,expected)
                    break
                except (ssl.SSLCertVerificationError,ConnectionError):
                    if attempt==11:raise
                    time.sleep(0.25)
            if not hook.exists():atomic(hook,HOOK_BODY);hook.chmod(0o755)
            command(['systemctl','enable','--now','certbot.timer'])
            state('local_https_verified')
            return {'state':'local_https_verified','external_443_check_required':True,
                    'dns_changed':False,'vpn_restarted':False,'journal':str(transaction)}
        except BaseException:
            state('rolling_back')
            if front.exists() and front.read_bytes()!=candidate:
                state('conflict');raise ValueError('Сайт изменён извне; откат требует проверки') from None
            if before is None:front.unlink(missing_ok=True)
            else:atomic(front,before);front.chmod(0o644)
            command(['nginx','-t']);command(['systemctl','reload','nginx'])
            undo_gateway()
            state('rolled_back')
            raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--credentials',type=Path,required=True)
    p.add_argument('--apply',action='store_true');args=p.parse_args()
    node=load_node();credentials(args.credentials)
    if not args.apply:
        print(json.dumps({'hostname':node.get('subscription_address'),'dns_method':'dns-01','vpn_restart':False}));return
    if os.geteuid()!=0:raise ValueError('Нужны права администратора')
    from cluster_menu import settings,local
    current=local(settings(),'status')
    print(json.dumps(install(node,args.credentials,current['state'])))


if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('HTTPS не применён или требует восстановления; проверьте приватный журнал этапа.') from None
