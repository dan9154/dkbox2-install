#!/usr/bin/env python3
"""Fresh local diagnostics. No restarts, policy changes or credential output."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import time
import urllib.request

ROOT=Path('/opt/dkbox2/scripts')


def command(args,timeout=20):
    result=subprocess.run(args,capture_output=True,timeout=timeout,
        env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))
    if result.returncode:raise RuntimeError('Check failed')
    return result.stdout


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError('Local health redirect refused')


def http(url):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    request=urllib.request.Request(url,headers={'User-Agent':'DKBOX-local-health','Accept':'application/json'})
    with opener.open(request,timeout=10) as response:
        if response.status!=200:raise ValueError('Unexpected HTTP status')
        body=response.read(8*1024*1024+1)
    if len(body)>8*1024*1024:raise ValueError('Response too large')
    return body


def subscription(url):
    data=json.loads(http(url))
    if isinstance(data,dict):data=[data]
    if not isinstance(data,list) or not data or any(not isinstance(p,dict) or not p.get('outbounds') or not p.get('inbounds') for p in data):raise ValueError('Invalid Xray subscription')
    return {'profiles':len(data)}


def probe(identifier,label,source,operation):
    start=time.monotonic()
    item={'id':identifier,'label':label,'source':source,'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    try:
        details=operation();item.update(ok=details.get('verified',True) if isinstance(details,dict) else True,details=details if isinstance(details,dict) else {})
    except Exception as error:
        # stderr/URL/exception messages may contain subscription paths or UUIDs.
        item.update(ok=False,error_type=type(error).__name__)
    item['elapsed_ms']=round((time.monotonic()-start)*1000)
    return item


def report():
    checks=[]
    def add(identifier,label,source,operation):checks.append(probe(identifier,label,source,operation))
    for service in ('dkbox-xray','nginx','lampac','dkbox2-subscription','fail2ban','dkbox-guard-collect.timer','dkbox-guard-audit.timer'):
        add('service:'+service,service,'systemd: is-active',lambda s=service:command(['systemctl','is-active','--quiet',s]))
    add('xray-config','Конфигурация Xray','установленное ядро: run -test',lambda:command(['/usr/local/lib/dkbox-xray/xray','run','-test','-c','/etc/dkbox-xray/server.json']))
    add('nginx-config','Конфигурация Nginx','nginx -t',lambda:command(['nginx','-t']))
    add('fail2ban-config','Конфигурация Fail2Ban','fail2ban-client -t',lambda:command(['fail2ban-client','-t']))
    add('lampac-http','Ответ Lampac','HTTP loopback:9118',lambda:http('http://127.0.0.1:9118/'))
    def sub():
        path=json.loads(Path('/etc/dkbox-xray/subscription.json').read_text())['path']
        if not isinstance(path,str) or not path.startswith('/') or any(c in path for c in ('?','#','\r','\n')):raise ValueError('Invalid owner path')
        return subscription('http://127.0.0.1:2097'+path+'?format=json')
    add('subscription-json','Выдача подписки JSON','HTTP loopback:2097; путь скрыт',sub)
    def guard():
        data=json.loads(command(['/usr/local/bin/dkbox-guard','enforcement','--action','status']))
        return {'verified':data.get('active') is True,**{key:data.get(key) for key in ('active','persistent','automatic_bans')}}
    add('guard','Исполнитель Guard','Guard: enforcement status (режим показан отдельно)',guard)
    if Path('/etc/dkbox2-dns/config.json').is_file():
        add('service:dkbox2-dns','OxiDNS','systemd: is-active',lambda:command(['systemctl','is-active','--quiet','dkbox2-dns']))
        def dns():
            data=json.loads(command(['python3',str(ROOT/'dns-health.py')],40))
            if not data.get('ok'):raise ValueError('DNS probe failed')
            return {key:data.get(key) for key in ('checked_at','local_doh','dot_tls')}
        add('dns-query','Реальные запросы DoH и DoT','локальный OxiDNS + TLS-проверка',dns)
    return {'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'ok':all(c['ok'] for c in checks),
            'scope':'local configuration, services and application probes; not external VPN traffic or failover acceptance',
            'checks':checks,'configuration_modified':False,'services_restarted':False}


if __name__=='__main__':
    import argparse
    argparse.ArgumentParser(description=__doc__).parse_args()
    if os.geteuid()!=0:raise PermissionError('Local root diagnostics required')
    result=report();print(json.dumps(result,ensure_ascii=False))
    # A failed check is still a valid diagnostic response, not a lost RPC result.
