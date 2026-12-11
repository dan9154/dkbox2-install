#!/usr/bin/env python3
"""Protect embedded TorrServer API without restarting Xray or replacing users."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import urllib.request
import urllib.error

ROOT=Path(__file__).resolve().parents[1]
def location_block(selector):
    return '''    location %s {
        if ($dkbox_guard_web_banned) { return 403; }
        proxy_pass http://127.0.0.1:9088;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_read_timeout 86400s;
        proxy_buffering off;
    }
''' % selector


LOCATION = ('    # dkbox2-torrserver-permissions\n'
            + location_block('= /ts') + location_block('^~ /ts/'))


def nginx_candidate(text):
    if '# dkbox2-torrserver-permissions' in text:
        # Older installs protected /ts/ only. Nginx then redirects /ts to its
        # internal TLS listener port (18443), breaking Lampa's initial probe.
        old = '    # dkbox2-torrserver-permissions\n' + location_block('^~ /ts/')
        new = text.replace(old, LOCATION)
        if new.count('location = /ts {') != new.count('# dkbox2-torrserver-permissions'):
            raise ValueError('Unrecognized embedded TorrServer locations; refusing guessed modification')
        return new
    lines=text.splitlines(keepends=True);result=[];found=0
    for i,line in enumerate(lines):
        if 'location / {' in line:
            block='';depth=0
            for part in lines[i:]:
                block+=part;depth+=part.count('{')-part.count('}')
                if depth==0:break
            if 'proxy_pass http://127.0.0.1:9118;' in block:
                result.append(LOCATION);found+=1
        result.append(line)
    if not found:raise ValueError('Lampac locations not found; refusing guessed modification')
    return ''.join(result)


def main():
    p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');a=p.parse_args()
    if not a.apply:print('Plan: restrict backend 9085 to loopback; protect /ts API through local proxy; graceful Nginx reload');return
    if os.geteuid()!=0 or ROOT!=Path('/opt/dkbox2'):raise ValueError('Run reviewed repository as root from /opt/dkbox2')
    config=Path('/etc/nginx/conf.d/dkbox-local-cover.conf');old=config.read_text();new=nginx_candidate(old)
    if '$dkbox_guard_web_banned' not in old:raise ValueError('Native web Guard integration required')
    def run(*args,**kw):return subprocess.run(args,check=True,capture_output=True,timeout=60,**kw)
    # Separate table, one fixed backend port; never flush the shared firewall.
    rules=Path('/etc/dkbox2/torrserver-local.nft');rules.parent.mkdir(exist_ok=True)
    nft='add table inet dkbox_ts_local\nadd chain inet dkbox_ts_local input { type filter hook input priority -10; policy accept; }\nflush chain inet dkbox_ts_local input\nadd rule inet dkbox_ts_local input iifname != "lo" tcp dport 9085 drop\n'
    run('nft','-c','-f','-',input=nft.encode());run('nft','-f','-',input=nft.encode());rules.write_text(nft)
    units=Path('/etc/systemd/system')
    (units/'dkbox2-torrserver-local.service').write_text('[Unit]\nDescription=Keep embedded TorrServer backend private\nBefore=lampac.service\nAfter=nftables.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/nft -f /etc/dkbox2/torrserver-local.nft\n[Install]\nWantedBy=multi-user.target\n')
    (units/'lampac-torrserver-guard.service').write_text('[Unit]\nDescription=DKBOX embedded TorrServer API permissions\nAfter=network.target lampac.service\n[Service]\nUser=nobody\nGroup=nogroup\nEnvironment=DKBOX_TS_BACKEND_PORT=9118\nEnvironment=DKBOX_TS_GUARD_PORT=9088\nEnvironment=DKBOX_TS_ROUTE_PREFIX=/ts\nExecStart=/usr/bin/python3 /opt/dkbox2/scripts/torrserver-guard.py\nRestart=on-failure\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\n[Install]\nWantedBy=multi-user.target\n')
    run('systemctl','daemon-reload');run('systemctl','enable','--now','dkbox2-torrserver-local.service','lampac-torrserver-guard.service')
    for attempt in range(20):
        try:
            request=urllib.request.Request('http://127.0.0.1:9088/ts/settings',data=b'{"action":"set"}',headers={'Content-Type':'application/json'})
            try:urllib.request.urlopen(request,timeout=2);raise RuntimeError('Destructive API unexpectedly accepted')
            except urllib.error.HTTPError as e:
                if e.code!=403:raise
            break
        except OSError:
            if attempt==19:raise
            time.sleep(1)
    backup=Path('/root/dkbox2-ts-protection-'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime()));backup.mkdir(mode=0o700);shutil.copy2(config,backup/config.name)
    try:
        from native_transaction import atomic
        atomic(config,new.encode(),config.stat());run('nginx','-t');run('systemctl','reload','nginx')
    except BaseException:
        shutil.copy2(backup/config.name,config);run('nginx','-t');run('systemctl','reload','nginx');raise
    print(json.dumps({'backend_firewall':True,'api_permissions':True,'nginx_checked':True,'xray_restarted':False,'backup':str(backup)}))


if __name__=='__main__':main()
