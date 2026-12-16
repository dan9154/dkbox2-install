#!/usr/bin/env python3
"""Install service-scoped login protection; preserve media and VPN credentials."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
UNIT='dkbox2-media-guard.service'
LOCATION='''
    location = /_dkbox_media_check {
        internal;
        access_log off;
        proxy_pass http://127.0.0.1:9019/check;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-DKBOX-Service $dkbox_media_service;
        proxy_set_header X-DKBOX-Client-IP $remote_addr;
        proxy_set_header X-DKBOX-URI $request_uri;
        proxy_set_header Authorization $http_authorization;
        proxy_set_header Cookie $http_cookie;
        proxy_connect_timeout 2s;
        proxy_read_timeout 4s;
    }
'''
SERVICE='''[Unit]
Description=DKBOX Guard - media login protection
After=network.target
[Service]
DynamicUser=yes
StateDirectory=dkbox2-media-guard
StateDirectoryMode=0700
UMask=0077
ExecStart=/usr/bin/python3 /opt/dkbox2/scripts/media_auth_guard.py
Restart=on-failure
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_UNIX
CapabilityBoundingSet=
MemoryMax=128M
TasksMax=96
[Install]
WantedBy=multi-user.target
'''


def candidate(text, lampac_closed=True):
    """Only exact known media upstreams; no subscription/DNS/Xray locations."""
    if 'auth_request /_dkbox_media_check;' in text:
        if LOCATION.strip() not in text:raise ValueError('Неизвестная версия защиты медиасервисов')
    elif '/_dkbox_media_check' in text:raise ValueError('Служебный путь уже занят')
    if not lampac_closed:
        # A public masking site has no password to brute-force. In particular,
        # stale account_email cookies must never turn public visits into bans.
        text=re.sub(r'[ \t]*set \$dkbox_media_service lampac;\n[ \t]*auth_request /_dkbox_media_check;\n','',text)
    ports='9118|9087|9088' if lampac_closed else '9087|9088'
    proxy=re.compile(r'([ \t]*)proxy_pass http://127\.0\.0\.1:('+ports+r');')
    # Find whole server blocks with a brace-aware lexer, excluding quoted text.
    stripped=re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|#[^\n]*',lambda m:' '*len(m[0]),text)
    edits=[]
    for m in re.finditer(r'(?m)^\s*server\s*\{',stripped):
        start=m.start();opening=stripped.find('{',start);depth=1;end=opening+1
        while end<len(stripped) and depth:
            depth+=(stripped[end]=='{')-(stripped[end]=='}');end+=1
        if depth:raise ValueError('Незавершённый server Nginx')
        block=text[start:end]
        if not proxy.search(block):
            if LOCATION in block and 'auth_request /_dkbox_media_check;' not in block:
                edits.append((start,end,block.replace(LOCATION,'')))
            continue
        if 'real_ip_header proxy_protocol;' not in block or 'set_real_ip_from 127.0.0.1;' not in block:
            raise ValueError('Сначала подтвердите исходный IP в Nginx; защита не применена')
        def guarded(match):
            indent=match[1];service={'9118':'lampac','9087':'torrserver','9088':'embedded'}[match[2]]
            scope=block[block.rfind('location',0,match.start()):match.start()]
            if 'auth_request /_dkbox_media_check;' in scope:
                if 'set $dkbox_media_service '+service+';' not in scope:raise ValueError('Неверный тип защиты сервиса')
                return match[0]
            prefix='' if not block[block.rfind('\n',0,match.start())+1:match.start()].strip() else '\n'
            return (prefix+indent+'set $dkbox_media_service '+service+';\n'+indent+'auth_request /_dkbox_media_check;\n'+match[0])
        updated=proxy.sub(guarded,block)
        if LOCATION.strip() not in updated:updated=updated[:-1]+LOCATION+'}'
        edits.append((start,end,updated))
    for start,end,updated in reversed(edits):text=text[:start]+updated+text[end:]
    return text


def run(*args):return subprocess.run(args,check=True,capture_output=True,timeout=60)


def health(port=9019):
    with urllib.request.urlopen(f'http://127.0.0.1:{port}/health',timeout=2) as r:
        if r.status!=204:raise OSError('Guard health failed')
        return r.headers.get('X-DKBOX-Media-Policy','legacy')


def wait_health(port,revision):
    for i in range(50):
        try:
            if health(port)==revision:return
        except OSError:pass
        time.sleep(.2)
    raise OSError('Новая защита не подтвердила готовность')


def rolling_upgrade(backup,conf_dir=Path('/etc/nginx/conf.d'),unit_dir=Path('/etc/systemd/system')):
    """Keep an authenticated listener serving Nginx throughout the upgrade.

    Both processes use the same DynamicUser name, WAL state and HMAC key.
    If the primary cannot start, retain the healthy secondary and its routes.
    Never fail-open or restart a protected application / VPN process.
    """
    from media_auth_guard import REVISION
    from native_transaction import atomic
    if health()==REVISION:return False
    temporary='dkbox2-media-guard-upgrade.service'
    unit=unit_dir/temporary
    if unit.exists():raise ValueError('Сначала завершите предыдущее обновление защиты')
    paths={p:p.read_bytes() for p in conf_dir.glob('*.conf') if b'http://127.0.0.1:9019/check' in p.read_bytes()}
    for i,(p,data) in enumerate(paths.items()):(backup/f'rolling-{i}.conf').write_bytes(data)
    (backup/'rolling-paths.json').write_text(json.dumps([str(p) for p in paths]))
    alternate=SERVICE.replace('DynamicUser=yes','DynamicUser=yes\nUser=dkbox2-media-guard\nEnvironment=DKBOX_MEDIA_PORT=9029')
    atomic(unit,alternate.encode());unit.chmod(0o644)
    switched=False
    try:
        run('systemctl','daemon-reload');run('systemctl','start',temporary)
        wait_health(9029,REVISION)
        for p,data in paths.items():atomic(p,data.replace(b'127.0.0.1:9019/check',b'127.0.0.1:9029/check'),p.stat())
        run('nginx','-t');run('systemctl','reload','nginx');switched=True
        # Old Nginx workers can still have auth subrequests to the primary.
        time.sleep(5)
        run('systemctl','restart',UNIT);wait_health(9019,REVISION)
        for p,data in paths.items():atomic(p,data,p.stat())
        run('nginx','-t');run('systemctl','reload','nginx');switched=False
        time.sleep(5)
    except BaseException:
        if switched:
            # Keep 9029 alive and enable recovery after a host restart.
            for p,data in paths.items():atomic(p,data.replace(b'127.0.0.1:9019/check',b'127.0.0.1:9029/check'),p.stat())
            run('nginx','-t');run('systemctl','reload','nginx')
            run('systemctl','enable',temporary)
            raise RuntimeError('Защита обслуживает запросы на резервном процессе; требуется завершение обновления')
        for p,data in paths.items():atomic(p,data,p.stat())
        run('nginx','-t');run('systemctl','reload','nginx')
        run('systemctl','stop',temporary);unit.unlink();run('systemctl','daemon-reload')
        raise
    run('systemctl','stop',temporary);unit.unlink();run('systemctl','daemon-reload')
    return True


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--apply',action='store_true');a=p.parse_args()
    lampac=Path('/opt/lampac/init.conf')
    lampac_closed=json.loads(lampac.read_text()).get('accsdb',{}).get('enable',False) if lampac.exists() else False
    if type(lampac_closed) is not bool:raise ValueError('Неизвестный режим авторизации Lampac')
    paths=list(Path('/etc/nginx/conf.d').glob('*.conf'))
    changes={path:candidate(path.read_text(),lampac_closed) for path in paths}
    changes={path:text for path,text in changes.items() if text!=path.read_text()}
    if not a.apply:
        print(json.dumps({'vhosts_to_protect':len(changes),'restart_xray':False,'credentials_changed':False}));return
    if os.geteuid()!=0 or ROOT!=Path('/opt/dkbox2'):raise ValueError('Требуется root и проверенный /opt/dkbox2')
    os.umask(0o077)
    if b'--with-http_auth_request_module' not in run('nginx','-V').stderr:raise ValueError('Nginx без auth_request: применение остановлено')
    unit=Path('/etc/systemd/system')/UNIT
    old_unit=unit.read_bytes() if unit.exists() else None
    active=subprocess.run(['systemctl','is-active','--quiet',UNIT]).returncode==0
    backup=Path('/var/backups/dkbox2-media-guard')/str(time.time_ns());backup.mkdir(parents=True,mode=0o700)
    for i,path in enumerate(changes):shutil.copy2(path,backup/str(i))
    (backup/'paths.json').write_text(json.dumps([str(p) for p in changes]))
    if old_unit is not None:(backup/'unit.before').write_bytes(old_unit)
    from native_transaction import atomic
    try:
        atomic(unit,SERVICE.encode());unit.chmod(0o644)
        run('systemctl','daemon-reload');run('systemctl','enable','--now',UNIT)
        if active:rolling_upgrade(backup)
        for i in range(30):
            try:
                with urllib.request.urlopen('http://127.0.0.1:9019/health',timeout=2) as r:
                    if r.status!=204:raise OSError('Guard health failed')
                break
            except OSError:
                if i==29:raise
                time.sleep(.2)
        for path,text in changes.items():atomic(path,text.encode(),path.stat())
        run('nginx','-t');run('systemctl','reload','nginx')
    except BaseException:
        for i,path in enumerate(changes):shutil.copy2(backup/str(i),path)
        if old_unit is None:unit.unlink(missing_ok=True)
        else:atomic(unit,old_unit);unit.chmod(0o644)
        run('nginx','-t');run('systemctl','reload','nginx')
        if not active:subprocess.run(['systemctl','disable','--now',UNIT],capture_output=True,timeout=30)
        run('systemctl','daemon-reload');raise
    print(json.dumps({'media_login_protection':True,'vhosts_changed':len(changes),'xray_restarted':False,'backup':str(backup)}))


if __name__=='__main__':main()
