#!/usr/bin/env python3
"""Apply fresh-node policy and standalone subscription after verified geodata preparation."""
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import subprocess
import datetime
from node_config import load_node
from deployment_routing import routing_policy

def run(*args, **kw):
    return subprocess.run(args,check=True,capture_output=True,text=True,**kw).stdout

def nginx_capacity(text):
    """Raise only the stock Ubuntu limits when serving many relay checks."""
    import re
    pattern = r'(?m)^([ \t]*)worker_connections[ \t]+768;'
    if len(re.findall(pattern, text)) != 1 or re.search(r'(?m)^\s*worker_rlimit_nofile\b', text):
        return text
    return 'worker_rlimit_nofile 16384;\n' + re.sub(pattern, r'\g<1>worker_connections 8192;', text)


def main():
    node=load_node(required=True)
    os.umask(0o077)
    base=Path('/etc/dkbox-xray');cfg=base/'server.json'
    if subprocess.run(['systemctl','is-active','--quiet','dkbox-xray']).returncode==0:
        raise SystemExit('Fresh-node policy refuses an active Xray')
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S')
    backup=Path('/root/dkbox2-policy-backups')/stamp;backup.mkdir(parents=True,mode=0o700)
    shutil.copy2(cfg,backup/'server.json')
    c=json.loads(cfg.read_text())
    assert c['inbounds'][0]['streamSettings']['realitySettings']['target']=='127.0.0.1:8443'
    c['inbounds'][0]['sniffing']={'enabled':True,'destOverride':['http','tls','quic'],'routeOnly':True}
    c['dns']={'servers':[{'address':'https://1.1.1.1/dns-query','timeoutMs':3000},{'address':'https://8.8.8.8/dns-query','timeoutMs':3000}],
              'enableParallelQuery':False,'disableFallback':False,'tag':'server-dns'}
    c['routing']={'domainStrategy':'IPIfNonMatch','rules':[
      {'type':'field','inboundTag':['server-dns'],'outboundTag':'direct'},
      {'type':'field','ip':['geoip:private'],'outboundTag':'block'},
      {'type':'field','protocol':['bittorrent'],'outboundTag':'block'},
      {'type':'field','network':'tcp','port':'25,465,587','outboundTag':'block'},
      {'type':'field','domain':['domain:'+z for z in node['own_zones']],'outboundTag':'direct'},
      {'type':'field','domain':routing_policy()['FOREIGN_DOMAINS'],'outboundTag':'block'},
      {'type':'field','ip':routing_policy()['FOREIGN_IP'],'outboundTag':'block'}]}
    if node.get('routing_region','ru' if node['node']=='ru' else 'foreign')=='ru':
        # A fresh RU entry must never send recognized YouTube directly.
        c['dns']['servers'].insert(0,{'address':'https://77.88.8.8/dns-query','timeoutMs':3000})
        for rule in c['routing']['rules'][-2:]:
            rule['outboundTag']='direct'
        c['routing']['rules'].extend([
          {'type':'field','network':'tcp','port':'443','ip':['1.1.1.1/32','8.8.8.8/32'],'outboundTag':'direct'},
          {'type':'field','domain':['geosite:youtube'],'outboundTag':'direct'},
          {'type':'field','network':'tcp,udp','outboundTag':'block'}])
        if '--warp-video' in sys.argv[1:]:
            from server_routing import prepare_fresh_ru
            prepare_fresh_ru(c)
        elif node.get('server_routing','ondemand')=='standard':
            from server_routing import YOUTUBE
            c['routing']['rules'][-2].update(domain=list(YOUTUBE),outboundTag='block')
    candidate=backup/'candidate.json';candidate.write_text(json.dumps(c,indent=2));candidate.chmod(0o600)
    env={**os.environ,'XRAY_LOCATION_ASSET':'/var/lib/dkbox2/geo/current'}
    run('/usr/local/lib/dkbox-xray/xray','run','-test','-c',str(candidate),env=env)
    drop=Path('/etc/systemd/system/dkbox-xray.service.d/geodata.conf')
    drop.parent.mkdir(parents=True,exist_ok=True)
    extra = ''
    if node.get('server_routing','ondemand') == 'ondemand':
        import server_routing
        compiled = backup/'effective.json'
        server_routing.render(candidate, compiled)
        run('/usr/local/lib/dkbox-xray/xray','run','-test','-c',str(compiled),env=env)
        server_routing.provision_video6()
        extra = server_routing.VIDEO6_CREDENTIAL+'\n'+server_routing.SERVICE
    import dual_links
    extra += dual_links.service('%t/dkbox-xray-routing/server.json' if extra else '%d/server.json')
    drop.write_text('[Service]\nEnvironment=XRAY_LOCATION_ASSET=/var/lib/dkbox2/geo/current\n'+extra)
    # Fail closed: stop the service if external acceptance is interrupted.
    rollback=backup/'rollback.sh'
    rollback.write_text('#!/bin/sh\nsystemctl disable --now dkbox-xray\n')
    rollback.chmod(0o700)
    from install_safety import rollback_window,timer_command
    run('systemd-run','--unit=dkbox2-policy-rollback','--on-active='+rollback_window('dkbox2-policy-rollback'),*timer_command('dkbox2-policy-rollback',[str(rollback)]))
    shutil.copy2(candidate,cfg)
    try:
        run('systemctl','daemon-reload');run('systemctl','restart','dkbox-xray');run('systemctl','is-active','dkbox-xray')
    except Exception:
        run(str(rollback));raise
    state=base/'subscription.json'
    if not state.exists():
        state.write_text(json.dumps({'path':'/sub/'+secrets.token_urlsafe(32)}));state.chmod(0o600)
    unit=Path('/etc/systemd/system/dkbox2-subscription.service')
    unit.write_text('''[Unit]
Description=DKBOX 2.0 independent pilot subscription
After=network.target
[Service]
DynamicUser=yes
WorkingDirectory=/opt/dkbox2/scripts
LoadCredential=pilot-client.json:/etc/dkbox-xray/pilot-client.json
LoadCredential=subscription.json:/etc/dkbox-xray/subscription.json
ExecStart=/usr/bin/python3 /opt/dkbox2/scripts/subscription.py
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_UNIX
[Install]
WantedBy=multi-user.target
''')
    unit.chmod(0o644)
    nginx=Path('/etc/nginx/conf.d/dkbox-local-cover.conf');shutil.copy2(nginx,backup/'nginx.conf')
    text=nginx.read_text()
    if 'location ^~ /sub/' not in text:
        text=text.replace('    location / {\n','''    location ^~ /sub/ {
        access_log off;
        proxy_pass http://127.0.0.1:2097;
        proxy_set_header Host $host;
        proxy_buffer_size 32k;
        proxy_buffers 4 32k;
    }
    location ^~ /geo/ {
        alias /var/lib/dkbox2/geo/current/;
        autoindex off;
    }
    location / {
''')
        nginx.write_text(text)
    main_conf=Path('/etc/nginx/nginx.conf')
    original=main_conf.read_text()
    tuned=nginx_capacity(original)
    if tuned!=original:
        shutil.copy2(main_conf,backup/'nginx-main.conf')
    try:
        if tuned!=original:
            main_conf.write_text(tuned)
        run('nginx','-t')
        run('systemctl','daemon-reload');run('systemctl','enable','--now','dkbox2-subscription')
        run('systemctl','reload','nginx')
    except Exception:
        shutil.copy2(backup/'nginx.conf',nginx)
        if tuned!=original:
            shutil.copy2(backup/'nginx-main.conf',main_conf)
        raise
    run('systemctl','enable','dkbox-xray')
    print(json.dumps({'applied':True,'backup':str(backup),'rollback':'dkbox2-policy-rollback.timer','subscription':'private path stored; not printed'}))

if __name__=='__main__':main()
