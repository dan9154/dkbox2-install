#!/usr/bin/env python3
"""Local, timed transaction for Xray -> nginx source addresses.

Keep legacy loopback listeners for health checks. Only the new loopback
listeners accept PROXY protocol. No HTTP forwarding header is trusted.
"""
import argparse
import copy
import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess


def candidate(config, nginx):
    c = copy.deepcopy(config)
    raw = next(i for i in c['inbounds'] if i['tag'] == 'pilot-raw')
    r = raw['streamSettings']['realitySettings']
    assert r.get('target') == '127.0.0.1:8443' and r.get('xver', 0) == 0
    assert '18443' not in nginx and '10087' not in nginx
    r.update(target='127.0.0.1:18443', xver=1)
    for fallback in raw['settings'].get('fallbacks', []):
        assert fallback['dest'] == '127.0.0.1:10085' and fallback.get('xver', 0) == 0
        fallback.update(dest='127.0.0.1:10087', xver=1)
    trust = ('    set_real_ip_from 127.0.0.1;\n'
             '    real_ip_header proxy_protocol;\n'
             '    access_log /var/log/nginx/dkbox-source.log dkbox_source;\n')
    tls = '    listen 127.0.0.1:8443 ssl http2;'
    new_tls = '    listen 127.0.0.1:18443 ssl http2 proxy_protocol;'
    if tls not in nginx:
        tls = '    listen 127.0.0.1:8443 ssl;'
        assert '    http2 on;' in nginx
        new_tls = '    listen 127.0.0.1:18443 ssl proxy_protocol;'
    assert nginx.count(tls) == 1
    nginx = nginx.replace(tls, tls + '\n' + new_tls + '\n' + trust)
    if raw['settings'].get('fallbacks'):
        h2 = '    listen 127.0.0.1:10085 http2;'
        assert nginx.count(h2) == 1
        nginx = nginx.replace(h2, h2 + '\n    listen 127.0.0.1:10087 http2 proxy_protocol;\n' + trust)
    # No URLs, DNS keys or subscription tokens in the address audit.
    nginx = 'log_format dkbox_source "$remote_addr $realip_remote_addr $proxy_protocol_addr $status";\n' + nginx
    if 'StatsService' in c.get('api',{}).get('services',[]):
        from ingress_ip import paired_config
        c,nginx=paired_config(c,nginx)
    return c, nginx


def run(*cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                   env=dict(os.environ, XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--apply', action='store_true')
    a = p.parse_args()
    config = Path('/etc/dkbox-xray/server.json')
    nginx = Path('/etc/nginx/conf.d/dkbox-local-cover.conf')
    c, n = candidate(json.loads(config.read_text()), nginx.read_text())
    if not a.apply:
        print('Candidate prepared; no changes')
        return
    os.umask(0o077)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d%H%M%S')
    backup = Path('/root/dkbox2-realip-' + stamp)
    backup.mkdir()
    shutil.copy2(config, backup/'server.json')
    shutil.copy2(nginx, backup/'cover.conf')
    rollback = backup/'rollback.sh'
    rollback.write_text('#!/bin/sh\nset -e\ncp '+str(backup/'server.json')+' '+str(config)+'\n'
                        'cp '+str(backup/'cover.conf')+' '+str(nginx)+'\n'
                        'nginx -t\nsystemctl reload nginx\nsystemctl restart dkbox-xray\n')
    rollback.chmod(0o700)
    timer = 'dkbox2-realip-' + stamp
    test = backup/'candidate.json'
    test.write_text(json.dumps(c, indent=2)+'\n')
    run('/usr/local/lib/dkbox-xray/xray', 'run', '-test', '-c', str(test))
    from install_safety import rollback_window,timer_command
    run('systemd-run', '--unit='+timer, '--on-active='+rollback_window(timer), *timer_command(timer,[str(rollback)]))
    try:
        nginx.write_text(n)
        run('nginx', '-t')
        # New listeners first: old Xray still works during reload.
        run('systemctl', 'reload', 'nginx')
        shutil.copyfile(test, config)
        run('systemctl', 'restart', 'dkbox-xray')
        run('systemctl', 'is-active', 'dkbox-xray', 'nginx')
    except BaseException:
        run(str(rollback))
        run('systemctl', 'stop', timer+'.timer')
        raise
    print(json.dumps({'backup':str(backup), 'timer':timer, 'state':'awaiting-external-tests'}))


if __name__ == '__main__':
    main()
