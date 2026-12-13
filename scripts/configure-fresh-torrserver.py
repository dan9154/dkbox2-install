#!/usr/bin/env python3
"""Optional standalone TorrServer for a matching clean installation only."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import install_safety as safety
from native_transaction import atomic
from node_config import load_node
import torrserver_native as ts
import torrserver_https as https

ROOT=Path(__file__).resolve().parents[1]
FRONT=Path('/etc/nginx/conf.d/25-dkbox2-torrserver.conf')
RECEIPT=Path('/var/lib/dkbox2/install/torrserver.json')
COVER=Path('/etc/nginx/conf.d/dkbox-local-cover.conf')


def run(*args,timeout=60):return subprocess.run(args,check=True,capture_output=True,timeout=timeout)
def reload_nginx():run('nginx','-t');run('systemctl','reload','nginx')


def preflight(node,existing=False):
    if existing:
        state=__import__('service_install').require_running('torrserver')
    else:
        state=safety.active()
        if not state or not any(s['script']=='configure-fresh-torrserver.py' and s['state']=='running' for s in state['stages']):
            raise ValueError('Matching active fresh installation required')
    for path in (FRONT,RECEIPT,ts.CONFIG,Path('/etc/letsencrypt/live')/node['torrserver_site']):
        if path.exists() or path.is_symlink():raise ValueError('Existing TorrServer state/certificates are protected')
    addresses={row[4][0] for row in socket.getaddrinfo(node['torrserver_site'],443,type=socket.SOCK_STREAM)}
    if addresses!={node['ipv4']}:raise ValueError('TorrServer DNS must point only at this node IPv4')
    return https.cover_port(COVER.read_text())


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--existing-node',action='store_true');args=parser.parse_args()
    if os.geteuid()!=0 or ROOT!=Path('/opt/dkbox2'):raise ValueError('Reviewed fresh installer on target node required')
    node=load_node(required=True);acme=https.acme(node);port=preflight(node,args.existing_node)
    spec=importlib.util.spec_from_file_location('install_ts',ROOT/'scripts/install-torrserver-native.py')
    installer=importlib.util.module_from_spec(spec);spec.loader.exec_module(installer);installer.preflight()
    RECEIPT.parent.mkdir(parents=True,exist_ok=True)
    stage={'state':'preparing','site':node['torrserver_site']};atomic(RECEIPT,ts.encoded(stage))
    try:
        atomic(FRONT,acme);FRONT.chmod(0o644);reload_nginx()
        run('certbot','certonly','--webroot','-w','/var/lib/dkbox-acme','--cert-name',node['torrserver_site'],
            '-d',node['torrserver_site'],'--non-interactive','--agree-tos','--register-unsafely-without-email',timeout=300)
        from mtproto_ingress_tx import certificates
        certificates(node['torrserver_site'])
        with ts.locked():installer.install(node['owner'])
        atomic(FRONT,https.render(node,port));FRONT.chmod(0o644);reload_nginx()
        value=ts.load()
        import time
        for attempt in range(20):
            try:
                checks=https.check('127.0.0.1',port,node['torrserver_site'],value['owner'],value['users'][value['owner']]);break
            except (OSError,RuntimeError):
                if attempt==19:raise
                time.sleep(.25)
        stage.update(state='awaiting_external_acceptance',checks=checks);atomic(RECEIPT,ts.encoded(stage))
        print(json.dumps({'stage':'standalone TorrServer HTTPS','checks':checks,'external_playback_test_required':True,
                          'vpn_users_changed':False,'credentials':'local administrator menu only'}))
    except BaseException:
        stage['state']='failed';atomic(RECEIPT,ts.encoded(stage))
        # Close only this NEW service, preserving credentials and failed state.
        # Fresh global gate independently closes the unaccepted VPN listener.
        subprocess.run(['systemctl','stop','dkbox2-torrserver-guard',ts.SERVICE],capture_output=True,timeout=60)
        if FRONT.is_file():
            if args.existing_node:
                if FRONT.read_bytes() not in (acme,https.render(node,port)):raise ValueError('Nginx изменён извне; удаление остановлено')
                FRONT.unlink();reload_nginx()
            else:atomic(FRONT,acme);FRONT.chmod(0o644);reload_nginx()
        raise


if __name__=='__main__':main()
