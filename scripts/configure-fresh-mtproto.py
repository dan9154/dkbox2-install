#!/usr/bin/env python3
"""Optional final fresh-install stage. Never run on an adopted working node."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import install_safety as safety
import mtproto_model as model
import mtproto_native as native
import mtproto_ingress_tx as ingress
from mtproto_probe import probe
from native_transaction import atomic
from node_config import load_node

ROOT = Path(__file__).resolve().parents[1]
HTTP = Path('/etc/nginx/conf.d/23-dkbox2-mtproto-acme.conf')
RECEIPT = Path('/var/lib/dkbox2/install/mtproto.json')


def run(*args, timeout=60):
    return subprocess.run(args, check=True, capture_output=True, timeout=timeout)


def acme_config(node):
    from node_config import validate_node
    validate_node(node)
    names = node['telegram_site'] + ' ' + node['telegram_address']
    return ('server {\n    listen 80;\n    server_name '+names+';\n'
            '    location ^~ /.well-known/acme-challenge/ { root /var/lib/dkbox-acme; }\n'
            '    location / { return 404; }\n}\n').encode()


def preflight(node,existing=False):
    if existing:
        state=__import__('service_install').require_running('mtproto')
    else:
        state = safety.active()
        if not state or not any(s['script']=='configure-fresh-mtproto.py' and s['state']=='running' for s in state['stages']):
            raise ValueError('This stage requires the matching active fresh installer')
    for path in (HTTP, RECEIPT, native.CONFIG, Path('/etc/letsencrypt/live') / node['telegram_site']):
        if path.exists() or path.is_symlink():raise ValueError('Existing MTProto state is protected; automatic replay refused')
    for host in (node['telegram_site'], node['telegram_address']):
        addresses={row[4][0] for row in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
        if addresses != {node['ipv4']}:raise ValueError('Dedicated Telegram DNS must point only at this node IPv4')
    if not list(Path('/etc/nginx/modules-enabled').glob('*stream*.conf')):
        raise ValueError('The packaged Nginx stream module is required')
    ingress.check_xray()
    return state


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--existing-node',action='store_true');args=parser.parse_args()
    if os.geteuid()!=0 or ROOT != Path('/opt/dkbox2'):raise ValueError('Reviewed fresh installer on the target node required')
    node=load_node(required=True);acme=acme_config(node);preflight(node,args.existing_node)
    value=model.initial(node['telegram_site'],node['telegram_address'],node['owner'])
    spec=importlib.util.spec_from_file_location('install_mtg',ROOT/'scripts/install-mtproto-native.py')
    installer=importlib.util.module_from_spec(spec);spec.loader.exec_module(installer)
    installer.preflight()
    RECEIPT.parent.mkdir(parents=True,exist_ok=True)
    stage={'state':'preparing','site':node['telegram_site'],'dial':node['telegram_address']}
    atomic(RECEIPT,json.dumps(stage).encode())
    publication=None
    try:
        with native.locked():
            atomic(HTTP,acme);HTTP.chmod(0o644)
            try:ingress.reload_nginx()
            except BaseException:
                if HTTP.read_bytes()==acme:HTTP.unlink();ingress.reload_nginx()
                raise
        run('certbot','certonly','--webroot','-w','/var/lib/dkbox-acme','--cert-name',node['telegram_site'],
            '-d',node['telegram_site'],'--non-interactive','--agree-tos','--register-unsafely-without-email',timeout=300)
        ingress.certificates(node['telegram_site'])
        with native.locked():installer.install(value)
        native.change('enable',node['owner'])  # Fresh MTG record only; VPN registry is not touched.
        publication=ingress.apply(ingress.plan()['stamp'])
        value=native.load()
        protocol=probe(node['ipv4'],443,node['telegram_site'],bytes.fromhex(value['users'][node['owner']]['key']))
        stage.update(state='awaiting_external_acceptance',operation=publication['operation'],local_protocol=protocol)
        atomic(RECEIPT,json.dumps(stage).encode())
        print(json.dumps({'stage':'Telegram 443','local_protocol_verified':True,'external_acceptance_required':True,
                          'links':'local administrator menu only; temporary until acceptance','vpn_users_changed':False}))
    except BaseException:
        # The fresh installer also closes the Xray gate. Preserve configuration
        # and keys for inspection; never delete/recreate an account on retry.
        stage['state']='failed';atomic(RECEIPT,json.dumps(stage).encode())
        if args.existing_node:
            if publication:ingress.restore(publication['operation'])
            if HTTP.is_file():
                if HTTP.read_bytes()!=acme:raise ValueError('Nginx изменён извне; удаление остановлено')
                HTTP.unlink();ingress.reload_nginx()
        subprocess.run(['systemctl','stop','dkbox2-mtproto'],capture_output=True,timeout=60)
        raise


if __name__=='__main__':main()
