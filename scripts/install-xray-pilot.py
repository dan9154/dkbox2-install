#!/usr/bin/env python3
"""Fresh-node pilot only: independent Xray, no x-ui or subscription mutation.

Requires xray_release.py beside this file for verified release download.
Refuses existing pilot paths or an occupied port. Credentials never reach stdout.
"""
import argparse
import importlib.util
import json
import os
import pathlib
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import uuid

BASE = pathlib.Path('/etc/dkbox-xray')
BIN = pathlib.Path('/usr/local/lib/dkbox-xray/xray')
UNIT = pathlib.Path('/etc/systemd/system/dkbox-xray.service')


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version', required=True)
    p.add_argument('--sni', required=True)
    p.add_argument('--target', required=True)
    p.add_argument('--address', required=True)
    a = p.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('root required')
    if any(x.exists() for x in (BASE, BIN, UNIT)):
        raise SystemExit('Existing pilot files: refuse overwrite')
    with socket.socket() as s:
        s.bind(('0.0.0.0', 443))
    with socket.socket() as stats_socket:
        stats_socket.bind(('127.0.0.1', 10095))
    target_host, port = a.target.rsplit(':', 1)
    if target_host != '127.0.0.1' or int(port) == 443:
        raise SystemExit('Mask target must be local 127.0.0.1 on a dedicated TLS port')
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(['h2', 'http/1.1'])
    with socket.create_connection((target_host, int(port)), 10) as s:
        with ctx.wrap_socket(s, server_hostname=a.sni) as tls:
            if tls.version() != 'TLSv1.3' or tls.selected_alpn_protocol() != 'h2':
                raise SystemExit('Target must pass verified TLS1.3/h2 preflight')
    spec = importlib.util.spec_from_file_location('core', pathlib.Path(__file__).with_name('xray_release.py'))
    core = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(core)
    version = core.normalize_version(a.version)
    os.umask(0o077)
    # Download and verify before creating persistent service/configuration.
    with tempfile.TemporaryDirectory() as tmp:
        candidate = core.prepare_candidate(version, pathlib.Path(tmp))
        pair = dict(line.split(':', 1) for line in run(str(candidate), 'x25519').splitlines() if ':' in line)
        private = pair['PrivateKey'].strip()
        public = pair.get('Password (PublicKey)', pair.get('Password', pair.get('PublicKey', ''))).strip()
        if not public:
            raise SystemExit('Unsupported x25519 output')
        ident, sid = str(uuid.uuid4()), secrets.token_hex(8)
        config = {
            'log': {'loglevel': 'warning'},
            'dns': {'servers': ['localhost']},
            'inbounds': [{'tag': 'pilot-raw', 'listen': '0.0.0.0', 'port': 443,
                'protocol': 'vless', 'settings': {'clients': [{'id': ident, 'flow': 'xtls-rprx-vision'}], 'decryption': 'none'},
                'streamSettings': {'network': 'raw', 'security': 'reality', 'realitySettings': {
                    'show': False, 'target': a.target, 'xver': 0, 'serverNames': [a.sni],
                    'privateKey': private, 'shortIds': [sid]}}}],
            'outbounds': [{'tag': 'direct', 'protocol': 'freedom', 'settings': {},
                'streamSettings': {'sockopt': {'domainStrategy': 'UseIPv4v6',
                    'happyEyeballs': {'prioritizeIPv6': False, 'tryDelayMs': 250, 'interleave': 1, 'maxConcurrentTry': 4}}}},
                {'tag': 'block', 'protocol': 'blackhole'}],
            'routing': {'domainStrategy': 'IPIfNonMatch', 'rules': [
                {'type': 'field', 'ip': ['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','224.0.0.0/4','::1/128','fc00::/7','fe80::/10'], 'outboundTag': 'block'},
                {'type': 'field', 'network': 'tcp', 'port': '25,465,587', 'outboundTag': 'block'}]}}
        from ingress_meter import prepare
        config = prepare(config)
        # Fresh local endpoint only. Never change a running VPS from this path.
        if config['api']['listen']!='127.0.0.1:10095':
            raise ValueError('Expected local management listener')
        config['api']['services'].extend(['HandlerService','RoutingService'])
        cfg = pathlib.Path(tmp)/'server.json'
        cfg.write_text(json.dumps(config, indent=2))
        run(str(candidate), 'run', '-test', '-config', str(cfg))
        BASE.mkdir(mode=0o700)
        BIN.parent.mkdir(parents=True, mode=0o755)
        BIN.parent.chmod(0o755)
        shutil.copyfile(candidate, BIN)
        BIN.chmod(0o755)
        shutil.copyfile(cfg, BASE/'server.json')
        client = {'address': a.address, 'port': 443, 'uuid': ident, 'sni': a.sni, 'public_key': public, 'short_id': sid, 'flow': 'xtls-rprx-vision', 'version': version}
        (BASE/'pilot-client.json').write_text(json.dumps(client, indent=2))
    UNIT.write_text('''[Unit]
Description=DKBOX independent Xray pilot
After=network-online.target nginx.service lampac.service
Wants=network-online.target nginx.service lampac.service

[Service]
DynamicUser=yes
LoadCredential=server.json:/etc/dkbox-xray/server.json
ExecStartPre=/usr/local/lib/dkbox-xray/xray run -test -config %d/server.json
RuntimeDirectory=%N-pairs
RuntimeDirectoryMode=0700
ExecStartPre=/usr/bin/cp %d/server.json %t/%N-pairs/config.json
ExecStart=/usr/local/lib/dkbox-xray/xray run -config %t/%N-pairs/config.json
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
LimitNOFILE=65536
UMask=0077

[Install]
WantedBy=multi-user.target
''')
    UNIT.chmod(0o644)
    run('systemd-analyze', 'verify', str(UNIT))
    run('systemctl', 'daemon-reload')
    # A fresh node must not expose an unrestricted pilot. Apply the server
    # policy and verified geodata before its first start.
    print(json.dumps({'version': version, 'service': 'dkbox-xray', 'started': False,
        'next': 'prepare verified geodata and apply server policy',
        'credentials': '/etc/dkbox-xray/pilot-client.json'}))



if __name__ == '__main__':
    main()
