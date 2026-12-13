#!/usr/bin/env python3
"""Install a NEW standalone TorrServer with private HTTP and network peer sockets."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import urllib.request
import time
import torrserver_native as ts
from native_transaction import atomic

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path('/opt/dkbox2-torrserver')
DATA = Path('/var/lib/dkbox2-torrserver')
CONFIG = Path('/etc/dkbox2-torrserver')
RECEIPT = Path('/var/lib/dkbox2/services/torrserver-install.json')
UNITS = ('dkbox2-torrserver.service','dkbox2-torrserver-guard.service',
         'dkbox2-torrserver-recovery.service','dkbox2-torrserver-recovery.timer')


def run(*args): return subprocess.run(args, check=True, capture_output=True, timeout=60)


def preflight():
    import pwd
    if platform.machine() not in ('x86_64','AMD64'): raise ValueError('This pinned TorrServer artifact supports amd64 only')
    for path in (BINARY, DATA, CONFIG, RECEIPT, Path('/var/lib/torrserver-standalone'),
                 Path('/usr/local/lib/torrserver-standalone'), *[Path('/etc/systemd/system') / u for u in UNITS]):
        if path.exists() or path.is_symlink(): raise ValueError('Existing standalone TorrServer state is protected')
    try: pwd.getpwnam('dkbox2-torrserver')
    except KeyError: pass
    else: raise ValueError('Existing service identity is protected')
    for port in (9086,9087,32086):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            host='0.0.0.0' if port==32086 else '127.0.0.1'
            with socket.socket(socket.AF_INET, kind) as s: s.bind((host, port))


def package():
    source = json.loads((ROOT/'config/service-source-lock.json').read_text())['sources']['torrserver']
    if source['release'] != 'MatriX.150': raise ValueError('Review the upstream API before changing pinned release')
    with urllib.request.urlopen(source['release_asset_url'], timeout=60) as response:
        data = response.read(int(source['asset_size']) + 1)
    if len(data) != source['asset_size'] or hashlib.sha256(data).hexdigest() != source['release_asset_sha256']:
        raise ValueError('TorrServer release checksum mismatch')
    return data


def install(owner):
    import pwd
    import grp
    preflight(); value = ts.initial(owner); binary = package()
    run('useradd','--system','--user-group','--home-dir',str(DATA),'--no-create-home','--shell','/usr/sbin/nologin','dkbox2-torrserver')
    user = pwd.getpwnam('dkbox2-torrserver'); group = grp.getgrnam('dkbox2-torrserver')
    if user.pw_uid == 0 or user.pw_gid != group.gr_gid: raise ValueError('Unsafe service identity')
    RECEIPT.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    state = {'stage':'installing','version':'MatriX.150','public_ingress':False,
             'public_ingress_scope':'HTTP','peer_listen':':32086'}
    atomic(RECEIPT, ts.encoded(state))
    try:
        CONFIG.mkdir(mode=0o700); BINARY.mkdir(mode=0o755); DATA.mkdir(mode=0o700)
        BINARY.chmod(0o755)
        os.chown(DATA, user.pw_uid, group.gr_gid)
        atomic(ts.CONFIG, ts.encoded(value)); atomic(ts.ACCOUNTS, ts.encoded(value['users']))
        os.chown(ts.ACCOUNTS, user.pw_uid, group.gr_gid)
        atomic(BINARY/'TorrServer-linux', binary); (BINARY/'TorrServer-linux').chmod(0o755)
        atomic(BINARY/'LICENSE', (ROOT/'third_party/torrserver/LICENSE').read_bytes()); (BINARY/'LICENSE').chmod(0o644)
        for name in UNITS:
            target = Path('/etc/systemd/system') / name
            atomic(target, (ROOT/'templates'/name).read_bytes()); target.chmod(0o644)
        run('systemctl','daemon-reload'); run('systemctl','enable','--now',ts.SERVICE)
        for attempt in range(50):
            try: settings = ts.health(); break
            except Exception:
                if attempt == 49: raise RuntimeError('TorrServer failed to start')
                time.sleep(.2)
        # Fresh service only: avoid LAN discovery/DLNA, remote trackers and disk
        # cache defaults on a VPS. Existing services never enter this installer.
        settings=ts.fresh_settings(settings)
        ts.api('set', settings)
        if ts.health() != settings or ts.authenticate(ts.ADMIN, 'invalid') or not ts.authenticate(owner, value['users'][owner]):
            raise RuntimeError('Private TorrServer settings/authentication failed')
        run('systemctl','enable','--now','dkbox2-torrserver-guard','dkbox2-torrserver-recovery.timer')
        from torrserver_https import check_local
        for attempt in range(50):
            try: checks=check_local(owner,value['users'][owner]);break
            except Exception:
                if attempt==49:raise RuntimeError('TorrServer browser/API guard did not become ready')
                time.sleep(.2)
        state.update(stage='private-service-ready', local_readback_verified=True,guard_checks=checks)
        atomic(RECEIPT, ts.encoded(state))
    except BaseException:
        for unit in ('dkbox2-torrserver-guard','dkbox2-torrserver-recovery.timer',ts.SERVICE):
            subprocess.run(['systemctl','disable','--now',unit],capture_output=True,timeout=60)
        state['stage']='failed'; atomic(RECEIPT, ts.encoded(state)); raise
    return state


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--owner',required=True); p.add_argument('--apply',action='store_true')
    a=p.parse_args(); ts.identifier(a.owner)
    if not a.apply:
        print(json.dumps({'version':'MatriX.150','listen':'127.0.0.1:9086','guard':'127.0.0.1:9087',
                          'public_ingress':False,'public_ingress_scope':'HTTP','peer_listen':':32086','vpn_modified':False})); return
    if os.geteuid()!=0: raise ValueError('root required')
    with ts.locked():
        from native_core_update import ensure_idle
        ensure_idle(); result=install(a.owner)
    print(json.dumps(result))


if __name__=='__main__':main()
