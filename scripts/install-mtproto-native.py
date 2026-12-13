#!/usr/bin/env python3
"""Prepare a private MTG sidecar; never take over 443 or rewrite Xray/Nginx.

This is the service installation stage. Public ingress/certificates need their
own checked stage before any Telegram link can be issued as working.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import tarfile
import urllib.request
import mtproto_model as model
import native_transaction as tx

ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = Path('/etc/dkbox2-mtproto')
BINARY_DIR = Path('/opt/dkbox2-mtproto')
STATE_DIR = Path('/var/lib/dkbox2-mtproto')
RECEIPT = Path('/var/lib/dkbox2/mtproto-install.json')
UNITS = ('dkbox2-mtproto.service', 'dkbox2-mtproto-recovery.service', 'dkbox2-mtproto-recovery.timer')


def architecture():
    value = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if value is None: raise ValueError('Unsupported MTG architecture')
    return value


def preflight():
    import cryptography.hazmat.primitives.ciphers  # Packaged python3-cryptography, required for the real protocol check.
    if Path('/etc/x-ui/x-ui.db').exists(): raise ValueError('Refusing to install over 3x-ui')
    if not Path('/etc/dkbox-xray/server.json').is_file(): raise ValueError('Native DKBOX node required')
    existing = [p for p in (CONFIG_DIR, BINARY_DIR, STATE_DIR, RECEIPT) if p.exists()]
    existing += [Path('/etc/systemd/system') / name for name in UNITS if (Path('/etc/systemd/system') / name).exists()]
    if existing: raise ValueError('MTProto installation or recovery state exists; refusing overwrite')
    for port in (31004, 31005):
        with socket.socket() as test: test.bind(('127.0.0.1', port))


def payload(arch):
    url = 'https://github.com/MHSanaei/mtg-multi/releases/download/v' + model.VERSION + '/mtg-multi-' + model.VERSION + '-linux-' + arch + '.tar.gz'
    with urllib.request.urlopen(url, timeout=30) as response:
        data = response.read(32 * 1024 * 1024 + 1)
    if len(data) > 32 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != model.ASSETS[arch]:
        raise ValueError('MTG release checksum differs')
    prefix = 'mtg-multi-' + model.VERSION + '-linux-' + arch + '/'
    result = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for name in ('mtg-multi', 'LICENSE'):
            item = archive.getmember(prefix + name)
            if not item.isfile() or item.size > 64 * 1024 * 1024:
                raise ValueError('Invalid MTG archive member')
            result[name] = archive.extractfile(item).read()
    return result


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=60)


def install(value):
    import grp
    import pwd
    import mtproto_native as native
    model.validate(value)
    arch = architecture(); preflight()
    package = payload(arch)  # Verify before creating any system account or file.
    preflight()
    try:
        pwd.getpwnam('dkbox2-mtproto')
    except KeyError:
        run('useradd', '--system', '--user-group', '--no-create-home', '--home-dir', str(STATE_DIR), '--shell', '/usr/sbin/nologin', 'dkbox2-mtproto')
        identity = pwd.getpwnam('dkbox2-mtproto')
    else:
        raise ValueError('Service account already exists; refusing to adopt an unknown identity')
    group = grp.getgrnam('dkbox2-mtproto')
    if identity.pw_uid == 0 or identity.pw_gid != group.gr_gid or identity.pw_shell not in ('/usr/sbin/nologin', '/sbin/nologin'):
        raise ValueError('Existing MTG service account has unexpected privileges')
    RECEIPT.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    state = {'stage': 'installing', 'version': model.VERSION, 'architecture': arch, 'public_ingress': False}
    tx.atomic(RECEIPT, json.dumps(state).encode())
    try:
        CONFIG_DIR.mkdir(mode=0o750); os.chown(CONFIG_DIR, 0, group.gr_gid)
        CONFIG_DIR.chmod(0o750)
        BINARY_DIR.mkdir(mode=0o755)
        BINARY_DIR.chmod(0o755)
        STATE_DIR.mkdir(mode=0o700); os.chown(STATE_DIR, identity.pw_uid, group.gr_gid)
        tx.atomic(CONFIG_DIR / 'registry.json', (json.dumps(value, indent=2) + '\n').encode())
        runtime = CONFIG_DIR / 'config.toml'; tx.atomic(runtime, model.render(value)); runtime.chmod(0o640); os.chown(runtime, 0, group.gr_gid)
        for name, data in package.items():
            target = BINARY_DIR / name; tx.atomic(target, data); target.chmod(0o755 if name == 'mtg-multi' else 0o644)
        for name in UNITS:
            target = Path('/etc/systemd/system') / name
            tx.atomic(target, (ROOT / 'templates' / name).read_bytes()); target.chmod(0o644)
        run('systemctl', 'daemon-reload'); run('systemctl', 'enable', '--now', 'dkbox2-mtproto')
        import time
        for attempt in range(30):
            try: native.verify(value); break
            except Exception:
                if attempt == 29: raise
                time.sleep(.2)
        run('systemctl', 'enable', '--now', 'dkbox2-mtproto-recovery.timer')
        state.update(stage='private-service-ready', local_readback_verified=True)
        tx.atomic(RECEIPT, json.dumps(state).encode())
    except BaseException:
        # Preserve private configuration/receipt for diagnosis; never wipe keys
        # or claim a public endpoint exists after a partial service installation.
        for service in ('dkbox2-mtproto-recovery.timer', 'dkbox2-mtproto.service'):
            subprocess.run(['systemctl', 'disable', '--now', service], capture_output=True, timeout=60)
        state['stage'] = 'failed'; tx.atomic(RECEIPT, json.dumps(state).encode())
        raise
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--site-host', required=True); parser.add_argument('--dial-host', required=True)
    parser.add_argument('--owner', required=True); parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    value = model.initial(args.site_host, args.dial_host, args.owner)
    if not args.apply:
        print(json.dumps({'stage': 'private-service-plan', 'version': model.VERSION, 'public_ingress': False,
                          'site_host': value['site_host'], 'dial_host': value['dial_host'],
                          'owner_initially_disabled': True, 'xray_or_nginx_modified': False})); return
    if os.geteuid() != 0: raise PermissionError('root required')
    with __import__('mtproto_native').locked(): result = install(value)
    print(json.dumps(result))


if __name__ == '__main__': main()
