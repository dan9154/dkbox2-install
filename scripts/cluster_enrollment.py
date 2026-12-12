"""Add-only cluster SSH trust. Call through an already authenticated admin channel.

Offers contain public keys only. An offer is not an enrollment credential:
membership and its origin must be verified by the calling administrator.
"""
import argparse
from contextlib import contextmanager
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import uuid

from cluster_native import atomic, safe
from peer_registration import identifier, public_key, fingerprint

PURPOSES = ('replica', 'console', 'handover')
BASE = 'etc/dkbox2/cluster'


@contextmanager
def locked(root):
    import fcntl
    folder = safe(root, BASE)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = safe(root, BASE + '/enrollment.lock')
    with path.open('a') as handle:
        os.chmod(path, 0o600)
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def command(args):
    return subprocess.run(args, check=True, capture_output=True, timeout=30)


def prepare(node, root=Path('/')):
    """Generate missing dedicated keys; never replace any existing key."""
    node = identifier(node)
    keys = {}
    with locked(root):
        folder = safe(root, BASE + '/identities')
        folder.mkdir(mode=0o700, exist_ok=True)
        for purpose in PURPOSES:
            path = safe(root, BASE + '/identities/' + node + '-' + purpose)
            pub = safe(root, BASE + '/identities/' + node + '-' + purpose + '.pub')
            if not path.exists():
                if pub.exists():
                    raise ValueError('Orphan public key; restore private key before continuing')
                command(['ssh-keygen', '-t', 'ed25519', '-N', '', '-C', 'dkbox2-cluster', '-f', str(path)])
            if not path.is_file() or path.stat().st_mode & 0o077:
                raise ValueError('Private key permissions are unsafe')
            key = public_key(command(['ssh-keygen', '-y', '-f', str(path)]).stdout.decode())
            if pub.exists() and public_key(pub.read_text()) != key:
                raise ValueError('Existing keypair mismatch; no key replaced')
            keys[purpose] = {'key': key, 'fingerprint': fingerprint(key)}
    return {'version': 1, 'node': node, 'keys': keys}


def validate_offer(offer, members, target):
    if set(offer) != {'version', 'node', 'keys'} or offer['version'] != 1:
        raise ValueError('Unsupported offer')
    sender = identifier(offer['node'])
    if sender not in members or sender == target or set(offer['keys']) != set(PURPOSES):
        raise ValueError('Offer is not from another cluster member')
    keys = {}
    for purpose in PURPOSES:
        entry = offer['keys'][purpose]
        if set(entry) != {'key', 'fingerprint'}:
            raise ValueError('Invalid public key offer')
        key = public_key(entry['key'])
        if fingerprint(key) != entry['fingerprint']:
            raise ValueError('Fingerprint mismatch')
        keys[purpose] = key
    if len(set(keys.values())) != len(PURPOSES):
        raise ValueError('Each forced command requires a distinct key')
    return sender, keys


def authorize(offer, members, target, root=Path('/')):
    """Append all purpose keys atomically, retaining operator entries byte-for-byte."""
    target = identifier(target)
    if target not in members:
        raise ValueError('Target is not a member')
    sender, keys = validate_offer(offer, members, target)
    with locked(root):
        path = safe(root, 'root/.ssh/authorized_keys')
        if not path.is_file() or path.stat().st_mode & 0o022:
            raise ValueError('Safe existing operator authorized_keys required')
        before = path.read_bytes()
        entries = before.decode().splitlines()
        additions = []
        for purpose, key in keys.items():
            options = 'restrict' + (',pty' if purpose == 'console' else '')
            line = (options + ',command="/usr/bin/python3 /opt/dkbox2/scripts/cluster-peer.py '
                    + purpose + ' ' + sender + '" ' + key + ' dkbox2-cluster-' + sender + '-' + purpose)
            existing = [entry for entry in entries if key.split()[1] in entry.split()]
            if existing and existing != [line]:
                raise ValueError('Key already has different permissions; existing access preserved')
            if not existing:
                additions.append(line)
        if not additions:
            return {'changed': False, 'sender': sender}
        receipt = safe(root, 'var/lib/dkbox2/cluster/enrollment/' + uuid.uuid4().hex)
        receipt.mkdir(parents=True, mode=0o700)
        atomic(receipt / 'authorized_keys.before', before)
        after = before + (b'\n' if before and not before.endswith(b'\n') else b'')
        after += ('\n'.join(additions) + '\n').encode()
        if path.read_bytes() != before:
            raise ValueError('Operator keys changed during enrollment')
        atomic(path, after)
        atomic(receipt / 'result.json', json.dumps({'sender': sender, 'target': target,
               'fingerprints': {p: fingerprint(k) for p, k in keys.items()}}).encode())
        return {'changed': True, 'sender': sender, 'backup': str(receipt),
                'ssh_restart_required': False, 'channel_verification_required': True}


def connect(node, peers, root=Path('/')):
    """Build outbound aliases with host keys obtained over trusted enrollment.

    No ssh-keyscan, trust-on-first-use, shell commands or host-key bypasses.
    """
    node = identifier(node)
    if not peers:
        raise ValueError('At least one peer required')
    blocks, pins, seen = [], [], set()
    with locked(root):
        for peer in peers:
            if set(peer) != {'node', 'address', 'port', 'host_key', 'fingerprint'}:
                raise ValueError('Invalid peer endpoint')
            other = identifier(peer['node'])
            if other == node or other in seen:
                raise ValueError('Duplicate or self peer')
            seen.add(other)
            address = str(ipaddress.ip_address(peer['address']))
            port = peer['port']
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError('Invalid SSH port')
            key = public_key(peer['host_key'])
            if fingerprint(key) != peer['fingerprint']:
                raise ValueError('Host fingerprint mismatch')
            pins.append((address if port == 22 else '[' + address + ']:' + str(port)) + ' ' + key)
            for purpose in PURPOSES:
                identity = safe(root, BASE + '/identities/' + node + '-' + purpose)
                if not identity.is_file() or identity.stat().st_mode & 0o077:
                    raise ValueError('Prepare dedicated local keys first')
                blocks.append('\n'.join([
                    'Host dkbox2-' + purpose + '-' + other,
                    ' HostName ' + address, ' Port ' + str(port), ' User root',
                    ' IdentityFile ' + str(identity),
                    ' UserKnownHostsFile ' + str(safe(root, BASE + '/known_hosts')),
                    ' StrictHostKeyChecking yes', ' IdentitiesOnly yes',
                    ' BatchMode yes', ' ConnectTimeout 8']))
        files = {'known_hosts': ('\n'.join(pins) + '\n').encode(),
                 'ssh_config': ('\n'.join(blocks) + '\n').encode()}
        # Refuse replacing an installed mesh or silently removing other peers.
        for name, data in files.items():
            path = safe(root, BASE + '/' + name)
            if path.exists() and path.read_bytes() != data:
                raise ValueError('Existing trust differs; explicit mesh update required')
        for name, data in files.items():
            path = safe(root, BASE + '/' + name)
            if not path.exists():
                atomic(path, data)
    return {'ssh_config': str(safe(root, BASE + '/ssh_config')),
            'peers': sorted(seen), 'channel_verification_required': True}


def main():
    parser = argparse.ArgumentParser(description='Подготовка ограниченных ключей кластера')
    parser.add_argument('action', choices=('prepare', 'authorize', 'connect'))
    parser.add_argument('--node', required=True)
    parser.add_argument('--input', type=Path)
    parser.add_argument('--members', nargs='+')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise ValueError('Root required for local enrollment')
    if args.action == 'prepare':
        value = prepare(args.node)
    else:
        if args.input is None:
            raise ValueError('Authenticated enrollment input required')
        payload = json.loads(args.input.read_text())
        value = (authorize(payload, args.members or [], args.node) if args.action == 'authorize'
                 else connect(args.node, payload))
    print(json.dumps(value))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit('Подготовка ключей остановлена. Существующий доступ не заменяется.') from None
