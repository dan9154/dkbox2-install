"""Add-only pinned SSH enrollment. Never edits existing operator keys or peers."""
import base64
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid
import native_transaction as tx

BASE = Path('/etc/dkbox2/peers/registered')
SSH_CONFIG = Path('/etc/dkbox2/peers/ssh_config')
AUTHORIZED = Path('/root/.ssh/authorized_keys')
AUDIT = Path('/var/lib/dkbox2/management/peer-registration.jsonl')
COMMAND = '/usr/bin/python3 /opt/dkbox2/scripts/management-peer.py'


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch('[a-z][a-z0-9-]{0,20}', value):raise ValueError('Invalid node ID')
    return value


def public_key(value):
    parts = value.strip().split()
    if len(parts) < 2 or parts[0] != 'ssh-ed25519':raise ValueError('An Ed25519 public key is required')
    try:blob = base64.b64decode(parts[1], validate=True)
    except ValueError:raise ValueError('Invalid public key encoding') from None
    prefix = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'
    if len(blob) != len(prefix) + 32 or not blob.startswith(prefix):raise ValueError('Invalid Ed25519 key')
    return 'ssh-ed25519 ' + parts[1]


def fingerprint(key):
    raw = base64.b64decode(public_key(key).split()[1])
    return 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')


def run(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, timeout=30, **kw)


@contextmanager
def locked():
    import fcntl
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (BASE / '.lock').open('a') as f:
        fcntl.flock(f, fcntl.LOCK_EX); yield


def audit(action, fields):
    AUDIT.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(AUDIT, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, 'a') as f:
        f.write(json.dumps({'at': time.time(), 'action': action, **fields}) + '\n'); f.flush(); os.fsync(f.fileno())


def prepare(node):
    node = identifier(node)
    with locked():
        folder = BASE / node; folder.mkdir(mode=0o700, exist_ok=True)
        key = folder / 'identity'
        if not key.exists():
            if key.with_suffix('.pub').exists():raise ValueError('Orphan public key; preserve it and investigate')
            run(['ssh-keygen', '-t', 'ed25519', '-N', '', '-C', 'dkbox2-managed-' + node, '-f', str(key)])
        if key.is_symlink() or key.stat().st_mode & 0o077:raise ValueError('Private management key must be a root-only regular file')
        public = public_key(run(['ssh-keygen', '-y', '-f', str(key)]).stdout.decode())
        if key.with_suffix('.pub').exists() and public_key(key.with_suffix('.pub').read_text()) != public:
            raise ValueError('Existing keypair mismatch; no key overwritten')
        audit('key-prepared', {'node': node, 'fingerprint': fingerprint(public), 'private_path': str(key)})
        return {'node': node, 'public_key': public, 'fingerprint': fingerprint(public), 'private_path': str(key), 'existing_keys_preserved': True}


def authorization_line(primary, source_ip, key):
    primary = identifier(primary); source_ip = str(ipaddress.ip_address(source_ip)); key = public_key(key)
    return 'restrict,pty,from="' + source_ip + '",command="' + COMMAND + '" ' + key + ' dkbox2-primary-' + primary


def authorize(primary, source_ip, key, expected_fingerprint, *, candidate=False):
    key = public_key(key)
    if fingerprint(key) != expected_fingerprint:raise ValueError('Primary key fingerprint mismatch')
    line = authorization_line(primary, source_ip, key)
    if candidate:
        line=line.replace(COMMAND,'/usr/bin/python3 /opt/dkbox2/scripts/candidate_peer.py '+identifier(primary),1)
        line=line.replace(' dkbox2-primary-',' dkbox2-candidate-')
    with locked():
        if not AUTHORIZED.is_file() or AUTHORIZED.is_symlink() or AUTHORIZED.stat().st_mode & 0o022:raise ValueError('Existing operator authorized_keys required; no SSH bootstrap or symlink replacement')
        original = AUTHORIZED.read_bytes()
        existing = original.decode().splitlines(); blob = key.split()[1]
        same = [value for value in existing if blob in value.split()]
        if same:
            if same == [line]:return {'changed': False, 'fingerprint': expected_fingerprint}
            raise ValueError('Key already exists with other permissions; refusing to alter it')
        backup = BASE / ('authorized-' + uuid.uuid4().hex); backup.mkdir(mode=0o700)
        tx.atomic(backup / 'before', original)
        updated = original + (b'' if original.endswith(b'\n') or not original else b'\n') + line.encode() + b'\n'
        if AUTHORIZED.read_bytes() != original:raise ValueError('Operator keys changed concurrently; repeat authorization')
        tx.atomic(AUTHORIZED, updated, AUTHORIZED.stat())
        if AUTHORIZED.read_bytes() != updated:raise RuntimeError('SSH key append verification failed')
        audit('primary-authorized', {'primary': primary, 'source_ip': source_ip, 'fingerprint': expected_fingerprint,
                                    'original_sha256': tx.digest(original), 'backup': str(backup)})
        return {'changed': True, 'fingerprint': expected_fingerprint, 'operator_keys_preserved': True,
                'ssh_restart_required': False, 'verify_from_primary_before_use': True, 'backup': str(backup)}


def host_config(node, address, port, identity, known):
    node = identifier(node); address = str(ipaddress.ip_address(address))
    if type(port) is not int or not 1 <= port <= 65535:raise ValueError('Invalid SSH port')
    # All paths are generated locally, never caller-selected SSH options.
    return '\nHost dkbox2-' + node + '\n' + '\n'.join([
        '  HostName ' + address, '  Port ' + str(port), '  User root', '  IdentityFile ' + str(identity),
        '  IdentitiesOnly yes', '  BatchMode yes', '  PasswordAuthentication no', '  KbdInteractiveAuthentication no',
        '  StrictHostKeyChecking yes', '  HostKeyAlias dkbox2-' + node, '  UserKnownHostsFile ' + str(known),
        '  GlobalKnownHostsFile /dev/null', '  ForwardAgent no', '  ClearAllForwardings yes', '  ConnectTimeout 10']) + '\n'


def probe(path, node, primary, address):
    result = run(['ssh', '-F', str(path), 'dkbox2-' + node, 'control'],
                 input=json.dumps({'action': 'node-identity', 'params': {}}).encode())
    outer = json.loads(result.stdout)
    if not outer.get('ok'):raise ValueError('Peer refused bounded identity request')
    value = json.loads(outer['output'])
    if value.get('node') != node or value.get('ipv4') != address or value.get('primary') != primary:
        raise ValueError('Peer identity or configured primary differs from enrollment')
    return value


def register(node, address, port, host_key, expected_fingerprint, primary, future_primary=None):
    node = identifier(node); primary = identifier(primary); address = str(ipaddress.IPv4Address(address))
    host_key = public_key(host_key)
    if future_primary is not None:
        # Local-admin preparation for a planned role transfer, not promotion.
        # The remote identity still names the current coordinator until commit.
        role=json.loads(Path('/etc/dkbox2/management.json').read_text())
        if (os.geteuid()!=0 or os.environ.get('SSH_ORIGINAL_COMMAND') or
            future_primary!=role['node'] or primary!=role['primary'] or node==future_primary):
            raise ValueError('Invalid future coordinator preparation')
    elif node == primary:raise ValueError('Cannot register primary as its own peer')
    if fingerprint(host_key) != expected_fingerprint:raise ValueError('Server host key fingerprint mismatch')
    with locked():
        folder = BASE / node; key = folder / 'identity'
        if not key.is_file() or key.is_symlink() or key.stat().st_mode & 0o077:raise ValueError('Prepare and authorize this peer key first')
        original = SSH_CONFIG.read_bytes() if SSH_CONFIG.exists() else b''
        # Refuse duplicate aliases or wildcard blocks that could override identity
        # options. Existing concrete peer blocks are preserved byte-for-byte.
        for line in original.decode().splitlines():
            tokens = line.split('#', 1)[0].split()
            if tokens and tokens[0].lower() in ('include', 'match'):raise ValueError('Review existing SSH Include/Match before enrollment')
            if tokens and tokens[0].lower() == 'host' and any(v == 'dkbox2-' + node or '*' in v or '?' in v or v.startswith('!') for v in tokens[1:]):
                raise ValueError('Existing peer alias or wildcard block; no existing configuration overwritten')
        known = folder / 'known_hosts'
        if known.exists():raise ValueError('Existing pinned host state; inspect before retrying enrollment')
        candidate = folder / 'ssh_config.candidate'
        tx.atomic(known, ('dkbox2-' + node + ' ' + host_key + '\n').encode())
        data = original + host_config(node, address, port, key, known).encode()
        tx.atomic(candidate, data)
        try:
            identity = probe(candidate, node, primary, address)
            if (SSH_CONFIG.read_bytes() if SSH_CONFIG.exists() else b'') != original:
                raise ValueError('Peer configuration changed concurrently')
            tx.atomic(folder / 'ssh_config.before', original)
            tx.atomic(SSH_CONFIG, data)
            try:probe(SSH_CONFIG, node, primary, address)
            except BaseException:
                if SSH_CONFIG.read_bytes() == data:tx.atomic(SSH_CONFIG, original)
                raise
            from node_identity import valid
            code=identity.get('country_code')
            if valid(code) or code=='ZZ':
                tx.atomic(folder/'identity.json',json.dumps({'node':node,'country_code':code}).encode())
            audit('peer-registered', {'node': node, 'address': address, 'port': port, 'host_fingerprint': expected_fingerprint})
        except BaseException:
            # Keep the new private key and audit backups; only remove unused
            # generated public candidate files so a corrected attempt is possible.
            if (SSH_CONFIG.read_bytes() if SSH_CONFIG.exists() else b'') == original:
                known.unlink(missing_ok=True); candidate.unlink(missing_ok=True)
            raise
        return {'registered': True, 'node': node, 'identity': identity, 'existing_peers_preserved': True}
