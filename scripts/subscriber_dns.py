"""Primary coordinator for personal DNS keys on registered nodes.

Issuance is limited to disabled personal users with no existing key. It neither
rotates legacy credentials nor enables a VPN user. Publication follows positive
acknowledgement from every node. Uncertain delivery is compensated by operation
ID, including nodes whose response was lost. Recovery never replays issuance.
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
import uuid
from contextlib import contextmanager
from types import SimpleNamespace
import native_transaction as tx
from subscriber_dns_node import identifier, token

BASE = Path('/var/lib/dkbox2/subscriber-dns')
USERS = Path('/var/lib/dkbox2/users')
KEYS = USERS / 'dns-keys.json'
from coordinator_dns import path as coordinator_path
KEYS = coordinator_path(KEYS)
ROLE = Path('/etc/dkbox2/management.json')
NODE = Path('/opt/dkbox2/config/node.json')
SSH = Path('/etc/dkbox2/peers/ssh_config')


def load_keys(): return json.loads(KEYS.read_text()) if KEYS.exists() else {}
def read(operation): return json.loads((BASE / token(operation) / 'state.json').read_text())
def save(operation, state): tx.atomic(BASE / token(operation) / 'state.json', json.dumps(state).encode())


@contextmanager
def locked():
    import fcntl
    if json.loads(ROLE.read_text())['role'] != 'primary': raise ValueError('Subscription primary required')
    if not USERS.is_dir(): raise ValueError('Initialize native users first')
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700); BASE.chmod(0o700)
    with (USERS / '.lock').open('a') as users, (BASE / '.lock').open('a') as operation:
        fcntl.flock(users, fcntl.LOCK_EX); fcntl.flock(operation, fcntl.LOCK_EX)
        yield


def user_record(user):
    identifier(user)
    local = json.loads(NODE.read_text())
    if user == local['owner']: raise ValueError('Existing owner DNS is protected')
    record = next((u for u in json.loads((USERS / 'registry.json').read_text())['users'] if u['id'] == user), None)
    if not record: raise ValueError('Create the personal user first')
    if record['enabled']: raise ValueError('Disable the selected user before changing personal DNS access')
    return record


def registered():
    from management_ui import peer_nodes
    return [json.loads(NODE.read_text())['node'], *peer_nodes(SSH)]


def call(node, request):
    local = json.loads(NODE.read_text())['node']
    if node == local:
        from subscriber_dns_node import handle
        return handle(request)
    if node not in registered(): raise ValueError('Unregistered DNS node')
    result = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', '-F', str(SSH),
                             'dkbox2-' + node, 'subscriber-dns'], input=json.dumps(request),
                            capture_output=True, text=True, timeout=40)
    if result.returncode: raise RuntimeError('DNS node did not confirm operation: ' + node)
    response = json.loads(result.stdout)
    if response.get('ok') is not True: raise RuntimeError('DNS node refused operation: ' + node)
    return response


def pending():
    return [p.parent.name for p in BASE.glob('*/state.json')
            if json.loads(p.read_text())['state'] not in ('committed', 'rolled_back', 'revoked')]


def public(operation, state):
    return {'operation': operation, 'user': state['user'], 'state': state['state'], 'nodes': state['nodes'],
            'confirmed_nodes': state.get('confirmed', []), 'needs_recovery': state.get('unresolved', []),
            'created': state['created'], 'vpn_restarted': False, 'legacy_keys_changed': False}


def status():
    from client_dns_settings import native_base
    from dns_policy import nodes as dns_nodes
    required = [] if native_base() else sorted(dns_nodes())
    keys=load_keys();receipts=[(p.parent.name,json.loads(p.read_text())) for p in sorted(BASE.glob('*/state.json'))]
    managed={s['user'] for _,s in receipts if s['state']=='committed' and keys.get(s['user'])==s['key']}
    return {'subscriber_dns': [public(operation,state) for operation,state in receipts],
            'legacy_keys': sorted(k for k in keys if k not in managed),
            'legacy_fingerprints': {k:tx.digest(keys[k].encode()) for k in keys if k not in managed and k not in ('owner','nodes')},
            'requires_legacy_four_nodes': set(required)=={'ru','fi','de','nl'},
            'required_dns_nodes': required,
            'scope': 'new personal keys only; existing owner/infrastructure/subscriber keys protected'}


def plan(user, nodes):
    user_record(user)
    if user in load_keys(): raise ValueError('Existing DNS key is protected; automatic rotation refused')
    if pending(): raise ValueError('Resolve the pending DNS operation first')
    allowed = registered()
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= 8 or len(set(nodes)) != len(nodes) or any(n not in allowed for n in nodes):
        raise ValueError('Select one to eight distinct registered DNS nodes')
    # Older publishers attach a key to every node in their authoritative DNS
    # inventory. Retirement may shrink that inventory; do not resurrect peers.
    from client_dns_settings import native_base
    if not native_base():
        from dns_policy import nodes as dns_nodes
        if set(nodes) != set(dns_nodes()):
            raise ValueError('Выберите все DNS-ноды из действующего реестра подписки')
    return {'user': user, 'nodes': nodes, 'disabled_user_required': True, 'existing_credentials_preserved': True,
            'nginx_reload_only': True, 'subscription_dns_selection': 'Use client DNS settings after key provisioning'}


def write_keys(keys):
    from subscription_identity import data_group
    metadata = KEYS.stat() if KEYS.exists() else SimpleNamespace(st_mode=0o640, st_uid=0, st_gid=data_group())
    tx.atomic(KEYS, json.dumps(keys, ensure_ascii=False).encode(), metadata)


def cleanup(operation, revoking=False):
    state = read(operation)
    if state['state'] in ('rolled_back', 'revoked'): return public(operation, state)
    if state['state'] == 'committed' and not revoking: return public(operation, state)
    if revoking:
        user_record(state['user'])
        state['intent'] = 'revoke'
    # Revoke/recovery is fail-closed: hide this key from the publisher first.
    # Offline peers remain explicitly unresolved; no successful revocation claim.
    keys = load_keys()
    if state['user'] in keys:
        if keys[state['user']] != state['key']: raise ValueError('Personal key changed externally; refusing cleanup')
    state['state'] = 'recovering'; save(operation, state)
    if state['user'] in keys:
        del keys[state['user']]; write_keys(keys)
    from dns_policy import forget_fleet_key
    forget_fleet_key(state['key'])
    unresolved = []
    for node in state['nodes']:
        try:
            result = call(node, {'action': 'remove', 'operation': operation})
            if result['state'] not in ('removed', 'absent'): raise ValueError('Removal not confirmed')
        except Exception: unresolved.append(node)
    state.update(unresolved=unresolved, state='recovery_needed' if unresolved else 'revoked' if state.get('intent') == 'revoke' else 'rolled_back')
    save(operation, state)
    return public(operation, state)


def issue(user, nodes):
    plan(user, nodes)
    operation = uuid.uuid4().hex; path = BASE / operation; path.mkdir(mode=0o700)
    if KEYS.exists(): tx.atomic(path / 'keys.before', KEYS.read_bytes())
    state = {'user': user, 'nodes': nodes, 'key': secrets.token_hex(32), 'created': time.time(),
             'deadline': time.time() + 360, 'state': 'preparing', 'confirmed': [], 'unresolved': []}
    save(operation, state)
    try:
        tx.run(['systemd-run', '--unit=dkbox2-subscriber-dns-' + operation, '--on-active=6m', '--timer-property=AccuracySec=1s',
                '/usr/bin/python3', str(Path(__file__).with_name('manage-subscriber-dns.py')), 'recover', '--operation', operation])
        tx.run(['systemctl', 'is-active', '--quiet', 'dkbox2-subscriber-dns-' + operation + '.timer'])
        for node in nodes:
            result = call(node, {'action': 'prepare', 'operation': operation, 'user': user, 'key': state['key']})
            if result['state'] != 'prepared' or result.get('key_fingerprint') != tx.digest(state['key'].encode()):
                raise ValueError('DNS preparation identity mismatch')
            state['confirmed'].append(node); save(operation, state)
        for node in nodes:
            result = call(node, {'action': 'commit', 'operation': operation})
            if result['state'] != 'committed' or result.get('key_fingerprint') != tx.digest(state['key'].encode()):
                raise ValueError('DNS commit not confirmed')
        if time.time() >= state['deadline']: raise ValueError('DNS provisioning deadline expired')
        # Holding the user lock excludes concurrent assignment/deletion/DNS edits.
        user_record(user); keys = load_keys()
        if user in keys: raise ValueError('Personal key appeared during provisioning')
        state['state'] = 'publishing'; save(operation, state)
        keys[user] = state['key']; write_keys(keys)
        from dns_policy import authorize_fleet_key
        authorize_fleet_key(state['key'],state['nodes'])
        if load_keys().get(user) != state['key']: raise ValueError('Publisher key readback failed')
        state['state'] = 'committed'; save(operation, state)
    except BaseException:
        # Even an unacknowledged prepare may have run. Ask every selected peer.
        return cleanup(operation)
    tx.run(['systemctl', 'stop', 'dkbox2-subscriber-dns-' + operation + '.timer'])
    return public(operation, state)


def verify(operation):
    state = read(operation); results = []
    for node in state['nodes']:
        try:
            result = call(node, {'action': 'status', 'operation': operation})
            ok = result.get('state') == 'committed' and result.get('key_fingerprint') == tx.digest(state['key'].encode())
        except Exception: ok = False
        results.append({'node': node, 'verified_now': ok})
    published=load_keys().get(state['user']) == state['key']
    return {**public(operation, state), 'checks': results, 'checked_at': time.time(),
            'published': published, 'ok': published and all(r['verified_now'] for r in results)}


def recover_due():
    return [cleanup(p) for p in pending() if read(p).get('deadline', 0) <= time.time()]
