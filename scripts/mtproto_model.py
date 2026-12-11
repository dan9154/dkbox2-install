"""Native MTG configuration. Xray and VPN UUIDs are deliberately independent."""
import copy
import hashlib
import json
import re
import secrets

VERSION = '1.17.0'
ASSETS = {
    'amd64': '583eeb93790e60c6b8472aabce7256a2f24d944e7a774bb023eab123bb4b8c1d',
    'arm64': '1f5d62e78a421dd38339e985667500144b056dd938c3101409d05db5ab4f42e3',
}


def hostname(value):
    if not isinstance(value, str) or len(value) > 253 or value != value.lower():
        raise ValueError('A lowercase DNS hostname is required')
    labels = value.split('.')
    if len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels):
        raise ValueError('Invalid DNS hostname')
    if labels[-1].isdigit():
        raise ValueError('A hostname, not an IP address, is required')
    return value


def user_id(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', value):
        raise ValueError('Invalid MTProto account ID')
    return value


def validate(value):
    if not isinstance(value, dict) or set(value) != {'schema', 'site_host', 'dial_host', 'api_token', 'owner', 'users'}:
        raise ValueError('Unsupported MTProto configuration fields')
    if type(value['schema']) is not int or value['schema'] != 1:
        raise ValueError('Unsupported MTProto schema')
    hostname(value['site_host']); hostname(value['dial_host'])
    if not isinstance(value['api_token'], str) or not re.fullmatch('[a-f0-9]{64}', value['api_token']):
        raise ValueError('Invalid private API token')
    users = value['users']
    if not isinstance(users, dict) or not 1 <= len(users) <= 10000:
        raise ValueError('MTProto needs between one and 10000 accounts')
    user_id(value['owner'])
    if value['owner'] not in users:
        raise ValueError('MTProto owner account is missing')
    keys = set()
    for name, row in users.items():
        user_id(name)
        if not isinstance(row, dict) or set(row) != {'key', 'enabled'} or type(row['enabled']) is not bool:
            raise ValueError('Invalid MTProto account fields')
        key = row['key']
        if not isinstance(key, str) or not re.fullmatch('[a-f0-9]{32}', key) or key in keys:
            raise ValueError('Invalid or duplicate MTProto key')
        keys.add(key)
    return value


def initial(site_host, dial_host, owner):
    return validate({'schema': 1, 'site_host': site_host, 'dial_host': dial_host,
                     'api_token': secrets.token_hex(32), 'owner': user_id(owner),
                     'users': {user_id(owner): {'key': secrets.token_hex(16), 'enabled': False}}})


def candidate(before, action, account):
    validate(before); user_id(account)
    after = copy.deepcopy(before)
    users = after['users']
    if action == 'create':
        if account in users:
            raise ValueError('MTProto account already exists')
        users[account] = {'key': secrets.token_hex(16), 'enabled': False}
    else:
        if account not in users:
            raise ValueError('Unknown MTProto account')
        if action in ('enable', 'disable'):
            users[account]['enabled'] = action == 'enable'
        elif action == 'delete':
            if account == before['owner']:
                raise ValueError('MTProto owner account cannot be deleted')
            if users[account]['enabled']:
                raise ValueError('Disable the MTProto account before deleting it')
            del users[account]
        else:
            raise ValueError('Unsupported MTProto operation')
    return validate(after)


def secret(value, account):
    validate(value); user_id(account)
    return 'ee' + value['users'][account]['key'] + value['site_host'].encode('ascii').hex()


def render(value):
    validate(value)
    lines = [
        '# Managed by DKBOX native MTProto; private file, do not publish.',
        'bind-to = "127.0.0.1:31004"',
        'proxy-protocol-listener = true',
        'prefer-ip = "prefer-ipv4"',
        'api-bind-to = "127.0.0.1:31005"',
        'api-token = ' + json.dumps(value['api_token']),
        'usage-state-file = "/var/lib/dkbox2-mtproto/usage.json"',
        '[domain-fronting]',
        'host = "127.0.0.1"',
        'port = 1443',
        'proxy-protocol = true',
        'require-sni-match = true',
        '[throttle]',
        'max-connections = 5000',
        '[defense.pending-handshakes]',
        'max-per-ip = 64',
    ]
    for name, row in sorted(value['users'].items()):
        lines += ['[secret-limits.' + json.dumps(name) + ']', 'disabled = ' + str(not row['enabled']).lower()]
    lines.append('[secrets]')
    lines += [json.dumps(name) + ' = ' + json.dumps(secret(value, name)) for name in sorted(value['users'])]
    return ('\n'.join(lines) + '\n').encode()


def public(value):
    validate(value)
    return {'site_host': value['site_host'], 'dial_host': value['dial_host'],
            'accounts': [{'id': name, 'enabled': row['enabled'], 'owner': name == value['owner'],
                          'key_fingerprint': hashlib.sha256(row['key'].encode()).hexdigest()[:16]}
                         for name, row in sorted(value['users'].items())]}
