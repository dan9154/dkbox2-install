"""Personal subscription records and pure Xray provisioning for one entry node.

The registry contains credentials: never log its contents. Limits/expiry are
deliberately rejected until enforcement exists; hiding a subscription is not
revocation of an already imported VPN credential.
"""
import copy
import hashlib
import hmac
import re
import secrets
import uuid


def validate(document):
    if set(document) != {'version', 'users'} or document['version'] != 1:
        raise ValueError('Unsupported registry schema')
    ids, paths, credentials = set(), set(), set()
    for user in document['users']:
        if set(user) != {'id', 'name', 'path', 'enabled', 'assignments'}:
            raise ValueError('Unsupported user fields (limits not implemented)')
        if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', user['id']):
            raise ValueError('Invalid user ID')
        if not isinstance(user['name'], str) or not 1 <= len(user['name']) <= 80 or any(ord(c) < 32 for c in user['name']):
            raise ValueError('Invalid display name')
        if not re.fullmatch(r'/sub/[0-9a-f]{64}', user['path']) or type(user['enabled']) is not bool:
            raise ValueError('Invalid subscription record')
        if user['id'] in ids or user['path'] in paths:
            raise ValueError('Duplicate user or token')
        ids.add(user['id']); paths.add(user['path'])
        if not isinstance(user['assignments'], dict):
            raise ValueError('Invalid assignments')
        for profile_id, ident in user['assignments'].items():
            if not re.fullmatch(r'[a-z0-9-]+', profile_id):
                raise ValueError('Invalid profile ID')
            if str(uuid.UUID(ident)) != ident or ident in credentials:
                raise ValueError('Invalid or reused client UUID')
            credentials.add(ident)
    return document


def new_user(user_id, name):
    if user_id=='owner':raise ValueError('owner is reserved for the existing infrastructure owner')
    return {'id': user_id, 'name': name, 'path': '/sub/'+secrets.token_hex(32),
            'enabled': False, 'assignments': {}}


def edit(document,action,user_id,name=None):
    """Metadata operations do not alter credentials of another user."""
    result=copy.deepcopy(validate(document))
    user=next((u for u in result['users'] if u['id']==user_id),None)
    if user is None:raise ValueError('Unknown user')
    if action=='rename':user['name']=name
    elif action=='rotate-link':user['path']='/sub/'+secrets.token_hex(32)
    elif action=='delete':
        if user['enabled']:raise ValueError('Disable the user and revoke VPN access before deletion')
        result['users'].remove(user)
    else:raise ValueError('Unsupported metadata operation')
    return validate(result)


def resolve(document, path, catalog):
    validate(document)
    user = next((u for u in document['users'] if hmac.compare_digest(u['path'], path)), None)
    if user is None or not user['enabled']:
        return None
    clients = []
    for profile_id, ident in user['assignments'].items():
        if profile_id not in catalog:
            raise ValueError('Assigned profile unavailable')
        item = copy.deepcopy(catalog[profile_id])
        if item['uuid'] == ident:
            raise ValueError('Owner credential cannot be issued to another user')
        item['uuid'] = ident
        clients.append(item)
    return {'id': user['id'], 'title': 'DKBOX 2.0 • '+user['name'], 'clients': clients}


def candidate(config, user, catalog, entry_address):
    """Replace only this user's entries/routes; no outbound/relay credentials changed."""
    prefix = 'user-'+hashlib.sha256(user['id'].encode()).hexdigest()[:24]+'-'
    result = copy.deepcopy(config)
    removed = set()
    for inbound in result['inbounds']:
        clients = inbound.get('settings', {}).get('clients', [])
        removed.update(c['email'] for c in clients if c.get('email', '').startswith(prefix))
        if 'clients' in inbound.get('settings', {}):
            inbound['settings']['clients'] = [c for c in clients if c.get('email') not in removed]
    rules = []
    for rule in result['routing']['rules']:
        if 'user' in rule:
            rule['user'] = [email for email in rule['user'] if email not in removed]
            if not rule['user']:
                continue
        rules.append(rule)
    result['routing']['rules'] = rules
    if not user['enabled']:
        return result
    all_ids = {c['id'] for i in result['inbounds'] for c in i.get('settings', {}).get('clients', [])}
    for profile_id, ident in user['assignments'].items():
        source = catalog[profile_id]
        if source['address'] != entry_address:
            raise ValueError('Remote entry provisioning is not supported by this operation')
        if ident in all_ids:
            raise ValueError('Credential collision')
        matches = [(i, c) for i in result['inbounds'] for c in i.get('settings', {}).get('clients', []) if c['id'] == source['uuid']]
        if len(matches) != 1:
            raise ValueError('Expected one template inbound credential')
        inbound, template = matches[0]
        email = prefix+hashlib.sha256(profile_id.encode()).hexdigest()[:16]+'@dkbox'
        personal = copy.deepcopy(template); personal.update(id=ident, email=email)
        inbound['settings']['clients'].append(personal); all_ids.add(ident)
        for rule in result['routing']['rules']:
            if template.get('email') in rule.get('user', []):
                rule['user'].append(email)
    return result
