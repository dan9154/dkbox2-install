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


def assignable(key, template):
    """Only client templates, never relay offers or server credentials."""
    if template.get('cascade'):
        return True
    return bool((key=='pilot-client' or re.fullmatch(r'direct-[a-z0-9-]+-client',key))
                and template.get('uuid') and template.get('address')
                and not template.get('managed_route') and not template.get('experimental')
                and template.get('transport','raw') in ('raw','xhttp','xhttp-reality','ws','grpc'))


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


def reissue(document, user_id, catalog, *, owner):
    """Build a private candidate only. Publishing the registry alone is unsafe."""
    if not owner or user_id in ('owner', owner):
        raise ValueError('Нельзя перевыпустить ключи владельца')
    updated = edit(document, 'rotate-link', user_id)
    user = next(u for u in updated['users'] if u['id'] == user_id)
    if not user['enabled'] or not user['assignments']:
        raise ValueError('Нужна активная подписка с назначенными профилями')
    if any(u['path'] == user['path'] for u in document['users']):
        raise ValueError('Ссылка не обновлена')
    used = {value for u in document['users'] for value in u['assignments'].values()}
    templates = {c['uuid'] for c in catalog.values()}
    if used & templates:
        raise ValueError('Обнаружено совпадение с ключом шаблона')
    for profile in user['assignments']:
        if profile not in catalog or not assignable(profile,catalog[profile]):
            raise ValueError('Профиль не поддерживает управляемую замену ключей')
        value = str(uuid.uuid4())
        if value in used or value in templates:
            raise ValueError('Повтор ключа при перевыпуске')
        user['assignments'][profile] = value
    return validate(updated)


def reissue_policy(policy, previous, replacement):
    """Stage both rules before publishing. Retire the old one only after convergence."""
    if not all(re.fullmatch(r'/sub/[0-9a-f]{64}', path) for path in (previous, replacement)):
        raise ValueError('Некорректный адрес подписки')
    old = hashlib.sha256(previous.encode()).hexdigest()
    new = hashlib.sha256(replacement.encode()).hexdigest()
    return reissue_digests(policy,old,new,secrets.token_hex(32))


def reissue_digests(policy,old,new,subject):
    if not all(re.fullmatch('[a-f0-9]{64}',k) for k in (old,new,subject)):
        raise ValueError('Bad rotation identity')
    result=copy.deepcopy(policy)
    links=result['links']
    if new in links or old not in links:
        raise ValueError('Политика ссылки изменилась или недоступна')
    rule = links.pop(old)
    subjects = {r['subject'] for r in links.values()}
    if rule['subject'] in subjects:
        raise ValueError('Сначала проверьте дополнительные ссылки этой подписки')
    if subject in subjects or subject == rule['subject']:
        raise ValueError('Повтор идентификатора регистрации')
    # A new device roster must never start a second traffic account.
    # Preserve the original storage key even across multiple replacements.
    uid = rule['subject']
    account = rule.get('billing_subject', uid)
    if not re.fullmatch('[0-9a-f]{64}', account) or any(
            r.get('billing_subject', r['subject']) == account for r in links.values()):
        raise ValueError('Не удалось однозначно определить счёт трафика')
    links[new] = dict(rule, subject=subject, billing_subject=account)
    staged = copy.deepcopy(result)
    staged['links'][old] = rule
    if result.get('registrar')=='@cluster':
        if uid not in result['baseline'] or subject in result['baseline']:
            raise ValueError('Не удалось сверить места подписки')
        staged['baseline'][subject] = []
        result['baseline'].pop(uid)
        result['baseline'][subject] = []
        result.get('app_bindings',{}).pop(uid,None)
    return staged, result


def rekey_entry(config, before, after, catalog):
    """Only UUIDs may change. Keep non-template personal routes and client fields."""
    old, new = before['assignments'], after['assignments']
    if (not before['enabled'] or not old or old.keys() != new.keys()
            or dict(before, path=after['path'], assignments=new) != after
            or before['path'] == after['path']):
        raise ValueError('Неполный перевыпуск доступа')
    result = copy.deepcopy(config)
    groups = [i.get('settings', {}).get('clients', []) for i in result['inbounds']]
    clients = [c for group in groups for c in group]
    ids = {c.get('id') for c in clients}
    if set(new.values()) & ids or len(set(new.values())) != len(new):
        raise ValueError('Повтор ключа подключения')
    prefix = 'user-'+hashlib.sha256(before['id'].encode()).hexdigest()[:24]+'-'
    managed = [c for c in clients if c.get('email', '').startswith(prefix)]
    if len(managed) != len(old):
        raise ValueError('Набор подключений изменился')
    for profile, value in old.items():
        email = prefix+hashlib.sha256(profile.encode()).hexdigest()[:16]+'@dkbox'
        matches = [c for c in clients if c.get('id') == value]
        if len(matches) != 1 or matches[0].get('email') != email:
            raise ValueError('Исходный ключ подключения изменился')
        template = catalog[profile]['uuid']
        if not any(matches[0] in group and any(c.get('id') == template for c in group)
                   for group in groups):
            raise ValueError('Вход профиля изменился')
        matches[0]['id'] = new[profile]
    return result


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
