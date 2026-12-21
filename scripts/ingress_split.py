"""Prepare a reviewed two-sided relay split. Pure transforms, no service writes."""
import copy
import hashlib
import uuid


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _validate(mapping):
    if not mapping or len(set(mapping.values())) != len(mapping):
        raise ValueError('Missing or duplicated relay credentials')
    for key, value in mapping.items():
        if len(key) != 64 or not all(c in '0123456789abcdef' for c in key):
            raise ValueError('Invalid source fingerprint')
        if str(uuid.UUID(value, version=4)) != value or digest(value) in mapping:
            raise ValueError('Expected an independent relay identity')


def receiver(config, mapping):
    """Add separate relay users, preserving existing route selectors and flows."""
    _validate(mapping)
    result = copy.deepcopy(config)
    users = [(i, u) for i in result['inbounds'] if i['protocol'] == 'vless'
             for u in i['settings']['clients']]
    taken = {u.get('email', '').lower() for _, u in users}
    if set(mapping.values()).intersection(u['id'] for _, u in users):
        raise ValueError('Relay identity already exists')
    seen = set()
    for inbound, user in users:
        old = digest(user['id'])
        if old not in mapping:
            continue
        label = user.get('email', '')
        if old in seen or (label and sum(u.get('email','').lower() == label.lower()
                                         for _, u in users) != 1):
            raise ValueError('Ambiguous user')
        if not (label.startswith('owner-') or (not label and inbound['tag']=='pilot-raw'
                                               and inbound['port']==443)):
            raise ValueError('Not a direct owner profile')
        name = 'relay-ingress-' + digest(mapping[old])[:24] + '@dkbox'
        if name in taken:
            raise ValueError('Relay label collision')
        taken.add(name)
        seen.add(old)
        inbound['settings']['clients'].append(dict(user, id=mapping[old], email=name))
        for rule in result['routing']['rules']:
            selectors = rule.get('user', [])
            if any(s.startswith('regexp:') or s == name for s in selectors):
                raise ValueError('Review routing selectors')
            if label and label in selectors:
                selectors.append(name)
    if seen != mapping.keys():
        raise ValueError('Incomplete receiver')
    return result


def sender(config, mapping, reviewed):
    """Replace only the reviewed VLESS destination identities, including both IP families."""
    _validate(mapping)
    result = copy.deepcopy(config)
    changed = {}
    for outbound in result['outbounds']:
        for peer in outbound.get('settings', {}).get('vnext', []):
            for user in peer['users']:
                old = digest(user['id'])
                if user['id'] in mapping.values():
                    raise ValueError('Relay already in use')
                if old not in mapping:
                    continue
                tag = outbound['tag']
                if tag in changed or outbound['protocol'] != 'vless':
                    raise ValueError('Ambiguous destination')
                changed[tag] = old
                user['id'] = mapping[old]
    if changed != reviewed or set(changed.values()) != mapping.keys():
        raise ValueError('Outbound inventory changed')
    return result
