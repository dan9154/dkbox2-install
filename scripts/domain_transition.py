"""Pure, additive hostname transition: credentials and old client names survive."""
import copy
import re


def hostname(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*\.[a-z]{2,}', value):
        raise ValueError('Invalid hostname')
    return value


def replace_names(value, mapping):
    """Replace whole hostnames, including URLs/domain rules, never substrings."""
    if isinstance(value, dict):
        return {replace_names(k, mapping): replace_names(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [replace_names(v, mapping) for v in value]
    if not isinstance(value, str):
        return value
    pattern = r'(?<![a-zA-Z0-9_.-])(' + '|'.join(re.escape(k) for k in sorted(mapping, key=len, reverse=True)) + r')(?![a-zA-Z0-9_.-])'
    return re.sub(pattern, lambda m: mapping[m[0]], value)


def server_candidate(original, mapping):
    result = copy.deepcopy(original)
    for inbound in result.get('inbounds', []):
        reality = inbound.get('streamSettings', {}).get('realitySettings', {})
        names = reality.get('serverNames')
        if names:
            reality['serverNames'] = list(dict.fromkeys(names + [mapping[n] for n in names if n in mapping]))
    # Inter-node client SNI/Host follow the already prepared destination node.
    result['outbounds'] = replace_names(result.get('outbounds', []), mapping)
    # Preserve old own-zone routing rules until old clients have migrated.
    return result


def node_candidate(original, mapping, new_zone):
    result = replace_names(original, mapping)
    result['own_zones'] = list(dict.fromkeys([*original['own_zones'], hostname(new_zone)]))
    return result


def service_candidate(original, old, new, cert, redirect=None):
    for name in (old, new, cert): hostname(name)
    if redirect: hostname(redirect)
    text = original.decode()
    count = 0
    def names(match):
        nonlocal count
        values = match[2].split()
        if old not in values: raise ValueError('Unexpected service names')
        count += 1
        return match[1] + ' '.join(dict.fromkeys([*values, new])) + ';'
    text = re.sub(r'(?m)^(\s*server_name\s+)([^;]+);', names, text)
    if count != 2: raise ValueError('Expected HTTP and HTTPS service blocks')
    for directive, filename in [('ssl_certificate', 'fullchain.pem'), ('ssl_certificate_key', 'privkey.pem')]:
        text, count = re.subn(r'(?m)^(\s*' + directive + r'\s+)[^;]+;', lambda m: m[1] + '/etc/letsencrypt/live/' + cert + '/' + filename + ';', text)
        if count != 1: raise ValueError('Ambiguous service certificate')
    if redirect:
        text, count = re.subn(r'(return 308 https://)[^/$;]+', lambda m: m[1] + redirect, text)
        if count != 2: raise ValueError('Unexpected root alias redirects')
    else:
        text = text.replace('return 308 https://' + old + '$request_uri;', 'return 308 https://$host$request_uri;')
    return text.encode()
