"""Independent DoH device credentials; never modify subscription/infra keys."""
import copy
import re

MAP = re.compile(r'(map \$uri \$dkbox_dns_identity \{\n)(.*?)(^\})', re.M | re.S)
ENTRY = re.compile(r'\s*/resolve/([a-f0-9]{64})\s+([a-z][a-z0-9_-]{0,63});\s*')


def parse(text):
    matches=list(MAP.finditer(text))
    if len(matches)!=1:raise ValueError('Expected exactly one managed DoH identity map')
    match=matches[0];keys={};defaults=0
    for line in match[2].splitlines():
        if not line.strip() or line.lstrip().startswith('#'):continue
        if line.strip()=='default "";':defaults+=1;continue
        entry=ENTRY.fullmatch(line)
        if not entry or entry[2] in keys or entry[1] in keys.values():raise ValueError('Unknown or duplicate DoH identity map entry')
        keys[entry[2]]=entry[1]
    if defaults!=1:raise ValueError('Unexpected DoH default policy')
    return keys,match


def device_id(value):
    if not isinstance(value,str) or not re.fullmatch('device_[a-z][a-z0-9_-]{0,40}',value):
        raise ValueError('Use a separate device_ ID; infrastructure and subscriber IDs are protected')
    return value


def change(text,registry,action,identifier,new_key=None):
    device_id(identifier);keys,match=parse(text);result=copy.deepcopy(registry)
    if set(result)-{'version','devices'} or result.get('version')!=1 or not isinstance(result.get('devices'),dict):raise ValueError('Unknown device registry')
    owned=result['devices']
    if action=='issue':
        if identifier in keys or identifier in owned:raise ValueError('Identity already exists; use rotate explicitly')
    elif action in ('rotate','revoke'):
        if identifier not in owned or keys.get(identifier)!=owned[identifier]:raise ValueError('Identity is not an unchanged independently managed device')
    else:raise ValueError('Unknown key operation')
    if action=='revoke':del keys[identifier];del owned[identifier]
    else:
        if not isinstance(new_key,str) or not re.fullmatch('[a-f0-9]{64}',new_key) or new_key in keys.values():raise ValueError('Invalid or repeated key')
        keys[identifier]=new_key;owned[identifier]=new_key
    body='    default "";\n'+''.join('    /resolve/'+key+' '+uid+';\n' for uid,key in keys.items())
    return text[:match.start(2)]+body+text[match.end(2):],result


def inventory(text,registry):
    keys,_=parse(text);owned=registry.get('devices',{})
    return {'identities':[{'id':uid,'independent_device':uid in owned and owned[uid]==key,
                          'protected':uid not in owned or owned[uid]!=key} for uid,key in keys.items()],
            'scope':'this node only; subscription and infrastructure keys unchanged'}
