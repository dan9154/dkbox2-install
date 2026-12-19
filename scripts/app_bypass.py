"""Explicit per-installation Android bypass list; never infer owner choices."""
import json
from pathlib import Path
import re


def validate(packages):
    if not isinstance(packages, list) or len(packages) > 1024:
        raise ValueError('Invalid Android bypass list')
    if any(not isinstance(p, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+', p) for p in packages):
        raise ValueError('Invalid Android package name')
    if len(set(packages)) != len(packages):
        raise ValueError('Duplicate Android package name')
    return list(packages)


def load(root):
    path = Path(root) / 'config/android-bypass-packages.json'
    if not path.exists():
        return []
    value = json.loads(path.read_text(encoding='utf-8'))
    return validate(value['packages'])



# Keep user edits outside the signed distribution. A replacement subscription
# must not inherit exceptions from a deleted account with a reused login.
USERS = Path('/var/lib/dkbox2/users')


def key(path):
    import hashlib
    return hashlib.sha256(path.encode()).hexdigest()


def read_policy(folder):
    file = folder/'app-bypass.json'
    if file.is_symlink():
        raise ValueError('Unsafe application policy')
    if not file.exists():
        return {}
    raw = json.loads(file.read_bytes())
    if not isinstance(raw, dict):
        raise ValueError('Invalid application policy')
    return raw


def merge(base, delta):
    exclude = set(validate(delta.get('remove', [])))
    add = validate(delta.get('add', []))
    if exclude.intersection(add):
        raise ValueError('Conflicting application overrides')
    return validate(list(dict.fromkeys([p for p in base if p not in exclude] + add)))


def effective(base, path, policy=None):
    if policy is None:
        policy = read_policy(USERS)
    common = merge(base, policy.get('all', {}))
    return merge(common, policy.get(key(path), {}))


def batch(text):
    if not isinstance(text,str) or not text.strip() or len(text)>8192:
        raise ValueError('Invalid package list')
    values = validate(re.split(r'[,;\s]+',text.strip()))
    if len(values)>128 or any(len(v)>255 for v in values):
        raise ValueError('Invalid batch size')
    return values


def edit(folder, base, paths, scope, op='list', package='', expected=''):
    import hashlib
    if scope != 'all' and scope not in paths:
        raise ValueError('Unknown subscription')
    policy = read_policy(folder)
    target = 'all' if scope == 'all' else key(paths[scope])
    data = json.dumps([base, policy, sorted(paths.items()), scope], sort_keys=True).encode()
    revision = hashlib.sha256(data).hexdigest()
    delta = policy.get(target, {})
    inherited = base if target == 'all' else merge(base, policy.get('all', {}))
    current = merge(inherited, delta)
    if op == 'list':
        return dict(packages=current, added=delta.get('add', []), removed=delta.get('remove', []),
                    revision=revision, undo='previous' in delta)
    if revision != expected:
        raise ValueError('Subscription list changed')
    old = {k: delta.get(k, []) for k in ('add', 'remove')}
    new = {k: list(v) for k,v in old.items()}
    if op in ('add','remove'):
        for item in batch(package):
            if (item in current) == (op == 'add'):
                raise ValueError('Invalid or redundant change')
            for v in new.values():
                if item in v:
                    v.remove(item)
            if (item in inherited) != (op == 'add'):
                new[op].append(item)
    elif op == 'reset':
        new = {}
    elif op == 'undo' and 'previous' in delta:
        new = delta['previous']
    else:
        raise ValueError('Invalid operation')
    after = merge(inherited, new)
    candidate = dict(policy)
    candidate[target] = dict(new, previous=old)
    changed = []
    for identifier, path in paths.items():
        updated = effective(base, path, candidate)
        if len(','.join(updated)) > 4096:
            raise ValueError('Application header too large')
        if updated != effective(base, path, policy):
            changed.append(identifier)
    preview = dict(added=[p for p in after if p not in current],
                   removed=[p for p in current if p not in after], affected=changed,
                   count=len(after))
    preview['overrides_changed'] = any(old[k]!=new.get(k,[]) for k in old)
    return preview, candidate


def manage(folder, base, scope, op, package, expected, apply):
    registry = json.loads((folder/'registry.json').read_bytes()) if (folder/'registry.json').exists() else {'users': []}
    from cluster_users import owner_state
    paths = {'@owner': owner_state(Path('/etc/dkbox-xray'))['path']}
    paths.update({'user-'+u['id']:u['path'] for u in registry['users']})
    result = edit(folder, base, paths, scope, op, package, expected)
    if op == 'list':
        if apply:
            raise ValueError('Read only')
        return result
    preview, candidate = result
    if apply:
        save(folder, candidate)
    return preview


def publisher_stat(dest):
    from types import SimpleNamespace
    if dest in (Path('/var/lib/dkbox2/users/app-bypass.json'), Path('/opt/dkbox2/config/android-bypass-packages.json')):
        from subscription_identity import data_group
        gid = data_group()
        if gid <= 0:
            raise ValueError('Invalid subscription group')
        return SimpleNamespace(st_mode=0o640, st_uid=0, st_gid=gid)
    parent = dest.parent.stat()
    return SimpleNamespace(st_mode=0o640, st_uid=parent.st_uid, st_gid=parent.st_gid)


def save(folder, candidate):
    from native_transaction import atomic
    dest = folder/'app-bypass.json'
    stat = publisher_stat(dest)
    previous = dest.read_bytes() if dest.exists() else None
    raw = json.dumps(candidate, separators=(',', ':')).encode()
    if len(raw) > 1048576:
        raise ValueError('Policy too large')
    atomic(dest, raw, stat)
    try:
        if read_policy(folder) != candidate:
            raise ValueError('Policy verification failed')
    except Exception:
        if previous is None:
            dest.unlink()
        else:
            atomic(dest, previous, stat)
        raise


def command(action, params):
    if action not in ('app-bypass-list','app-bypass-plan','app-bypass-apply'):
        raise ValueError('Invalid operation')
    write = action == 'app-bypass-apply'
    fields = {'scope'} if action == 'app-bypass-list' else {'scope','op','package','expected'}
    if set(params) != fields or not all(isinstance(x,str) for x in params.values()):
        raise ValueError('Invalid parameters')
    if not re.fullmatch(r'all|@owner|user-[a-z0-9][a-z0-9_-]{0,47}',params['scope']):
        raise ValueError('Invalid subscription')
    if 'op' in fields:
        if params['op'] not in ('add','remove','reset','undo') or not re.fullmatch('[a-f0-9]{64}', params['expected']):
            raise ValueError('Invalid operation')
        if params['op'] in ('add','remove'):
            batch(params['package'])
        elif params['package']:
            raise ValueError('Unexpected package')
    return ['python3',str(Path(__file__).resolve()),action,json.dumps(params)],write


if __name__ == '__main__':
    import sys, fcntl
    from cluster_fence import access
    action, payload = sys.argv[1:]
    params = json.loads(payload)
    _, write = command(action, params)
    with access(coordinator=write), (USERS/'.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        print(json.dumps(manage(USERS, load('/opt/dkbox2'), params['scope'],
                                params.get('op','list'), params.get('package',''),
                                params.get('expected',''), write)))
