"""Per-account suspension. No credentials in RPC output or caller-selected paths.

Lampac and TS retain credentials; DNS retains its original issue receipt. Every
write checks a private-state fingerprint and uses a checked local transaction.
"""
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import time
import uuid
import native_transaction as tx


def validate(kind, account):
    patterns = {'lampac': '[a-f0-9]{24}', 'torrserver': '[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}', 'dns': '(?:[a-f0-9]{32}|legacy:[a-z][a-z0-9_-]{0,47})'}
    if kind not in patterns or not isinstance(account, str) or not re.fullmatch(patterns[kind], account):
        raise ValueError('Invalid personal service selection')
    if kind == 'dns' and account.startswith('legacy:'):
        from subscriber_dns_node import identifier
        identifier(account[7:])


def digest(value):
    return tx.digest(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def dns_record(account):
    """Adopt a matching legacy identity only on first confirmed write; never rotate.

    Reads do not create receipts. Primary compares the returned key fingerprint
    with its own private subscription key before any service is suspended.
    """
    import subscriber_dns_node as d
    if not account.startswith('legacy:'): return account, d.read(account)
    user = account[7:]; d.identifier(user)
    operation = tx.digest(('dkbox2-personal-legacy-dns:'+user).encode())[:32]
    if d.folder(operation).exists():
        state = d.read(operation)
        if not state.get('adopted') or state['user'] != user: raise ValueError('Legacy DNS receipt collision')
        return operation, state
    keys, _ = d.parse(d.MAP.read_text())
    names = [name for name in (user, 'subscriber_'+user) if name in keys]
    if len(names) != 1: raise ValueError('Legacy DNS identity missing or ambiguous')
    name = names[0]; key = keys[name]
    if list(keys.values()).count(key) != 1: raise ValueError('Shared DNS key cannot be suspended per user')
    return operation, {'user': user, 'identity': name, 'key': key, 'state': 'committed', 'adopted': True, 'created': time.time()}


def status(kind, account):
    validate(kind, account)
    if kind == 'lampac':
        import lampac_accounts as a
        c, e = a.load()
        if not c.get('accsdb', {}).get('enable'): raise ValueError('Open masking site has no personal access control')
        row = next((r for r in a.accounts(c, e) if a.identifier(r['id']) == account), None)
        if row is None: raise ValueError('Lampac account is absent')
        normalized = {**row, 'ban': bool(row.get('ban', False))}
        enabled = not normalized['ban']
        return {'stamp': digest(normalized), 'enabled': enabled,
                'active': enabled and a.expiration(row['expires']) > datetime.now(timezone.utc),
                'can_pause': sum(not r.get('ban', False) and a.expiration(r['expires']) > datetime.now(timezone.utc) for r in a.accounts(c, e)) > 1,
                'expires': row['expires'], 'kind': kind}
    if kind == 'torrserver':
        import torrserver_native as t
        value = t.load()
        if account in (t.ADMIN, value['owner']): raise ValueError('Owner and administrator are protected')
        if account not in value['users']: raise ValueError('TorrServer account is absent')
        enabled = account not in value.get('disabled', [])
        return {'stamp': digest([account, value['users'][account], enabled]), 'enabled': enabled, 'active': enabled, 'kind': kind}
    import subscriber_dns_node as d
    _, state = dns_record(account)
    if state['state'] not in ('committed', 'paused') or state.get('access_change', {}).get('state') == 'prepared':
        raise ValueError('DNS key needs recovery or is not a committed personal key')
    keys, _ = d.parse(d.MAP.read_text())
    enabled = state['state'] == 'committed'
    if (keys.get(state['identity']) != state['key'] if enabled else state['identity'] in keys):
        raise ValueError('DNS map differs from the personal issue receipt')
    return {'stamp': digest([state['user'], state['key'], enabled]), 'enabled': enabled,
            'active': enabled, 'kind': kind, 'user': state['user'], 'key_fingerprint': tx.digest(state['key'].encode())}


def probe_lampac(account):
    import lampac_accounts as a
    c, e = a.load()
    row = next(r for r in a.accounts(c, e) if a.identifier(r['id']) == account)
    loaded = a.probe(row['id'], True)['user']
    if bool(loaded.get('ban', False)) != bool(row.get('ban', False)):
        raise RuntimeError('Lampac runtime ban differs from configuration')
    if not a.expiration_matches(loaded['expires'], row['expires']):
        raise RuntimeError('Lampac runtime expiration differs from configuration')


def check(kind, account):
    result = status(kind, account)
    if kind == 'lampac': probe_lampac(account)
    elif kind == 'torrserver':
        import torrserver_native as t
        if t.authenticate(account, t.load()['users'][account]) != result['enabled']:
            raise RuntimeError('TorrServer authentication did not confirm access')
    else:
        import subscriber_dns_node as d
        d.probe(dns_record(account)[1]['key'], 200 if result['enabled'] else 403)
    return {**result, 'verified': True, 'checked_at': time.time()}


def require(kind, account, expected):
    current = status(kind, account)
    if current['stamp'] != expected: raise ValueError('Access changed; repeat preview')
    return current


def set_access(kind, account, enabled, expected):
    validate(kind, account)
    if type(enabled) is not bool or not isinstance(expected, str) or not re.fullmatch('[a-f0-9]{64}', expected):
        raise ValueError('Explicit access state and fingerprint required')
    if kind == 'lampac':
        import lampac_accounts as a
        # transaction.apply rechecks BOTH source files under its shared lock.
        before = a.transaction.snapshot()
        current = require(kind, account, expected)
        if current['enabled'] == enabled: return check(kind, account)
        c, e = a.load(); newc, newe = copy.deepcopy(c), copy.deepcopy(e)
        row = next(r for r in a.accounts(newc, newe) if a.identifier(r['id']) == account)
        row['ban'] = not enabled
        if not any(not r.get('ban', False) and a.expiration(r['expires']) > datetime.now(timezone.utc) for r in a.accounts(newc, newe)):
            raise ValueError('Last working Lampac account is protected')
        encode = lambda v: (json.dumps(v, ensure_ascii=False, indent=2) + '\n').encode()
        changes = {}
        if c != newc: changes[a.transaction.CONFIG] = encode(newc)
        if e != newe: changes[a.transaction.USERS] = encode(newe)
        result = a.transaction.apply(changes, before, lambda: probe_lampac(account))
    elif kind == 'torrserver':
        import torrserver_native as t
        with t.locked():
            from native_core_update import ensure_idle
            ensure_idle(); current = require(kind, account, expected)
            if current['enabled'] == enabled: return check(kind, account)
            value = t.load(); disabled = set(value.get('disabled', []))
            disabled.discard(account) if enabled else disabled.add(account)
            if disabled: value['disabled'] = sorted(disabled)
            else: value.pop('disabled', None)
            t.validate(value)
            result = t.transact('accounts', t.health(), new_registry=value)
    else:
        result = set_dns(account, enabled, expected)
    return {**check(kind, account), 'changed': True,
            'transaction': result.get('transaction', result.get('operation')), 'vpn_restarted': False}


def rollback_dns(account, change):
    import subscriber_dns_node as d
    with d.locked(): return _rollback_dns(d, account, change)


def recover_dns_due():
    import subscriber_dns_node as d
    result=[]
    for path in d.BASE.glob('*/state.json'):
        receipt=json.loads(path.read_text()).get('access_change', {})
        if receipt.get('state') != 'prepared' or receipt.get('created', time.time())+120 > time.time(): continue
        try:
            rollback_dns(path.parent.name, receipt['id'])
            result.append({'operation':path.parent.name,'state':'access_rolled_back'})
        except Exception: result.append({'operation':path.parent.name,'state':'recovery_needed'})
    return result


def _rollback_dns(d, account, change):
    state = d.read(account); receipt = state.get('access_change', {})
    if receipt.get('id') != change or receipt.get('state') != 'prepared': return
    backup = (d.folder(account) / ('access-' + change + '.before')).read_bytes()
    if tx.digest(backup) != receipt['before']: raise ValueError('Damaged DNS access backup')
    if tx.digest(d.MAP.read_bytes()) not in (receipt['before'], receipt['after']):
        raise ValueError('DNS changed outside operation; stale recovery refused')
    tx.atomic(d.MAP, backup, d.MAP.stat()); d.reload()
    d.probe(state['key'], 200 if receipt['was_enabled'] else 403)
    state['state'] = 'committed' if receipt['was_enabled'] else 'paused'
    receipt['state'] = 'rolled_back'; d.save(account, state)


def set_dns(account, enabled, expected):
    import subscriber_dns_node as d
    with d.locked():
        current = require('dns', account, expected)
        if current['enabled'] == enabled: return {'changed': False}
        account, state = dns_record(account)
        d.folder(account).mkdir(mode=0o700, exist_ok=True)
        original = d.MAP.read_bytes(); change = uuid.uuid4().hex
        updated = d.render(original.decode(), state['identity'], state['key'] if enabled else None).encode()
        tx.atomic(d.folder(account) / ('access-' + change + '.before'), original)
        receipt = {'id': change, 'state': 'prepared', 'was_enabled': current['enabled'],
                   'before': tx.digest(original), 'after': tx.digest(updated), 'created': time.time()}
        state['access_change'] = receipt; d.save(account, state)
        unit = 'dkbox2-dns-access-' + change
        try:
            tx.run(['systemd-run', '--unit=' + unit, '--on-active=2m', '--timer-property=AccuracySec=1s',
                    '/usr/bin/python3', str(Path(__file__).resolve()), 'rollback-dns', account, change])
            tx.run(['systemctl', 'is-active', '--quiet', unit + '.timer'])
            tx.atomic(d.MAP, updated, d.MAP.stat()); d.reload()
            d.probe(state['key'], 200 if enabled else 403); d.probe('invalid', 403)
            if tx.digest(d.MAP.read_bytes()) != receipt['after']: raise RuntimeError('DNS access readback mismatch')
            if time.time() - receipt['created'] >= 120: raise RuntimeError('DNS access check expired')
            state['state'] = 'committed' if enabled else 'paused'
            receipt['state'] = 'committed'; d.save(account, state)
            tx.run(['systemctl', 'stop', unit + '.timer'])
        except BaseException:
            _rollback_dns(d, account, change)
            raise
        return {'transaction': change}


def main():
    import sys
    if os.geteuid() != 0: raise PermissionError('Root required')
    os.umask(0o077)
    if len(sys.argv) == 4 and sys.argv[1] == 'rollback-dns':
        validate('dns', sys.argv[2])
        if not re.fullmatch('[a-f0-9]{32}', sys.argv[3]): raise ValueError('Invalid recovery ID')
        rollback_dns(sys.argv[2], sys.argv[3]); return
    import argparse
    p = argparse.ArgumentParser(); p.add_argument('action', choices=['status', 'set'])
    p.add_argument('--kind', required=True); p.add_argument('--account', required=True)
    p.add_argument('--enabled', choices=['yes', 'no']); p.add_argument('--expected')
    a = p.parse_args()
    try:
        result = check(a.kind, a.account) if a.action == 'status' else set_access(a.kind, a.account, a.enabled == 'yes', a.expected)
    except Exception:
        restored = False
        try: restored = a.action == 'set' and check(a.kind, a.account)['stamp'] == a.expected
        except Exception: pass
        print(json.dumps({'ok': False, 'restored': restored, 'error': 'Access change not confirmed; inspect local recovery receipt'}))
        raise SystemExit(1)
    print(json.dumps(result))


if __name__ == '__main__': main()
