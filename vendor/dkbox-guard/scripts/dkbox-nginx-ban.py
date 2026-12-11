#!/usr/bin/env python3
"""Fail2Ban action: block web requests in Nginx without touching VPN ports."""
import fcntl
import hashlib
import ipaddress
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

ROOT = pathlib.Path('/etc/nginx/dkbox-web-guard')
STATE = ROOT / 'blocked.json'
MAP = ROOT / 'blocked.map'
LOCK = ROOT / 'blocked.lock'


def atomic(path, content):
    with tempfile.NamedTemporaryFile('w', dir=path.parent, prefix='.blocked-', delete=False) as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
        temp = pathlib.Path(stream.name)
    os.chmod(temp, 0o640)
    os.replace(temp, path)


def reload_nginx():
    subprocess.run(['/usr/sbin/nginx', '-t'], check=True, capture_output=True, timeout=15)
    subprocess.run(['/bin/systemctl', 'reload', 'nginx'], check=True, capture_output=True, timeout=15)


def restore_pending(journal):
    """Recover a process interruption before accepting another mutation."""
    if not journal.is_file():
        return
    saved = json.loads(journal.read_text())
    for path, value in [(STATE, saved['state']), (ROOT/'managed.json', saved['managed']), (MAP, saved['map'])]:
        atomic(path, value)
    if not system_stopping():
        reload_nginx()
    journal.unlink()


def record_expiry(owners, effective, now, confirmed=True):
    """A bounded, deduplicated audit of timer removals without the collector."""
    expired = [item for item in owners if item['expires_at'] <= now]
    if not expired:
        return
    target = ROOT/'expiry-history.json'
    history = json.loads(target.read_text()) if target.is_file() else []
    known = {row['web_decision_id'] for row in history}
    for item in expired:
        identity = 'expiry-' + hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()[:24]
        if identity in known:
            continue
        history.append({'web_decision_id': identity, 'timestamp': datetime.fromtimestamp(now, timezone.utc).isoformat(),
                        'target': str(ipaddress.ip_network(item['address'])), 'remote_ip': item['address'],
                        'rule_id': item['owner'], 'reason': 'expired-owner', 'decision': 'owner-expired',
                        'scope': 'web-only', 'origin': 'managed-web-rule', 'enforcement': 'applied' if confirmed else 'on-next-start',
                        'expires_at': datetime.fromtimestamp(item['expires_at'], timezone.utc).isoformat(),
                        'remaining_blocked': item['address'] in effective})
    atomic(target, json.dumps(history[-2000:])+'\n')


def system_stopping():
    # During shutdown Nginx's stop job and a synchronous reload can deadlock.
    # Persist the map for the next boot; do not request new service jobs.
    try:
        result = subprocess.run(['/bin/systemctl', 'is-system-running'],
                                capture_output=True, text=True, timeout=3)
        return result.stdout.strip() == 'stopping'
    except (OSError, subprocess.TimeoutExpired):
        return False


def apply(action, address=None, *, leases=None):
    ip = str(ipaddress.ip_address(address)) if action in {'ban', 'unban'} else None
    if action not in {'ban', 'unban', 'sync-managed', 'refresh'}:
        raise ValueError('Unknown web-ban action')
    now = time.time()
    if action == 'sync-managed':
        if not isinstance(leases, list):
            raise ValueError('Managed leases must be a list')
        normalized = []
        seen = set()
        for item in leases:
            owner = item['owner']
            host = str(ipaddress.ip_address(item['address']))
            end = item['expires_at']
            if not isinstance(owner, str) or not owner or len(owner) > 160 or any(not c.isprintable() for c in owner):
                raise ValueError('Invalid owner')
            if type(end) not in (int, float) or not 0 < end <= now + 2592000 + 60:
                raise ValueError('Invalid lease deadline')
            if (owner, host) in seen:
                raise ValueError('Duplicate owner/address')
            seen.add((owner, host))
            normalized.append({'owner': owner, 'address': host, 'expires_at': end})
    ROOT.mkdir(parents=True, exist_ok=True)
    with LOCK.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        journal = ROOT / 'pending.json'
        restore_pending(journal)
        managed_path = ROOT / 'managed.json'
        old_managed = managed_path.read_text() if managed_path.is_file() else '[]\n'
        managed = normalized if action == 'sync-managed' else json.loads(old_managed)
        managed = [item for item in managed if item['expires_at'] > now]
        old = STATE.read_text() if STATE.is_file() else '[]\n'
        addresses = {str(ipaddress.ip_address(v)) for v in json.loads(old)}
        if action == 'ban':
            addresses.add(ip)
        elif action == 'unban':
            addresses.discard(ip)

        previous_map = MAP.read_text() if MAP.is_file() else ''
        # Fail2Ban owns blocked.json; Guard owns managed.json. Neither can
        # remove the other's lease. Only the union is rendered into Nginx.
        effective = addresses | {str(ipaddress.ip_address(item['address'])) for item in managed}
        next_map = ''.join(f'{item} 1;\n' for item in sorted(effective))
        next_state = json.dumps(sorted(addresses)) + '\n'
        next_managed = json.dumps(managed) + '\n'
        if next_map == previous_map and next_state == old and next_managed == old_managed:
            return {'addresses': sorted(effective), 'changed': False}
        atomic(journal, json.dumps({'state': old, 'managed': old_managed, 'map': previous_map}))
        atomic(STATE, next_state)
        atomic(managed_path, next_managed)
        atomic(MAP, next_map)
        if next_map == previous_map:
            record_expiry(json.loads(old_managed), effective, now)
            journal.unlink()
            return {'addresses': sorted(effective), 'changed': False}
        if system_stopping():
            # Persist the reason, but do not claim runtime confirmation during shutdown.
            record_expiry(json.loads(old_managed), effective, now, confirmed=False)
            journal.unlink()
            return
        try:
            reload_nginx()
        except Exception as error:
            atomic(STATE, old)
            atomic(managed_path, old_managed)
            atomic(MAP, previous_map)
            try:
                reload_nginx()
            except Exception as rollback_error:
                raise RuntimeError(
                    'Nginx did not apply the ban; previous files were restored, '
                    'but runtime rollback could not be confirmed'
                ) from rollback_error
            journal.unlink()
            raise error
        record_expiry(json.loads(old_managed), effective, now)
        journal.unlink()
        return {"addresses": sorted(effective), "changed": True}


if __name__ == '__main__':
    if sys.argv[1:] == ['capabilities']:
        print(json.dumps({'managed_owners': 1}))
    elif sys.argv[1:] == ['sync-managed']:
        print(json.dumps(apply('sync-managed', leases=json.load(sys.stdin))))
    elif sys.argv[1:] == ['refresh']:
        print(json.dumps(apply('refresh')))
    elif len(sys.argv) == 3:
        apply(sys.argv[1], sys.argv[2])
    else:
        raise SystemExit('usage: dkbox-nginx-ban.py ban|unban IP | sync-managed | refresh | capabilities')
