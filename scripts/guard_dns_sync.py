#!/usr/bin/env python3
"""Copy Guard CIDRs for the DNS observer and reload providers without bans."""

import fcntl
import grp
import ipaddress
import json
import os
from pathlib import Path
import pwd
import tempfile
import urllib.request

from guard_dns_observer import GUARD, POLICY, guard_cidrs
from guard_dot_policy import BASE, CATEGORIES


def _atomic(path, value, uid, gid):
    descriptor, name = tempfile.mkstemp(prefix='.guard-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(name, uid, gid)
        os.chmod(name, 0o640)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _reload(name, url_base):
    request = urllib.request.Request(url_base + '/api/plugins/guard_' + name + '_ip/reload',
                                     data=b'{}', headers={'Content-Type': 'application/json'},
                                     method='POST')
    with urllib.request.urlopen(request, timeout=5) as response:
        if response.status >= 300:
            raise RuntimeError('DNS list reload failed')


def sync(destination=Path(BASE), guard_root=GUARD, policy_path=POLICY,
         config=Path('/etc/dkbox2-dns/config.json'), url_base='http://127.0.0.1:19199'):
    if os.geteuid() != 0:
        raise PermissionError('Guard DNS sync requires root')
    groups, transaction = guard_cidrs(guard_root, policy_path)
    dns_user = pwd.getpwnam('dkbox2-dns')
    dns_group = grp.getgrnam('dkbox2-dns')
    destination.mkdir(parents=True, exist_ok=True)
    os.chown(destination, 0, dns_group.gr_gid)
    os.chmod(destination, 0o750)
    with (destination / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        enabled = any(item.get('tag') == 'guard_dot_threat'
                      for item in json.loads(config.read_text())['plugins'])
        changes = {}
        for short, full in zip(CATEGORIES, ('threat_feeds', 'government_networks', 'manual_deny')):
            cidrs = sorted({str(ipaddress.ip_network(raw, strict=False)) for raw in groups[full]})
            value = ('\n'.join(cidrs) + '\n').encode() if cidrs else b'# empty\n'
            path = destination / (short + '.cidr')
            old = path.read_bytes() if path.exists() else None
            if old != value:
                changes[short] = (path, old, value)
        updated = []
        try:
            for short, (path, _old, value) in changes.items():
                _atomic(path, value, 0, dns_group.gr_gid)
                updated.append(short)
            if enabled:
                for short in updated:
                    _reload(short, url_base)
        except Exception:
            for short in reversed(updated):
                path, old, _value = changes[short]
                if old is None:
                    path.unlink(missing_ok=True)
                else:
                    _atomic(path, old, 0, dns_group.gr_gid)
                if enabled and old is not None:
                    try:
                        _reload(short, url_base)
                    except Exception:
                        pass
            raise
    return {'list_version': transaction, 'updated': updated,
            'mode': 'observation_only', 'dns_user': dns_user.pw_name}


if __name__ == '__main__':
    print(json.dumps(sync()))
