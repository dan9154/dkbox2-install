"""Narrow exact-ticket rollback action; tested contract: Fail2Ban 1.0.2 only.

Fail2Ban's public banip API cannot restore per-IP expiry. The small private
BanManager boundary below is version-gated and serialized with its own lock.
Never replace the jail's bantime, enqueue a new failure, or edit SQLite directly.
"""
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat

from fail2ban.version import version
from fail2ban.server.action import ActionBase, CommandAction
from fail2ban.server.actions import Actions
from fail2ban.server.ipdns import IPAddr
from fail2ban.server.mytime import MyTime
from fail2ban.server.ticket import BanTicket

ROOT = Path('/var/lib/dkbox-guard/release-rollback')


class ExactRestore(ActionBase):
    guard_protocol = 'dkbox-exact-restore-1'

    def _state(self):
        if version != '1.0.2':
            raise RuntimeError('Exact restore is not verified for this Fail2Ban version')
        if self._jail.name not in {'sshd', 'dkbox-nginx-scanner'} or self._jail.database is None:
            raise RuntimeError('Unsupported jail or no persistent database')
        manager = self._jail.actions.banManager
        lock = getattr(manager, '_BanManager__lock', None)
        entries = getattr(manager, '_BanManager__banList', None)
        if lock is None or not isinstance(entries, dict) or not hasattr(manager, '_nextUnbanTime'):
            raise RuntimeError('Unsupported BanManager contract')
        executors = [(name, action) for name, action in self._jail.actions.items() if action is not self]
        allowed = {'nftables', 'nftables-multiport'} if self._jail.name == 'sshd' else {'dkbox-nginx-only'}
        if len(executors) != 1 or executors[0][0] not in allowed or not isinstance(executors[0][1], CommandAction):
            raise RuntimeError('Unsupported action layout')
        return manager, lock, entries, executors[0][1]

    def capability(self):
        self._state()
        return self.guard_protocol

    def start(self): pass
    def stop(self): pass
    def ban(self, aInfo): pass
    def unban(self, aInfo): pass

    def _snapshot(self, ticket):
        duration = ticket.getBanTime(self._jail.actions.getBanTime())
        if type(duration) is not int or duration <= 0:
            raise ValueError('Only finite bans support exact rollback')
        return {'address': str(ticket.getID()), 'jail': self._jail.name,
                'started_at': math.floor(ticket.getTime()), 'bantime': duration,
                'ban_count': ticket.getBanCount()}

    def snapshot(self, address):
        address = str(ipaddress.ip_address(address))
        _, lock, entries, _ = self._state()
        with lock:
            ticket = entries.get(IPAddr(address))
            if ticket is None or not ticket.banned:
                raise ValueError('No confirmed ban to snapshot')
            result = self._snapshot(ticket)
            if result['started_at'] + result['bantime'] <= MyTime.time():
                raise ValueError('Ban already expired')
            return json.dumps(result)

    def snapshot_any(self, address):
        address = str(ipaddress.ip_address(address))
        _, lock, entries, _ = self._state()
        with lock:
            ticket = entries.get(IPAddr(address))
            return json.dumps(None if ticket is None else self._snapshot(ticket))

    def assign(self, transaction):
        """Create one finite manual ban from a root-owned, short-lived manifest."""
        if not isinstance(transaction, str) or not re.fullmatch(r'[0-9a-f]{32}', transaction):
            raise ValueError('Invalid transaction')
        path = ROOT.parent / 'manual-ban-transactions' / (transaction + '.json')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, encoding='utf-8') as stream:
            info = os.fstat(stream.fileno())
            if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_size > 65536:
                raise ValueError('Unsafe manual ban manifest')
            value = json.load(stream)
        if value.get('operation') != 'manual-service-ban' or value.get('committed') or value.get('rolled_back'):
            raise ValueError('Inactive manual ban operation')
        saved = value['assigned']
        address = str(ipaddress.ip_address(saved['address']))
        if saved['jail'] != self._jail.name or type(saved['bantime']) is not int or not 60 <= saved['bantime'] <= 2592000:
            raise ValueError('Invalid manual ban scope or duration')
        if not value['created_at'] <= MyTime.time() < value['deadline']:
            raise ValueError('Manual ban plan expired')
        manager, lock, entries, executor = self._state()
        with lock:
            if IPAddr(address) in entries:
                raise ValueError('Address already banned; existing ban preserved')
            ticket = BanTicket(address, saved['started_at'])
            ticket.setBanTime(saved['bantime']);ticket.setBanCount(saved['ban_count'], always=True)
            ticket.restored = True
            entries[ticket.getID()] = ticket
            manager._nextUnbanTime = min(manager._nextUnbanTime, ticket.getEndOfBanTime())
            self._jail.database.addBan(self._jail, ticket)
            executor.ban(Actions.ActionInfo(ticket, self._jail))
            ticket.banned = True;ticket.banEpoch = self._jail.actions.banEpoch
            return json.dumps({'assigned': True, 'snapshot': self._snapshot(ticket)})

    def restore(self, transaction):
        if not isinstance(transaction, str) or not re.fullmatch(r'[0-9a-f]{32}', transaction):
            raise ValueError('Invalid transaction')
        fd = os.open(ROOT / (transaction + '.json'), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, encoding='utf-8') as stream:
            info = os.fstat(stream.fileno())
            if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_size > 65536:
                raise ValueError('Unsafe rollback manifest')
            manifest = json.load(stream)
        if manifest.get('schema_version') != 1 or manifest.get('operation') != 'fail2ban-unban':
            raise ValueError('Invalid rollback operation')
        if manifest.get('committed'):
            return json.dumps({'status': 'committed', 'changed': False})
        address = str(ipaddress.ip_address(manifest['address']))
        saved = manifest.get('snapshots', {}).get(self._jail.name)
        if not isinstance(saved, dict) or saved.get('address') != address or saved.get('jail') != self._jail.name:
            raise ValueError('Missing exact snapshot')
        for key in ('started_at', 'bantime', 'ban_count'):
            if type(saved.get(key)) is not int or saved[key] < (1 if key == 'bantime' else 0):
                raise ValueError('Invalid snapshot time/count')
        manager, lock, entries, executor = self._state()
        with lock:
            ticket = entries.get(IPAddr(address))
            if ticket is not None and self._snapshot(ticket) != saved:
                return json.dumps({'status': 'newer-ban-preserved', 'changed': False})
            # Expired original bans must not be resurrected by a delayed timer.
            if saved['started_at'] + saved['bantime'] <= MyTime.time():
                return json.dumps({'status': 'expired', 'changed': False})
            if ticket is not None and ticket.banned:
                return json.dumps({'status': 'restored', 'changed': False,
                                   'expires_at_epoch': saved['started_at'] + saved['bantime'],
                                   'ban_count': saved['ban_count']})
            if ticket is None:
                ticket = BanTicket(address, saved['started_at'])
                ticket.setBanTime(saved['bantime'])
                ticket.setBanCount(saved['ban_count'], always=True)
                ticket.restored = True
                entries[ticket.getID()] = ticket
                manager._nextUnbanTime = min(manager._nextUnbanTime, ticket.getEndOfBanTime())
            # Idempotent re-application also repairs a process interrupted after DB write.
            # No new failure/observer notification: no escalation or counter increment.
            self._jail.database.addBan(self._jail, ticket)
            executor.ban(Actions.ActionInfo(ticket, self._jail))
            ticket.banned = True
            ticket.banEpoch = self._jail.actions.banEpoch
            return json.dumps({'status': 'restored', 'changed': True,
                               'expires_at_epoch': saved['started_at'] + saved['bantime'],
                               'ban_count': saved['ban_count']})


Action = ExactRestore
