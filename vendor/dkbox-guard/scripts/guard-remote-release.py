#!/usr/bin/env python3
"""Single-use, node-bound confirmation for the existing Guard release transaction."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

ROOT = Path('/var/lib/dkbox-guard/remote-release')
LINK = Path('/var/lib/dkbox-installer/primary-link.json')
COMMAND = '/usr/local/bin/dkbox-guard'
TTL = 300
# Exact rollback passed the real Linux lab; the adapter separately fails closed
# unless the installed Fail2Ban contract is the tested 1.0.2 implementation.
RELEASE_ACTIVATION_READY = True


def validate_request(action, value):
    extra = 'plan_id' if action == 'guard-release-prepare' else 'ticket'
    if action not in {'guard-release-prepare', 'guard-release-apply'}:
        raise ValueError('Неизвестная операция разблокировки')
    if not isinstance(value, dict) or set(value) != {'node_id', 'address', extra}:
        raise ValueError('Нужны нода, точный IP и подтверждение плана')
    if not isinstance(value['node_id'], str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,95}', value['node_id']):
        raise ValueError('Неверная нода')
    if not isinstance(value['address'], str):
        raise ValueError('Неверный IP')
    address = str(ipaddress.ip_address(value['address']))
    if not isinstance(value[extra], str) or not re.fullmatch(r'[0-9a-f]{' + ('24' if extra == 'plan_id' else '32') + '}', value[extra]):
        raise ValueError('Неверное подтверждение')
    return {**value, 'address': address}


def local_node():
    if LINK.exists():
        return json.loads(LINK.read_text(encoding='utf-8'))['node_id']
    return 'primary'


def call(args):
    result = subprocess.run([COMMAND, *args], capture_output=True, text=True, timeout=100, check=False)
    if result.returncode:
        if 'Не удалось проверить действующий бан в Fail2Ban, firewall или Nginx.' in result.stderr:
            raise RuntimeError('Не удалось проверить защиту на выбранной ноде. Бан не изменён. '
                               'Проверьте диагностику и права службы агента, затем откройте новый план.')
        raise RuntimeError('Guard не подтвердил операцию. Проверьте состояние и журнал на выбранной ноде.')
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise ValueError('Неверный ответ Guard')
    return value


def save(path, data):
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix='.ticket-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(data, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


@contextmanager
def locked(root):
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (root / 'operation.lock').open('a') as stream:
        if os.name == 'posix':
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == 'posix':
                fcntl.flock(stream, fcntl.LOCK_UN)


def checked_plan(address, plan_id):
    plan = call(['blocks', '--plan-release', address])
    expected = ipaddress.ip_network(address + '/' + str(ipaddress.ip_address(address).max_prefixlen))
    if (plan.get('operation') != 'release-exact-ban' or plan.get('plan_id') != plan_id
            or ipaddress.ip_network(plan.get('target', '')) != expected):
        raise ValueError('Блокировка изменилась. Откройте новый план.')
    if plan.get('can_apply_safely') is not True or plan.get('other_rules_preserved') is not True:
        raise ValueError('Этот бан не поддерживает безопасное снятие с откатом')
    sources = plan.get('sources')
    if not isinstance(sources, list) or not sources or len(sources) > 16:
        raise ValueError('Исполнители бана не подтверждены')
    for source in sources:
        if (not isinstance(source, dict) or source.get('origin') != 'fail2ban'
                or (source.get('module'), source.get('scope')) not in {
                    ('sshd', 'ssh'), ('dkbox-nginx-scanner', 'web-only')}):
            raise ValueError('Исполнитель или область бана не поддержаны')
        try:
            expiry = datetime.fromisoformat(source.get('expires_at') or '')
        except (TypeError, ValueError) as error:
            raise ValueError('Срок бана неизвестен; удалённое снятие пока недоступно') from error
        if expiry.tzinfo is None or expiry <= datetime.now(timezone.utc):
            raise ValueError('Срок бана не подтверждён; невозможно отличить повторную блокировку')
    return plan


def execute(action, request, root=None):
    request = validate_request(action, request)
    if not RELEASE_ACTIVATION_READY:
        raise RuntimeError('Удалённое снятие пока не включено для этого выпуска. '
                           'Доступен просмотр плана.')
    if request['node_id'] != local_node():
        raise ValueError('Подтверждение предназначено другой ноде')
    root = ROOT if root is None else root
    now = int(time.time())
    with locked(root):
        if action == 'guard-release-prepare':
            # Bounded audit retention; never delete a pending transaction automatically.
            files = list(root.glob('*.json'))
            for path in files:
                if now - path.stat().st_mtime > 30 * 86400:
                    old = json.loads(path.read_text(encoding='utf-8'))
                    if old.get('status') != 'applying':
                        path.unlink()
            if len(list(root.glob('*.json'))) >= 1000:
                raise ValueError('Достигнут лимит подтверждений; нужна диагностика истории операций')
            plan = checked_plan(request['address'], request['plan_id'])
            ticket = secrets.token_hex(16)
            entry = {**request, 'ticket': ticket, 'created_at': now, 'expires_at': now + TTL,
                     'status': 'prepared', 'plan': plan}
            save(root / (ticket + '.json'), entry)
            return {'node_id': request['node_id'], 'address': request['address'], 'ticket': ticket,
                    'plan_id': request['plan_id'], 'expires_at': entry['expires_at'],
                    'status': 'prepared', 'changed': False}
        path = root / (request['ticket'] + '.json')
        entry = json.loads(path.read_text(encoding='utf-8'))
        if any(entry.get(k) != request[k] for k in ('node_id', 'address', 'ticket')):
            raise ValueError('Подтверждение не соответствует адресу или ноде')
        if entry.get('status') == 'completed':
            # This is a historical result; a new ban must never be released by replay.
            return {**entry['result'], 'replayed': True, 'current_state_checked': False}
        if entry.get('status') != 'prepared':
            raise ValueError('Операция уже запускалась. Проверьте результат и получите новый план.')
        if now < entry['created_at'] or now >= entry['expires_at']:
            raise ValueError('Подтверждение устарело. Откройте новый план.')
        checked_plan(request['address'], entry['plan_id'])
        if not entry['created_at'] <= int(time.time()) < entry['expires_at']:
            raise ValueError('Подтверждение устарело во время проверки. Откройте новый план.')
        entry.update(status='applying', started_at=now)
        save(path, entry)  # Crash after this point must not allow an automatic second unban.
        try:
            result = call(['blocks', '--release', request['address'], '--plan-id', entry['plan_id']])
            expected = ipaddress.ip_network(request['address'] + '/' + str(ipaddress.ip_address(request['address']).max_prefixlen))
            if (result.get('released') is not True or ipaddress.ip_network(result.get('target', '')) != expected
                    or result.get('rollback') != 'canceled-after-verification'):
                raise RuntimeError('Снятие не подтверждено; проверьте результат отката на ноде')
            safe = {'node_id': request['node_id'], 'address': request['address'], 'status': 'completed',
                    'released': True, 'remaining': result.get('remaining', []),
                    'verified_at': int(time.time()), 'current_state_checked': True, 'replayed': False}
            entry.update(status='completed', result=safe)
            save(path, entry)
            return safe
        except Exception:
            entry.update(status='uncertain', finished_at=int(time.time()))
            save(path, entry)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--action', required=True, choices=['guard-release-prepare', 'guard-release-apply'])
    parser.add_argument('--payload', required=True)
    args = parser.parse_args()
    print(json.dumps(execute(args.action, json.loads(args.payload)), ensure_ascii=False))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired) as error:
        raise SystemExit('Разблокировка не подтверждена: ' + str(error))
