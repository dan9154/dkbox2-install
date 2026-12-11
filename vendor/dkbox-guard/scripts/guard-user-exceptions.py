#!/usr/bin/env python3
"""Transactional single-host exceptions; never unban or reload Fail2Ban."""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import uuid

POLICY = Path('/etc/dkbox-guard/policy.json')
STATE = Path('/var/lib/dkbox-guard')
CONFIG = Path('/etc/fail2ban/jail.d/zz-dkbox-guard-peers.local')
JAILS = ('sshd', 'dkbox-nginx-scanner')
ROOT = STATE / 'exception-transactions'


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def engine():
    spec = importlib.util.spec_from_file_location('guard_exception_engine', Path(__file__).with_name('dkbox-guard.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=25).stdout.strip()


def ignored(jail):
    text = run('fail2ban-client', 'get', jail, 'ignoreip')
    result = set()
    for line in text.splitlines()[1:]:
        token = line.strip().lstrip('|`+- ').strip()
        if not token:
            continue
        # Unsupported hostname entries are not silently discarded.
        result.add(str(ipaddress.ip_network(token, strict=False)))
    return sorted(result)


def file_value(path):
    return base64.b64encode(path.read_bytes()).decode() if path.exists() else None


def put(path, value, e):
    if value is None:
        path.unlink(missing_ok=True)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile('wb', dir=path.parent, prefix='.exception-', delete=False) as stream:
            stream.write(base64.b64decode(value, validate=True))
            stream.flush()
            os.fsync(stream.fileno())
            temporary = Path(stream.name)
        temporary.chmod(0o600)
        os.replace(temporary, path)


@contextmanager
def lock():
    ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (ROOT / 'transaction.lock').open('a') as stream:
        if os.name == 'posix':
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX)
        yield


@contextmanager
def mutation_lock():
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (STATE / 'mutation.lock').open('a') as stream:
        if os.name == 'posix':
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def check_bans(e, policy, address):
    report = e.unified_blocks(e.decisions_report(policy, STATE))
    if not report.get('complete') or not report.get('fail2ban_available'):
        raise ValueError('Не удалось проверить все действующие блокировки')
    for row in [*report['entries'], *report.get('pending', [])]:
        if ipaddress.ip_address(address) in ipaddress.ip_network(row['target'], strict=False):
            raise ValueError('Сначала отдельно снимите существующий бан адреса или подсети')


def build(address, enabled):
    e = engine()
    peer_transaction = STATE / 'peer-exceptions-transaction.json'
    if peer_transaction.exists():
        pending = e.load_object(peer_transaction)
        if not pending.get('committed') and not pending.get('rolled_back'):
            raise ValueError('Сначала завершите или откатите изменение служебных адресов')
    address = str(ipaddress.ip_address(address))
    cidr = str(ipaddress.ip_network(address))
    raw = e.load_object(POLICY)
    policy = e.validate_policy(raw)
    if address in e.local_node_addresses() or address in e.active_ssh_peers():
        raise ValueError('Собственный адрес и текущий SSH-сеанс нельзя менять этим мастером')
    if e.address_status(policy, address)['management']:
        raise ValueError('Служебное исключение ноды нельзя менять здесь')
    check_bans(e, policy, address)
    if e.address_status(policy, address)['manual_block']:
        raise ValueError('Сначала отдельно снимите ручное правило блокировки')
    if CONFIG.exists() and not CONFIG.read_text().startswith('# Managed by DKBOX Guard:'):
        raise ValueError('Файл исключений не принадлежит Guard; он не будет перезаписан')
    existing = {j: ignored(j) for j in JAILS}
    values = raw.setdefault('trusted', {}).setdefault('allow_cidrs', [])
    if not enabled and cidr not in values:
        raise ValueError('Отдельного исключения этого IP нет; чужие и широкие исключения не удаляются')
    values[:] = [v for v in values if v != cidr]
    if enabled:
        values.append(cidr)
    updated = e.validate_policy(raw)
    wanted = {}
    for jail in JAILS:
        wanted[jail] = sorted((set(existing[jail]) | {cidr}) if enabled else (set(existing[jail]) - {cidr}))
    config = '# Managed by DKBOX Guard: service peers and existing exclusions.\n'
    for jail in JAILS:
        config += '[' + jail + ']\nignoreip = ' + ' '.join(wanted[jail]) + '\n\n'
    before = {'policy': file_value(POLICY), 'config': file_value(CONFIG)}
    after = {'policy': base64.b64encode((json.dumps(raw, ensure_ascii=False, indent=2) + '\n').encode()).decode(),
             'config': base64.b64encode(config.encode()).decode()}
    identity = {'before': before, 'after': after, 'ignored_before': existing,
                'ignored_after': wanted, 'address': address, 'enabled': enabled}
    return {**identity, 'plan_id': hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:24],
            'remaining_trust_sources': [v for v in updated['trusted']['allow_cidrs'] + updated['inline_lists']['allow_cidrs']
                if ipaddress.ip_address(address) in ipaddress.ip_network(v, strict=False)],
            'existing_bans_released': False, 'can_apply_safely': True}


def adjust(jail, current, wanted):
    def wire(value):
        network = ipaddress.ip_network(value)
        return str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network)
    for value in sorted(set(wanted) - set(current)):
        run('fail2ban-client', 'set', jail, 'addignoreip', wire(value))
    for value in sorted(set(current) - set(wanted)):
        run('fail2ban-client', 'set', jail, 'delignoreip', wire(value))
    if ignored(jail) != sorted(wanted):
        raise RuntimeError('Fail2Ban не подтвердил исключения ' + jail)


def restore_locked(path, e):
    item = e.load_object(path)
    if item.get('operation') != 'user-exception' or item.get('schema_version') != 1:
        raise ValueError('Неизвестная транзакция исключения')
    if item.get('committed') or item.get('rolled_back'):
        return {'changed': False}
    for key, target in [('policy', POLICY), ('config', CONFIG)]:
        if file_value(target) not in (item['before'][key], item['after'][key]):
            raise RuntimeError('Файлы изменены извне; откат не перезапишет чужие изменения')
    current = {j: ignored(j) for j in JAILS}
    for jail in JAILS:
        if jail not in item.get('runtime_started', []):
            continue
        before, after = set(item['ignored_before'][jail]), set(item['ignored_after'][jail])
        # Only undo this transaction's delta; retain unrelated runtime additions.
        wanted = (set(current[jail]) - (after - before)) | (before - after)
        adjust(jail, current[jail], wanted)
    for key, target in [('policy', POLICY), ('config', CONFIG)]:
        put(target, item['before'][key], e)
    if e.enforcement_installed(STATE):
        e.sync_enforcement(e.validate_policy(e.load_object(POLICY)), STATE)
    item['rolled_back'] = True
    e.atomic_json(path, item)
    return {'rolled_back': True}


def rollback(identifier):
    if not re.fullmatch(r'[a-f0-9]{32}', identifier):
        raise ValueError('Неверный ID транзакции')
    with mutation_lock(), lock():
        return restore_locked(ROOT / (identifier + '.json'), engine())


def apply(address, enabled, expected):
    e = engine()
    with lock():
        for old in ROOT.glob('*.json'):
            prior = e.load_object(old)
            if not prior.get('committed') and not prior.get('rolled_back'):
                raise ValueError('Сначала завершите или откатите предыдущую операцию исключений')
        item = build(address, enabled)
        if item['plan_id'] != expected:
            raise ValueError('Состояние изменилось; откройте новый план')
        identifier = uuid.uuid4().hex
        path = ROOT / (identifier + '.json')
        unit = 'dkbox-guard-exception-' + identifier
        item.update(schema_version=1, operation='user-exception', committed=False,
                    created_at=time.time(), boot_id=boot_id(), runtime_started=[])
        e.atomic_json(path, item)
        try:
            run('systemd-run', '--unit=' + unit, '--on-active=120s', '/usr/bin/python3', str(Path(__file__).resolve()), 'rollback', identifier)
            run('systemctl', 'is-active', '--quiet', unit + '.timer')
            for key, target in [('policy', POLICY), ('config', CONFIG)]:
                if file_value(target) != item['before'][key]:
                    raise RuntimeError('Файлы изменились после плана')
            put(CONFIG, item['after']['config'], e)
            run('fail2ban-client', '-t')
            for jail in JAILS:
                current = ignored(jail)
                if current != item['ignored_before'][jail]:
                    raise RuntimeError('Исключения Fail2Ban изменились после плана')
                item['runtime_started'].append(jail)
                e.atomic_json(path, item)
                adjust(jail, current, item['ignored_after'][jail])
            check_bans(e, e.validate_policy(e.load_object(POLICY)), address)
            put(POLICY, item['after']['policy'], e)
            if e.enforcement_installed(STATE):
                e.sync_enforcement(e.validate_policy(e.load_object(POLICY)), STATE)
            for key, target in [('policy', POLICY), ('config', CONFIG)]:
                if file_value(target) != item['after'][key]:
                    raise RuntimeError('Не подтверждены файлы исключений')
            item['committed'] = True
            e.atomic_json(path, item)
        except Exception:
            restore_locked(path, e)
            raise
        try:
            run('systemctl', 'stop', unit + '.timer')
        except subprocess.SubprocessError:
            pass  # Committed manifest makes any later timer invocation a no-op.
        return {'saved': True, 'address': address, 'enabled': enabled,
                'existing_bans_released': False, 'verified_jails': list(JAILS), 'backup': str(path)}


def recover():
    e = engine()
    boot = boot_id()
    results, errors = [], []
    with mutation_lock(), lock():
        for path in ROOT.glob('*.json'):
            try:
                item = e.load_object(path)
                if item.get('committed') or item.get('rolled_back'):
                    continue
                if item.get('boot_id') == boot and time.time() - item['created_at'] < 120:
                    continue
                results.append(restore_locked(path, e))
            except Exception as error:
                errors.append({'transaction': path.stem, 'error': str(error)})
    return {'results': results, 'errors': errors}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['rollback', 'recover'])
    parser.add_argument('identifier', nargs='?')
    args = parser.parse_args()
    result = rollback(args.identifier or '') if args.action == 'rollback' else recover()
    print(json.dumps(result, ensure_ascii=False))
    raise SystemExit(1 if result.get('errors') else 0)
