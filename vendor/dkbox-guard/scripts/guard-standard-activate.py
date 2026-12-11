#!/usr/bin/env python3
"""Checked activation of the seeded preset; never overwrites operator policies."""
import argparse
import base64
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

HERE = Path(__file__).resolve().parent
STATE = Path('/var/lib/dkbox-guard')
POLICY = Path('/etc/dkbox-guard/policy.json')
RULES = STATE / 'rule-settings.json'
MANIFEST = STATE / 'standard-activation.json'


def engine():
    spec = importlib.util.spec_from_file_location('guard_standard_core', HERE / 'dkbox-guard.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=90).stdout


def candidate(policy, rules):
    if rules.get('activation') != 'pending-checks' or policy.get('mode') != 'observe':
        return None
    if policy.get('inline_lists', {}).get('deny_cidrs'):
        raise ValueError('Ручные запреты требуют отдельного подтверждения, стандартный профиль не применён')
    expected = {r['id']: r for r in engine().STRICT_TRIAL_RULES['rules']}
    if set(expected) != {r['id'] for r in rules['rules']} or any(
            r.get('mode') != 'observe' or bool(r.get('retired')) != (r['id'] in engine().RETIRED_STANDARD_RULES) or r.get('seconds') != 86400
            or r.get('repeat_seconds') != [604800, 2592000]
            or any(r.get(k) != expected[r['id']].get(k) for k in ('events', 'window_seconds', 'enabled'))
            for r in rules['rules']):
        raise ValueError('Установочные правила изменены пользователем; выберите режим вручную')
    value = json.loads(json.dumps(rules))
    for rule in value['rules']:
        rule.update(mode='off' if rule.get('retired') or not rule.get('enabled', True) else 'block', enabled_at=engine().iso())
    value.update(activation='active', ssh_owner='fail2ban', preset_enabled_at=engine().iso())
    updated = json.loads(json.dumps(policy))
    updated['mode'] = 'enforce'
    updated['modules'].update(ssh_bruteforce='strict', web_scanners='strict', temporary_bans='off')
    return updated, value


def check(policy):
    e = engine()
    run('/usr/sbin/sshd', '-t')
    actual_ports = sorted({int(line.split()[1]) for line in run('/usr/sbin/sshd', '-T').splitlines() if line.startswith('port ')})
    if actual_ports != e.ssh_ports(policy):
        raise ValueError('Порты SSH в Guard отличаются от настроек SSH; сначала синхронизируйте порт')
    run('/usr/sbin/nginx', '-t')
    report = e.fail2ban_report()
    for jail, scope in [('sshd', 'ssh'), (e.WEB_JAIL, 'web-only')]:
        if e.protection_configuration(report, jail, scope).get('state') != 'configured':
            raise ValueError('Не подтверждена безопасная область блокировки: ' + jail)
    settings = e.ssh_protection_status(report)
    if any(settings.get(k) != v for k, v in [('maxretry', 3), ('findtime', 900), ('bantime', 86400)]):
        raise ValueError('Базовые правила SSH не совпадают с установочным профилем')
    if not e.management_exceptions_status(policy)['ok']:
        raise ValueError('Исключения управляющих адресов не подтверждены')
    return {'ssh': 'configuration-checked', 'web': 'configuration-checked', 'end_to_end': 'not-tested'}


def recover(force=False):
    if not MANIFEST.is_file():
        return
    e = engine()
    saved = e.load_object(MANIFEST)
    if saved.get('committed') or saved.get('rolled_back'):
        return
    if not force and saved['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip() and time.time() < saved['deadline']:
        return
    for path, key in [(POLICY, 'policy'), (RULES, 'rules')]:
        before = base64.b64decode(saved[key + '_before'])
        after = base64.b64decode(saved[key + '_after'])
        if json.loads(path.read_bytes()) not in (json.loads(before), json.loads(after)):
            raise ValueError('Настройки изменены извне: автоматический откат остановлен')
    for path, key in [(POLICY, 'policy'), (RULES, 'rules')]:
        e.atomic_json(path, json.loads(base64.b64decode(saved[key + '_before'])))
    e.sync_enforcement(e.load_object(POLICY), STATE)
    if saved.get('collector_timer'):
        run('systemctl', 'start', 'dkbox-guard-collect.timer')
    saved['rolled_back'] = True
    e.atomic_json(MANIFEST, saved)


def activate(apply=False, mutation_lock=None):
    e = engine()
    policy = e.validate_policy(e.load_object(POLICY))
    rules = e.load_object(RULES)
    desired = candidate(policy, rules)
    if desired is None:
        return {'changed': False, 'reason': 'existing-settings-preserved'}
    # A first-node installation must have an explicit protected administrator.
    if not policy['trusted']['management_cidrs']:
        raise ValueError('Сначала добавьте адрес администратора в разрешённые адреса Guard')
    checks = check(policy)
    proposal = {'changed': False, 'rules': len(rules['rules']), 'mode': 'enforce', 'checks': checks,
                'ssh_scope': 'SSH only', 'web_scope': 'website only; VPN and subscriptions excluded'}
    if not apply:
        return proposal
    recover()
    if MANIFEST.is_file():
        pending = e.load_object(MANIFEST)
        if not (pending.get('committed') or pending.get('rolled_back')):
            raise ValueError('Предыдущая активация ещё не завершена')
    if not any(s.get('enabled', True) for s in policy['lists']['sources']):
        raise ValueError('Не настроен источник списков угроз для установочных правил')
    run('/usr/bin/python3', str(HERE / 'guard-fail2ban-history.py'), '--apply')
    e.update_lists(policy, STATE)
    # The executor's systemd service calls the Guard CLI, which needs the same
    # mutation lock.  Stop collection and release our lock while that service
    # starts, or the first installation deadlocks until systemd kills it.
    collector_timer_active = subprocess.run(
        ['systemctl', 'is-active', '--quiet', 'dkbox-guard-collect.timer']
    ).returncode == 0
    run('systemctl', 'stop', 'dkbox-guard-collect.timer', 'dkbox-guard-collect.service')
    if mutation_lock is not None:
        fcntl.flock(mutation_lock, fcntl.LOCK_UN)
    try:
        # Install an empty scoped executor first, with independent rollback.
        e.install_enforcement(policy, STATE)
    except Exception:
        if collector_timer_active:
            run('systemctl', 'start', 'dkbox-guard-collect.timer')
        raise
    finally:
        if mutation_lock is not None:
            fcntl.flock(mutation_lock, fcntl.LOCK_EX)
    identifier = uuid.uuid4().hex
    unit = 'dkbox-guard-standard-' + identifier
    saved = {'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
             'deadline': time.time() + 120, 'committed': False,
             'collector_timer': collector_timer_active}
    for path, key, content in [(POLICY, 'policy', desired[0]), (RULES, 'rules', desired[1])]:
        saved[key + '_before'] = base64.b64encode(path.read_bytes()).decode()
        saved[key + '_after'] = base64.b64encode(json.dumps(content).encode()).decode()
    e.atomic_json(MANIFEST, saved)
    try:
        run('systemd-run', '--unit=' + unit, '--on-active=120s', '/usr/bin/python3', str(Path(__file__).resolve()), '--rollback')
        run('systemctl', 'is-active', '--quiet', unit + '.timer')
        e.atomic_json(RULES, desired[1])
        e.atomic_json(POLICY, desired[0])
        e.sync_enforcement(desired[0], STATE)
        check(desired[0])
        if not e.enforcement_status(desired[0], STATE)['persistent']:
            raise RuntimeError('Исполнитель Guard не подтвердил запуск')
        if e.load_object(RULES) != desired[1]:
            raise RuntimeError('Правила не сохранились')
        if time.time() >= saved['deadline'] or e.load_object(MANIFEST).get('rolled_back'):
            raise RuntimeError('Время подтверждения активации истекло')
        saved['committed'] = True
        e.atomic_json(MANIFEST, saved)
    except Exception:
        recover(force=True)
        raise
    if saved['collector_timer']:
        run('systemctl', 'start', 'dkbox-guard-collect.timer')
    run('systemctl', 'stop', unit + '.timer')
    return {**proposal, 'changed': True, 'backup': str(MANIFEST)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--rollback', action='store_true')
    parser.add_argument('--recover', action='store_true')
    args = parser.parse_args()
    try:
        if args.rollback or args.recover:
            recover(force=args.rollback)
        else:
            STATE.mkdir(parents=True, exist_ok=True)
            with (STATE / 'mutation.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                print(json.dumps(activate(args.apply, lock), ensure_ascii=False))
    except Exception as error:
        raise SystemExit('Guard: активация не завершена: ' + str(error))
