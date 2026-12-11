#!/usr/bin/env python3
"""Atomic prospective managed-rule settings with independent crash recovery."""
import argparse
import base64
import difflib
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import time
import uuid

spec = importlib.util.spec_from_file_location('exception_transaction', Path(__file__).with_name('guard-user-exceptions.py'))
X = importlib.util.module_from_spec(spec)
spec.loader.exec_module(X)
ROOT = X.STATE / 'rule-transactions'
TARGET = X.STATE / 'rule-settings.json'


def pending():
    return any(not (v.get('committed') or v.get('rolled_back'))
               for v in (json.loads(p.read_text()) for p in ROOT.glob('*.json')))


def plan(settings):
    e = X.engine()
    if not TARGET.is_file():
        raise ValueError('Правила Guard ещё не настроены на этой ноде')
    if pending():
        raise ValueError('Предыдущее изменение правила ещё не завершено')
    config = e.rule_settings(X.STATE)
    policy = e.validate_policy(e.load_object(X.POLICY))
    candidate = json.loads(json.dumps(config))
    if settings == {'web_executor': 'owned-nginx-v1'}:
        if policy['mode'] != 'enforce':
            raise ValueError('Сначала включите режим защиты')
        if e.protection_configuration(e.fail2ban_report(), e.WEB_JAIL, 'web-only')['state'] != 'configured':
            raise ValueError('Область веб-защиты не подтверждена')
        capabilities=json.loads(X.run('/usr/local/sbin/dkbox-nginx-ban.py','capabilities'))
        if capabilities.get('managed_owners') != 1:
            raise ValueError('Исполнитель независимых веб-банов не установлен')
        for unit in ['dkbox-guard-web-expiry.timer','dkbox-guard-web-release-recovery.timer']:
            X.run('systemctl','is-active','--quiet',unit)
            X.run('systemctl','is-enabled','--quiet',unit)
        X.run('nginx','-t')
        if config.get('web_executor') != 'owned-nginx-v1':
            state_path=X.STATE/'web-owned-state.json'
            if state_path.exists() and e.load_object(state_path).get('leases'):
                raise ValueError('Обнаружены прежние независимые баны; нужна сверка перед переходом')
        candidate['web_executor']='owned-nginx-v1'
    elif set(settings) == {'create_template', 'name', 'events', 'window_seconds'}:
        template, name = settings['create_template'], settings['name'].strip()
        if template not in {r['id'] for r in e.STRICT_TRIAL_RULES['rules']}:
            raise ValueError('Неизвестный тип события')
        if len([r for r in candidate['rules'] if r['id'].startswith('custom-')]) >= 100:
            raise ValueError('Допускается до 100 собственных правил')
        identifier = 'custom-' + hashlib.sha256((str(before_config := X.file_value(TARGET)) + json.dumps(settings, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()[:16]
        rule = {'id': identifier, 'template': template, 'name': name,
                'enabled': True, 'mode': 'off', 'scope': 'ssh' if template.startswith('ssh-') else 'web',
                'events': settings['events'], 'window_seconds': settings['window_seconds'],
                'seconds': 86400, 'repeat_seconds': [604800, 2592000], 'ports': [], 'enabled_at': '1970-01-01T00:00:00+00:00'}
        e.validate_custom_rule(rule)
        if any(r['id'] == identifier for r in candidate['rules']):
            raise ValueError('Такое правило уже создано')
        candidate['rules'].append(rule)
    elif settings == {'preset': e.STANDARD_PRESET}:
        candidate = e.standard_rule_settings(config)
    else:
        rule = next((r for r in candidate['rules'] if r['id'] == settings['id']), None)
        if not rule:
            raise ValueError('Правило не найдено')
        if config.get('ssh_owner') == 'fail2ban' and rule['id'] in {'ssh-login-failure', 'ssh-usernames'}:
            raise ValueError('Для этого правила используйте общие настройки SSH')
        changes = set(settings) - {'id'}
        if not changes or changes - {'mode', 'events', 'window_seconds', 'seconds', 'repeat_seconds'}:
            raise ValueError('Неизвестные параметры правила')
        if settings.get('mode', rule['mode']) not in {'off', 'observe', 'block'}:
            raise ValueError('Неизвестный режим')
        for key, maximum in [('events', 100000), ('window_seconds', 86400), ('seconds', 2592000)]:
            if key in settings and (type(settings[key]) is not int or not 1 <= settings[key] <= maximum):
                raise ValueError('Неверное значение ' + key)
        if 'repeat_seconds' in settings:
            values = settings['repeat_seconds']
            if not isinstance(values, list) or len(values) > 5 or any(type(v) is not int or not 1 <= v <= 2592000 for v in values):
                raise ValueError('Неверные сроки повторов')
        if rule['scope'] == 'web' and config.get('web_executor') != 'owned-nginx-v1' and changes & {'seconds', 'repeat_seconds'}:
            raise ValueError('Сроки веб-банов задаются в общих настройках веб-защиты')
        rule.update(settings)
        rule["retired"] = False
        if [rule['seconds'], *rule['repeat_seconds']] != sorted([rule['seconds'], *rule['repeat_seconds']]):
            raise ValueError('Повторный бан не может быть короче первого')
        if rule['mode'] == 'block':
            if policy['mode'] != 'enforce' or e.module_modes(policy)[{'ssh': 'ssh_bruteforce', 'web': 'web_scanners'}[rule['scope']]] == 'off':
                raise ValueError('Сначала включите защиту соответствующей службы на ноде')
            if rule['scope'] == 'web':
                if e.protection_configuration(e.fail2ban_report(), e.WEB_JAIL, 'web-only')['state'] != 'configured':
                    raise ValueError('Исполнитель веб-защиты не подтверждён')
            elif not e.enforcement_status(policy, X.STATE)['active']:
                raise ValueError('Исполнитель SSH-правил Guard не активен')
    before = X.file_value(TARGET)
    diff = list(difflib.unified_diff(json.dumps(config, ensure_ascii=False, indent=2).splitlines(),
                    json.dumps(candidate, ensure_ascii=False, indent=2).splitlines(), lineterm=''))
    identity = {'before': before, 'policy': X.file_value(X.POLICY), 'candidate': candidate}
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:24]
    return {'plan_id': digest, 'can_apply_safely': True, 'changes': diff,
            'before': before, 'candidate': candidate,
            'note': ('ВНИМАНИЕ: обычные запросы Lampac тоже приведут к бану при совпадении IP со списком; общий IP провайдера/VPN может принадлежать нормальным пользователям. ' if any(r.get('template', r['id']) == 'web-list-access' and r['mode'] == 'block' for r in candidate['rules']) else '') + ('Новые события оцениваются со следующего цикла сбора. Выключение правила снимает только его записи; другие владельцы сохраняются.' if config.get('web_executor') == 'owned-nginx-v1' else 'Новые события оцениваются со следующего цикла сбора. Выключение SSH-правила снимет его баны; веб-баны снимаются отдельно.')}


def restore(path):
    entry = json.loads(path.read_text())
    if entry.get('committed') or entry.get('rolled_back'):
        return
    if X.file_value(TARGET) not in (entry['before'], entry['after']):
        raise ValueError('Настройки изменены извне; откат остановлен')
    X.put(TARGET, entry['before'], X.engine())
    entry['rolled_back'] = True
    X.engine().atomic_json(path, entry)


def apply(settings, expected):
    e = X.engine()
    with X.mutation_lock():
        preview = plan(settings)
        if preview['plan_id'] != expected:
            raise ValueError('Правило изменилось; откройте новый план')
        if not preview['changes']:
            return {'saved': True, 'next_collection_cycle': False, 'changed': False}
        candidate = preview['candidate']
        candidate['managed'] = True
        if 'preset' in settings and not candidate.get('preset_enabled_at'):
            candidate['preset_enabled_at'] = e.iso()
        if 'web_executor' in settings:
            candidate['web_owned_enabled_at']=e.iso()
            for rule in candidate['rules']:
                if rule['scope']=='web':rule['enabled_at']=e.iso()
        if 'create_template' in settings:
            next(r for r in candidate['rules'] if r.get('template') == settings['create_template'] and r['name'] == settings['name'].strip())['enabled_at'] = e.iso()
        if 'id' in settings:
            next(r for r in candidate['rules'] if r['id'] == settings['id'])['enabled_at'] = e.iso()
        identifier = uuid.uuid4().hex
        ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = ROOT / (identifier + '.json')
        unit = 'dkbox-guard-rule-' + identifier
        entry = {'before': preview['before'], 'after': base64.b64encode((json.dumps(candidate) + '\n').encode()).decode(),
                 'created_at': time.time(), 'boot_id': X.boot_id(), 'committed': False}
        e.atomic_json(path, entry)
        try:
            X.run('systemd-run', '--unit=' + unit, '--on-active=120s', '/usr/bin/python3', str(Path(__file__).resolve()), 'rollback', identifier)
            X.run('systemctl', 'is-active', '--quiet', unit + '.timer')
            X.put(TARGET, entry['after'], e)
            if e.rule_settings(X.STATE) != candidate:
                raise RuntimeError('Сохранённые параметры не подтверждены')
            entry['committed'] = True
            e.atomic_json(path, entry)
        except Exception:
            restore(path)
            raise
        # A committed manifest makes a late timer harmless.
        try:
            X.run('systemctl', 'stop', unit + '.timer')
        except Exception:
            pass
        return {'saved': True, 'next_collection_cycle': True, 'backup': str(path)}


def recover(identifier=None):
    with X.mutation_lock():
        if identifier and not re.fullmatch(r'[a-f0-9]{32}', identifier):
            raise ValueError('Неверный номер отката')
        for path in ([ROOT / (identifier + '.json')] if identifier else ROOT.glob('*.json')):
            entry = json.loads(path.read_text())
            if identifier or entry.get('boot_id') != X.boot_id() or time.time() - entry['created_at'] >= 120:
                restore(path)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('action', choices=['rollback', 'recover'])
    p.add_argument('identifier', nargs='?')
    a = p.parse_args()
    recover(a.identifier if a.action == 'rollback' else None)
