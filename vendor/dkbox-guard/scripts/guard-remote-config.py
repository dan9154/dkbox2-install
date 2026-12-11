#!/usr/bin/env python3
"""Node-bound, expiring, single-use settings plans over the signed node channel."""
import argparse
import importlib.util
import ipaddress
import json
from pathlib import Path
import re
import secrets
import time

spec = importlib.util.spec_from_file_location('release_protocol', Path(__file__).with_name('guard-remote-release.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
ROOT = Path('/var/lib/dkbox-guard/remote-config')
ACTIONS = {'guard-config-prepare', 'guard-config-apply'}


def validate_request(action, value):
    if action not in ACTIONS or not isinstance(value, dict):
        raise ValueError('Неизвестная операция настройки')
    fields = {'node_id', 'kind', 'settings'} if action.endswith('prepare') else {'node_id', 'ticket'}
    if set(value) != fields or not isinstance(value['node_id'], str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,95}', value['node_id']):
        raise ValueError('Неверные параметры или нода')
    if action.endswith('apply'):
        if not isinstance(value['ticket'], str) or not re.fullmatch(r'[a-f0-9]{32}', value['ticket']):
            raise ValueError('Неверное подтверждение')
        return value.copy()
    kind, settings = value['kind'], value['settings']
    if kind not in {'exception', 'ssh', 'web', 'rule', 'rule-create', 'ban', 'web-release'} or not isinstance(settings, dict):
        raise ValueError('Неизвестный вид настройки')
    if kind == 'web-release':
        if set(settings) != {'address','rule_id'} or not isinstance(settings.get('rule_id'),str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,63}',settings['rule_id']):
            raise ValueError('Нужны точный IP и правило веб-бана')
        settings = {**settings, 'address': str(ipaddress.ip_address(settings['address']))}
    elif kind == 'ban':
        if set(settings) != {'address','scope','seconds','reason'}:
            raise ValueError('Нужны IP, служба, срок и причина')
        settings = {**settings, 'address': str(ipaddress.ip_address(settings['address']))}
        if settings['scope'] not in {'ssh','web'} or type(settings['seconds']) is not int or not 60 <= settings['seconds'] <= 2592000:
            raise ValueError('Недопустимые служба или срок бана')
        if not isinstance(settings['reason'],str) or not 1 <= len(settings['reason']) <= 180 or any(not c.isprintable() for c in settings['reason']):
            raise ValueError('Укажите короткую причину')
    elif kind == 'rule-create':
        if set(settings) != {'create_template','name','events','window_seconds'}:
            raise ValueError('Нужны тип, название, порог и период')
        if not isinstance(settings['create_template'],str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,63}',settings['create_template']):
            raise ValueError('Неверный тип события')
        if not isinstance(settings['name'],str) or not 1 <= len(settings['name'].strip()) <= 64 or any(not c.isprintable() for c in settings['name']):
            raise ValueError('Неверное название правила')
        if type(settings['events']) is not int or not 1 <= settings['events'] <= 100000 or type(settings['window_seconds']) is not int or not 1 <= settings['window_seconds'] <= 86400:
            raise ValueError('Неверные порог или период')
    elif kind == 'rule':
        if not isinstance(settings.get('id'), str) or not re.fullmatch(r'(?:[a-z-]{1,64}|custom-[a-f0-9]{16})', settings['id']):
            raise ValueError('Неверное правило')
        if set(settings) - {'id', 'mode', 'events', 'window_seconds', 'seconds', 'repeat_seconds'}:
            raise ValueError('Неизвестные параметры правила')
        if 'mode' in settings and (not isinstance(settings['mode'], str) or settings['mode'] not in {'off', 'observe', 'block'}):
            raise ValueError('Неверный режим')
        for key, maximum in [('events', 100000), ('window_seconds', 86400), ('seconds', 2592000)]:
            if key in settings and (type(settings[key]) is not int or not 1 <= settings[key] <= maximum):
                raise ValueError('Неверное значение ' + key)
        if 'repeat_seconds' in settings and (not isinstance(settings['repeat_seconds'], list)
                or len(settings['repeat_seconds']) > 5
                or any(type(v) is not int or not 1 <= v <= 2592000 for v in settings['repeat_seconds'])):
            raise ValueError('Неверные сроки повторов')
    elif kind == 'exception':
        if set(settings) != {'address', 'enabled'} or type(settings['enabled']) is not bool:
            raise ValueError('Нужен точный IP и включение/выключение')
        settings = {**settings, 'address': str(ipaddress.ip_address(settings['address']))}
    else:
        if set(settings) != {'enabled', 'attempts', 'window', 'duration', 'incremental'}:
            raise ValueError('Нужны все параметры правила')
        if type(settings['enabled']) is not bool or type(settings['incremental']) is not bool:
            raise ValueError('Неверный переключатель')
        for key, maximum in [('attempts', 1000), ('window', 86400), ('duration', 2592000)]:
            if type(settings[key]) is not int or not 1 <= settings[key] <= maximum:
                raise ValueError('Неверное значение ' + key)
        if kind == 'ssh' and not settings['enabled']:
            raise ValueError('Выключение общей SSH-защиты через этот мастер запрещено')
    return {**value, 'settings': settings}


def arguments(request, applying=False, plan_id=None):
    s = request['settings']
    if request['kind'] == 'exception':
        args = ['exceptions', '--ip', s['address'], '--enabled', 'yes' if s['enabled'] else 'no']
        if not applying:
            args += ['--plan']
    else:
        args = [request['kind'] + '-protection', '--action', 'set' if applying else 'plan']
        for key in ('enabled', 'attempts', 'window', 'duration', 'incremental'):
            val = s[key]
            args += ['--' + key, ('yes' if val else 'no') if type(val) is bool else str(val)]
    if applying:
        args += ['--plan-id', plan_id]
    return args


def rule_module(kind="rule"):
    spec = importlib.util.spec_from_file_location('rule_transaction', Path(__file__).with_name('guard-web-release.py' if kind == 'web-release' else 'guard-manual-ban.py' if kind == 'ban' else 'guard-rule-plan.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def checked_plan(request):
    plan = rule_module(request['kind']).plan(request['settings']) if request['kind'] in {'rule','rule-create','ban','web-release'} else R.call(arguments(request))
    if plan.get('can_apply_safely') is not True or not re.fullmatch(r'[a-f0-9]{24}', str(plan.get('plan_id', ''))):
        raise ValueError(str(plan.get('limitation') or 'Безопасность изменения не подтверждена на ноде'))
    return plan


def execute(action, value, root=ROOT):
    request = validate_request(action, value)
    if request['node_id'] != R.local_node():
        raise ValueError('Запрос предназначен другой ноде')
    with R.locked(root):
        now = int(time.time())
        if action.endswith('prepare'):
            for path in root.glob('*.json'):
                entry = json.loads(path.read_text())
                if now - entry.get('created_at', now) > 30 * 86400 and entry.get('status') not in {'applying', 'uncertain'}:
                    path.unlink()
            if len(list(root.glob('*.json'))) >= 1000:
                raise ValueError('История подтверждений заполнена; нужна диагностика')
            plan = checked_plan(request)
            ticket = secrets.token_hex(16)
            R.save(root / (ticket + '.json'), {'request': request, 'plan_id': plan['plan_id'],
                'created_at': now, 'expires_at': now + 300, 'status': 'prepared'})
            lines = plan.get('changes') or [*plan.get('policy_diff', []), *plan.get('config_diff', [])]
            if len(json.dumps(lines)) > 10000:
                raise ValueError('План слишком большой для удалённого подтверждения; используйте локальное меню')
            return {'node_id': request['node_id'], 'kind': request['kind'], 'ticket': ticket,
                    'plan_id': plan['plan_id'], 'status': 'prepared', 'changes': lines,
                    'settings': request['settings'], 'expires_at': now + 300,
                    'note': plan.get('note', 'Изменение выполняется с независимым откатом на выбранной ноде.')}
        path = root / (request['ticket'] + '.json')
        entry = json.loads(path.read_text())
        if entry['request']['node_id'] != request['node_id']:
            raise ValueError('Подтверждение принадлежит другой ноде')
        if entry['status'] == 'completed':
            return {**entry['result'], 'replayed': True, 'current_state_checked': False}
        if entry['status'] != 'prepared':
            raise ValueError('Операция уже запускалась; обновите состояние, не повторяйте вслепую')
        if not entry['created_at'] <= now < entry['expires_at']:
            raise ValueError('Подтверждение истекло; откройте новый план')
        plan = checked_plan(entry['request'])
        if plan['plan_id'] != entry['plan_id'] or time.time() >= entry['expires_at']:
            raise ValueError('Настройки изменились или план истёк; откройте новый план')
        entry['status'] = 'applying'
        R.save(path, entry)
        try:
            result = (rule_module(entry['request']['kind']).apply(entry['request']['settings'], entry['plan_id'])
                      if entry['request']['kind'] in {'rule','rule-create','ban','web-release'} else
                      R.call(arguments(entry['request'], True, entry['plan_id'])))
            if result.get('saved') is not True:
                raise RuntimeError('Сохранение не подтверждено')
            safe = {'node_id': request['node_id'], 'kind': entry['request']['kind'], 'status': 'completed',
                    'saved': True, 'current_state_checked': True, 'replayed': False,
                    'next_collection_cycle': result.get('next_collection_cycle', False)}
            if entry['request']['kind']=='web-release':
                safe.update(released=result.get('released'), remaining_blocked=result.get('remaining_blocked'))
            entry.update(status='completed', result=safe)
            R.save(path, entry)
            return safe
        except Exception:
            entry['status'] = 'uncertain'
            R.save(path, entry)
            raise


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--action', required=True, choices=sorted(ACTIONS))
    p.add_argument('--payload', required=True)
    a = p.parse_args()
    try:
        print(json.dumps(execute(a.action, json.loads(a.payload)), ensure_ascii=False))
    except (ValueError, OSError, RuntimeError, KeyError) as error:
        raise SystemExit('Настройка не подтверждена: ' + str(error))
