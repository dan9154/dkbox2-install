"""Durable suspend/resume of explicitly owned personal access, without rotation.

No distributed atomicity is claimed: a partial suspension stays fail-closed and
visible. Lost replies are reconciled by node audit token, never blindly retried.
Only services changed by this operation can be restored. VPN is enabled last.
"""
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import time
import uuid
import native_transaction as tx
import user_provisioning as p

BASE = Path('/var/lib/dkbox2/user-access')
TERMINAL = {'resumed', 'cancelled'}


def load(operation):
    from subscriber_dns_node import token
    return json.loads((BASE / token(operation) / 'state.json').read_text(encoding='utf-8'))


def save(state):
    tx.atomic(BASE / state['operation'] / 'state.json', json.dumps(state, ensure_ascii=False).encode())


@contextmanager
def locked():
    import fcntl
    p.nodes()  # Primary role and bounded peer inventory.
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700); BASE.chmod(0o700)
    with (BASE / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX); yield


def existing(user):
    rows = [json.loads(f.read_text(encoding='utf-8')) for f in BASE.glob('*/state.json')]
    rows = [s for s in rows if s['user']['id'] == user and s['state'] not in TERMINAL]
    if len(rows) > 1: raise ValueError('Several unresolved access operations; inspect journal')
    return rows[0] if rows else None


def assert_editable(identifier, action=None):
    state = existing(identifier)
    if state and state['state'] != 'prepared':
        expected = {'disable': ('pausing', 'users-disable'), 'enable': ('resuming', 'users-enable')}.get(action)
        if expected and state['state'] == expected[0] and any(r['state'] == 'sent' and r['action'] == expected[1] for r in state['steps']):
            return  # The journal was flushed before the coordinator sent this bounded action.
        raise ValueError('Сначала завершите возврат или приостановку в «Все услуги»; прежние доступы защищены от изменения')


def user_now(identifier):
    user = next((u for u in p.read('users-list') if u['id'] == identifier), None)
    if not user or user.get('role') == 'owner': raise ValueError('Владелец защищён; выберите существующего пользователя')
    return p.user_snapshot(user)


def identity(state, enabled):
    expected = {**state['user'], 'enabled': enabled}
    if user_now(state['user']['id']) != expected: raise ValueError('Пользователь изменён; восстановление старого плана запрещено')
    if p.read('user-services-list', {'user': state['user']['id']})['revision'] != state['links_revision']:
        raise ValueError('Привязки услуг изменены; старый план больше не подходит')


def observe(target):
    return p.read('service-access-status', {'kind': target['kind'], 'account': target['account']}, target['node'])


def prepare(identifier):
    with locked():
        if existing(identifier): raise ValueError('Операция этого пользователя уже сохранена; откройте её')
        if p.pending(): raise ValueError('Сначала завершите создание или удаление пользователя')
        user = user_now(identifier)
        links = p.read('user-services-list', {'user': identifier})
        targets = []
        for link in links['links']:
            if link['kind'] not in ('lampac', 'torrserver'):
                raise ValueError('Есть услуга без общего отзыва: '+link['kind']+'. Ничего не изменено.')
            target = {k: link[k] for k in ('node', 'kind', 'account')}
            before = observe(target)
            if before['active'] and not before.get('can_pause', True):
                raise ValueError('Последний рабочий код Lampac защищён; ничего не изменено')
            targets.append({**target, 'before': before, 'change': before['active']})
        dns = p.read('subscriber-dns-status')
        if identifier in dns.get('legacy_keys', []):
            fingerprint = dns.get('legacy_fingerprints', {}).get(identifier)
            if not fingerprint: raise ValueError('Для старого DNS-ключа не получено подтверждение владельца')
            dns_nodes = ['ru','fi','de','nl'] if dns.get('requires_legacy_four_nodes') else p.nodes()
            if not set(dns_nodes) <= set(p.nodes()): raise ValueError('Не все ноды старой DNS-политики зарегистрированы')
            for node in dns_nodes:
                target = {'node': node, 'kind': 'dns', 'account': 'legacy:'+identifier}
                before = observe(target)
                if before.get('user') != identifier or before.get('key_fingerprint') != fingerprint:
                    raise ValueError('Старый DNS-ключ на ноде не совпадает с личным ключом подписки')
                targets.append({**target, 'before': before, 'change': before['active']})
        receipts = [r for r in dns['subscriber_dns'] if r['user'] == identifier and r['state'] not in ('revoked', 'rolled_back')]
        if len(receipts) > 1 or any(r['state'] != 'committed' for r in receipts):
            raise ValueError('Личный DNS требует восстановления')
        for receipt in receipts:
            for node in receipt['nodes']:
                target = {'node': node, 'kind': 'dns', 'account': receipt['operation']}
                before = observe(target)
                if before.get('user') != identifier: raise ValueError('DNS receipt belongs to a different user')
                targets.append({**target, 'before': before, 'change': before['active']})
        if not user['enabled'] and not any(t['change'] for t in targets): raise ValueError('Активных личных услуг нет')
        operation = uuid.uuid4().hex; (BASE / operation).mkdir(mode=0o700)
        state = {'operation': operation, 'user': user, 'links_revision': links['revision'], 'targets': targets,
                 'state': 'prepared', 'created': time.time(), 'steps': [], 'vpn_restart_required': user['enabled']}
        save(state); return state


def reconcile(state):
    for row in state['steps']:
        if row['state'] in ('succeeded', 'cancelled'): continue
        if not row.get('token'): row['state'] = 'cancelled'; save(state); continue
        result = p.call(row['node'], {'action': 'operation-status', 'token': row['token']})
        if result.get('state') == 'prepared':
            result = p.call(row['node'], {'action': 'operation-cancel', 'token': row['token']})
        if result.get('state') == 'cancelled': row['state'] = 'cancelled'
        elif result.get('state') == 'failed' and result.get('result', {}).get('restored') is True:
            row['state'] = 'cancelled'
        elif result.get('state') == 'succeeded' and result.get('result', {}).get('ok'):
            row.update(state='succeeded', result=json.loads(result['result']['output']))
        else: raise p.Uncertain('Нода не подтвердила результат. Повтор изменения заблокирован.')
        save(state)


def step(state, key, action, params, node=None):
    prior = [r for r in state['steps'] if r['key'] == key and r['state'] != 'cancelled']
    if prior:
        if prior[-1]['state'] == 'succeeded': return prior[-1]['result']
        raise p.Uncertain('Ответ ноды ещё не сверен')
    row = {'key': key, 'action': action, 'node': node, 'state': 'preparing', 'token': None}
    state['steps'].append(row); save(state)
    prepared = p.call(node, {'action': action, 'params': params, 'phase': 'preview'})
    row.update(token=prepared['token'], state='sent'); save(state)
    result = p.call(node, {'action': action, 'params': params, 'phase': 'apply', 'token': row['token']})
    if not result.get('ok'): raise p.Uncertain('Изменение не подтверждено; сохранён журнал для сверки')
    row.update(state='succeeded', result=json.loads(result['output'])); save(state)
    return row['result']


def done(state, key):
    return next((r['result'] for r in reversed(state['steps']) if r['key'] == key and r['state'] == 'succeeded'), None)


def access_step(state, index, enabled, expected, direction):
    target = state['targets'][index]
    return step(state, direction+'-'+str(index), 'service-access-set',
                {'kind': target['kind'], 'account': target['account'], 'enabled': enabled, 'expected': expected}, target['node'])


def verify_targets(state, direction):
    for i, target in enumerate(state['targets']):
        observed = observe(target)
        expected = done(state, 'pause-'+str(i)) if direction == 'pause' and target['change'] else target['before']
        if expected is None or observed['stamp'] != expected['stamp']:
            raise p.Uncertain('Состояние услуги не совпадает с подтверждённым планом')


def apply(operation):
    with locked():
        state = load(operation)
        if state['state'] not in ('prepared', 'pausing', 'pause_partial'): raise ValueError('Операция уже применена или возвращается')
        reconcile(state)
        identity(state, False if done(state, 'vpn-pause') is not None else state['user']['enabled'])
        # All untouched and already changed targets are checked BEFORE another write.
        for i, target in enumerate(state['targets']):
            expected = done(state, 'pause-'+str(i)) or target['before']
            if observe(target)['stamp'] != expected['stamp']: raise ValueError('Услуга изменена после предпросмотра')
        state['state'] = 'pausing'; save(state)
        try:
            if state['user']['enabled']: step(state, 'vpn-pause', 'users-disable', {'id': state['user']['id']})
            for i, target in enumerate(state['targets']):
                if target['change']: access_step(state, i, False, target['before']['stamp'], 'pause')
            identity(state, False); verify_targets(state, 'pause')
            state.update(state='paused', verified_at=time.time()); save(state); return state
        except BaseException:
            state['state'] = 'pause_partial'; save(state); raise


def resume(operation):
    with locked():
        state = load(operation)
        if state['state'] not in ('paused', 'pause_partial', 'resuming', 'resume_partial'):
            raise ValueError('Сначала примените или сверяйте приостановку')
        reconcile(state)
        vpn_restored = done(state, 'vpn-resume') is not None
        vpn_paused = done(state, 'vpn-pause') is not None
        identity(state, state['user']['enabled'] if vpn_restored or not vpn_paused else False)
        # Prevent reviving an account rotated, reassigned or otherwise edited meanwhile.
        for i, target in enumerate(state['targets']):
            expected = target['before'] if done(state, 'resume-'+str(i)) else (done(state, 'pause-'+str(i)) or target['before'])
            if observe(target)['stamp'] != expected['stamp']: raise ValueError('Доступ изменён извне; автоматический возврат остановлен')
        state['state'] = 'resuming'; save(state)
        try:
            for i, target in enumerate(state['targets']):
                paused = done(state, 'pause-'+str(i))
                if paused: access_step(state, i, target['before']['enabled'], paused['stamp'], 'resume')
            # DNS/media are healthy before VPN can be enabled again.
            verify_targets(state, 'resume')
            if vpn_paused: step(state, 'vpn-resume', 'users-enable', {'id': state['user']['id']})
            identity(state, state['user']['enabled'])
            state.update(state='resumed', verified_at=time.time()); save(state); return state
        except BaseException:
            state['state'] = 'resume_partial'; save(state); raise


def cancel(operation):
    with locked():
        state = load(operation)
        if state['state'] != 'prepared' or state['steps']: raise ValueError('Changes already started')
        state['state'] = 'cancelled'; save(state)


def verify(operation):
    with locked():
        state = load(operation)
        if state['state'] not in ('paused', 'resumed'): raise ValueError('Операция требует завершения')
        identity(state, False if state['state'] == 'paused' else state['user']['enabled'])
        verify_targets(state, 'pause' if state['state'] == 'paused' else 'resume')
        state['verified_at'] = time.time(); save(state); return state


def menu(ui, user):
    """One confirmation, no account IDs or credentials to enter."""
    try:
        state = existing(user['id'])
        if not state:
            state = ui.console.waiting_call(lambda: prepare(user['id']), 'Проверяю личные услуги')
        while True:
            ui.title('⏸ Все услуги • '+user['name'])
            names = {'lampac': 'Lampac и встроенный ТС', 'torrserver': 'Отдельный TorrServer', 'dns': 'Личный DoH'}
            states = {'prepared': 'План; изменений ещё нет', 'paused': 'Все выбранные услуги приостановлены',
                      'pause_partial': 'Приостановка частичная; требуется сверка', 'resume_partial': 'Возврат частичный; требуется сверка',
                      'pausing': 'Нужно сверить прерванное применение', 'resuming': 'Нужно сверить прерванный возврат'}
            ui.print(states.get(state['state'], state['state']))
            if state['user']['enabled']: ui.print('🔗 VPN • прежние подключения и ссылка сохраняются')
            for target in state['targets']:
                ui.print('• '+names[target['kind']]+' • '+ui.console.node_label(target['node'])+('' if target['change'] else ' • уже неактивен, сохраняется'))
            if state['steps']:
                ui.print('Журнал: '+str(sum(r['state']=='succeeded' for r in state['steps']))+' подтверждено; '+str(sum(r['state'] not in ('succeeded','cancelled') for r in state['steps']))+' ожидает сверки.')
            ui.print('Коды, пароли и сроки не меняются. Публичный DoT не является личной услугой.')
            if state['vpn_restart_required']: ui.print('⚠ VPN потребует короткого перезапуска Xray на главной ноде. Общие подключения прервутся.')
            if any(t['change'] and t['kind'] in ('lampac', 'torrserver') for t in state['targets']):
                ui.print('⚠ Перезапустятся соответствующие медиасервисы; активное воспроизведение может прерваться.')
            if state['state'] == 'prepared':
                if not ui.confirm_operation('Приостановить перечисленные услуги'):
                    cancel(state['operation']); return
                action = apply
            else:
                actions = [{'id': 'resume', 'label': '▶ Вернуть прежние доступы'}]
                if state['state'] in ('pause_partial', 'pausing'): actions.insert(0, {'id': 'pause', 'label': '⏸ Завершить приостановку'})
                if state['state'] == 'paused': actions.append({'id': 'check', 'label': '🔎 Проверить сейчас'})
                for number, item in enumerate(actions, 1): ui.menu(str(number)+'. '+item['label'])
                ui.menu('0. Назад · M. Главное меню')
                selected = ui.prompt()
                if selected == '0': return
                if not selected.isdigit() or not 1 <= int(selected) <= len(actions): continue
                choice = actions[int(selected)-1]['id']
                action = {'resume': resume, 'pause': apply, 'check': verify}[choice]
                if choice != 'check' and not ui.confirm_operation('Вернуть доступы' if choice == 'resume' else 'Завершить приостановку'): return
            state = ui.console.waiting_call(lambda: action(state['operation']), 'Сверяю и проверяю услуги')
            ui.print('✅ Прежние доступы возвращены и проверены.' if state['state'] == 'resumed' else '✅ Приостановка подтверждена нодами.')
            return
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        ui.print('⚠ '+str(error))
        ui.print('Ничего не повторяйте вручную. Откройте «Все услуги» снова для сверки и продолжения.')
