"""Opt-in PIN for a personal link. Only the coordinator writes this state.

The page never supplies a user id or a VPN UUID. A proposal grants no VPN
access. Only the existing users transaction may publish a saved proposal.
"""
from contextlib import contextmanager
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import time

import app_bypass as apps
import cluster_fence
import cluster_users as users
import user_registry as registry
from native_transaction import atomic

LIFETIME = 600
COOLDOWNS = (900, 3600, 86400)
ATTEMPTS = 5
HEX = re.compile('[a-f0-9]{64}')


def _verifier(pin, salt):
    return hashlib.pbkdf2_hmac('sha256', pin.encode('ascii'), bytes.fromhex(salt), 600_000).hex()


@contextmanager
def _selected(link):
    import fcntl
    import subscription
    import user_access
    if not users.enabled() or not HEX.fullmatch(link):
        raise ValueError('Unavailable')
    with (users.REGISTRY.parent/'.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if users.pending():
            raise ValueError('Pending operation')
        before = registry.validate(users.read_registry())
        row, = [u for u in before['users'] if hmac.compare_digest(apps.key(u['path']), link)]
        owner = subscription.NODE['owner']
        if not owner or row['id'] in ('owner', owner) or not row['enabled'] or not row['assignments']:
            raise ValueError('Unavailable')
        if user_access.existing(row['id']):
            raise ValueError('User access change pending')
        file = users.REGISTRY.parent / ('reissue-pin-' + apps.key(row['id']) + '.json')
        if file.is_symlink() or (file.exists() and file.stat().st_mode & 0o077):
            raise ValueError('Private state required')
        yield before, row, file


def _read(file, link):
    if not file.exists():
        return None
    record = json.loads(file.read_bytes())
    if link not in record.get('links', []):
        return None
    return record


def _save(file, record):
    atomic(file, users.encoded(record))


def ready():
    import reissue_gateway
    return users.enabled() and reissue_gateway.enabled()


def enrolled(identifier, path):
    """False on missing private state; never put credential material in a bundle."""
    file = users.REGISTRY.parent / ('reissue-pin-' + apps.key(identifier) + '.json')
    try:
        return (file.is_file() and not file.is_symlink() and not file.stat().st_mode & 0o077
                and bool(_read(file, apps.key(path))))
    except (OSError,ValueError,TypeError,AttributeError):
        return False


def configure(user, link, action):
    """Return a generated PIN once, exclusively to the admin console."""
    with _selected(link) as (_, row, file), cluster_fence.access(coordinator=True):
        if (row['id'], row['name']) != (user['id'], user['name']) or user.get('role') == 'owner':
            raise ValueError('Selection changed')
        if action == 'status':
            return bool(_read(file, link))
        if action == 'disable':
            _save(file, {})
            return None
        if action == 'initial' and _read(file,link):
            return None
        if action not in ('generate','initial'):
            raise ValueError('Invalid action')
        previous = _read(file, link)
        while True:
            pin = f'{secrets.randbelow(10_000):04d}'
            if not previous or not hmac.compare_digest(_verifier(pin, previous['salt']), previous['verifier']):
                break
        salt = secrets.token_hex(16)
        _save(file, dict(links=[link], salt=salt, verifier=_verifier(pin, salt), tries=0, until=0))
        return pin


def propose(link, pin):
    """Only a successful check returns the proposed URL suffix and one-use proof."""
    if not isinstance(pin, str) or not re.fullmatch('[0-9]{4}', pin):
        return None
    with _selected(link) as (_, row, file):
        record = _read(file, link)
        if not record or record['until'] > time.time():
            return None
        with cluster_fence.access(coordinator=True):
            if _read(file, link) != record or users.pending():
                raise ValueError('State changed')
            now = int(time.time())
            # Record the attempt even if the request dies during verification.
            record['tries'] += 1
            if record['tries'] >= ATTEMPTS:
                stage = min(record.get('stage', 0), len(COOLDOWNS) - 1)
                record.update(tries=0, stage=stage + 1, until=now + COOLDOWNS[stage])
            _save(file, record)
            if not hmac.compare_digest(_verifier(pin, record['salt']), record['verifier']):
                return None
            import subscription
            catalog = subscription.load_catalog(Path('/etc/dkbox-xray'))
            if any(not catalog.get(k, {}).get('cascade') for k in row['assignments']):
                raise ValueError('Unsupported assignment')
            suffix, proof = secrets.token_hex(32), secrets.token_hex(32)
            record.update(links=[link], tries=0, stage=0, until=0, proposal=dict(
                issued=now, proof=apps.key(proof), target=apps.key('/sub/' + suffix),
                source=hashlib.sha256(users.encoded(row)).hexdigest()))
            _save(file, record)
            return dict(suffix=suffix, proof=proof, seconds=LIFETIME)


def confirm(link, suffix, proof):
    import subscription
    from subscription_identity import data_group
    if not all(isinstance(s, str) and HEX.fullmatch(s) for s in (suffix, proof)):
        raise ValueError('Invalid confirmation')
    with _selected(link) as (before, row, file):
        path = '/sub/' + suffix
        target = apps.key(path)
        def verify():
            record = _read(file, link)
            pending = (record or {}).get('proposal')
            if (not pending or not 0 <= time.time()-pending['issued'] < LIFETIME
                    or not hmac.compare_digest(pending['proof'], apps.key(proof))
                    or not hmac.compare_digest(pending['target'], target)
                    or pending['source'] != hashlib.sha256(users.encoded(row)).hexdigest()):
                raise ValueError('Invalid confirmation')
            return record

        verify()
        if any(u['path'] == path for u in before['users']):
            raise ValueError('Duplicate link')
        catalog = subscription.load_catalog(Path('/etc/dkbox-xray'))
        after = registry.reissue(before, row['id'], catalog, owner=subscription.NODE['owner'])
        next(u for u in after['users'] if u['id'] == row['id'])['path'] = path
        registry.validate(after)

        def consume():
            # Inside the same election fence as the journal. Both outcomes
            # retain the PIN, but only the path in the registry can use it.
            if users.read_registry() != before:
                raise ValueError('Registry changed')
            record = verify()
            del record['proposal']
            record['links'] = [link, target]
            _save(file, record)

        return users.publish(before, after, catalog, data_group(), authorize=consume)['state'] == 'committed'


def show_once(ui, pin):
    ui.print('Передайте все четыре цифры отдельно от ссылки. Повторно посмотреть ПИН нельзя.')
    ui.print('ПИН · ' + pin)
    ui.print('Кнопка замены появится после синхронизации страницы подписки.')


def after_creation(ui, user):
    """The account already exists. Failure here must not re-run provisioning."""
    from device_limits import selected
    try:
        if not user.get('enabled') or not user.get('profiles') or not ready():
            return
        pin = configure(user,selected(user),'initial')
        if pin:
            show_once(ui,pin)
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError):
        ui.print('VPN создан. Выдачу ПИН не удалось подтвердить. Выдайте новый ПИН в карточке пользователя.')


def menu(ui, user):
    from device_limits import selected
    try:
        link = selected(user)
        enabled = configure(user, link, 'status')
        ui.title('🔢 ПИН · ' + user['name'])
        ui.print('✅ ПИН выдан. Посмотреть его повторно нельзя.' if enabled else '⚪ Действующего ПИН нет.')
        ui.print('С этим кодом пользователь может заменить ссылку и ключи на странице подписки.')
        ui.menu('1. 🔑 ' + ('Выдать новый ПИН' if enabled else 'Выдать ПИН'))
        if enabled:
            ui.menu('2. Отключить замену ключей по ПИН')
        ui.menu('0. Назад')
        choice = ui.prompt().strip()
        if choice not in (('1', '2') if enabled else ('1',)):
            return
        ui.title(('🔑 Выдача ПИН' if choice=='1' else '⏸ Отключение ПИН')+' · '+user['name'])
        if enabled:ui.print('⚠ Прежний ПИН и незавершённое подтверждение перестанут действовать.')
        if choice=='1':
            ui.print('Новый код из четырёх цифр появится один раз. Передайте его отдельно от ссылки.')
        else:
            ui.print('Пользователь не сможет сам заменить ключи до выдачи нового ПИН.')
        ui.print('Ссылка и действующие VPN-подключения сохранятся.')
        action='Выдать новый ПИН' if choice=='1' else 'Отключить ПИН'
        if ui.prompt('1 — '+action+' · Enter — отменить ').strip() != '1':
            return
        pin = configure(user, link, 'generate' if choice == '1' else 'disable')
        if pin:
            show_once(ui, pin)
        else:
            ui.print('Самостоятельная замена отключена.')
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError):
        ui.print('Не удалось подтвердить состояние ПИН. Проверьте управление пользователями.')
