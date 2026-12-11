"""Local primary-admin retirement UI; no forced-key mutation endpoint."""
import json
import os
from pathlib import PurePosixPath
import node_retirement as retirement


def category(path):
    if '/users/' in path: return '👥 Пользователи, назначения и DNS клиентов'
    if 'link-monitor' in path: return '📡 Мониторинг межсерверных путей'
    if 'lampac' in path: return '🎬 Lampac'
    if 'torrserver' in path: return '📺 TorrServer'
    if 'mtproto' in path: return '✈ Telegram-прокси'
    if 'dns' in path: return '🌐 DNS'
    if 'nginx' in path: return '🌍 Сайты и HTTPS'
    if 'warp' in path: return '☁ WARP'
    if 'chain-management' in path or 'relay-management' in path: return '🔗 Управляемые каскады'
    if 'dkbox-xray' in path: return '🔌 Xray и профили подключений'
    return '⚠ Другие настройки и неизвестные состояния'


def show_dependencies(ui, reports):
    available = {r['node']: r['dependencies'] + r['problems'] for r in reports if r['dependencies'] or r['problems']}
    while available:
        node = ui.select_items('Зависимости · выберите ноду', [{'id': n, 'label': n.upper() + ' · источников: ' + str(len(rows))} for n, rows in available.items()])
        if node is None: return
        groups = {}
        for item in available[node]: groups.setdefault(category(item['path']), []).append(item)
        group = ui.select_items(node.upper() + ' · разделы', [{'id': str(i), 'label': key + ' (' + str(len(groups[key])) + ')'} for i, key in enumerate(groups)])
        if group is None: continue
        key = list(groups)[int(group)]
        rows = groups[key]
        while True:
            items = []
            for i, item in enumerate(rows):
                path = PurePosixPath(item['path'])
                name = {'server.json': 'Настройки сервера Xray', 'registry.json': 'Реестр доступов', 'init.conf': 'Настройки Lampac', 'client-dns.json': 'DNS клиентов', 'link-monitor.json': 'Наблюдаемые пути'}.get(path.name, path.name)
                if path.name == 'state.json': name = 'Запись каскада ' + path.parent.name[:8]
                items.append({'id': str(i), 'label': name or item['reason']})
            selected = ui.select_items(key, items)
            if selected is None: break
            item = rows[int(selected)]
            ui.print(item['reason'])
            ui.print('Источник: ' + item['path'])
            ui.prompt('Enter — к списку: ')


def view(ui, node=None):
    if os.geteuid() != 0 or os.environ.get('SSH_ORIGINAL_COMMAND'):
        raise PermissionError('Откройте главную ноду обычным административным ключом')
    role = json.loads(retirement.ROLE.read_text())
    if role.get('role') != 'primary':
        raise ValueError('Вывод нод доступен на главной ноде')
    while True:
        ui.title('📤 Вывод ноды · зависимости и восстановление')
        ui.print('Удаляется только регистрация свободной ноды. VPN, службы, ключи и данные VPS сохраняются.')
        ui.print('Полная очистка VPS и автоматический перенос зависимостей пока недоступны.')
        ui.print('1. Проверить зависимости\n2. Восстановить регистрацию из архива\n0. Назад')
        choice = ui.prompt()
        if choice == '0':
            return
        try:
            if choice == '2':
                rows = []
                for file in sorted(retirement.ARCHIVE.glob('*/state.json')):
                    data = json.loads(file.read_text())
                    if data['state'] in ('prepared', 'detached'):
                        rows.append({'id': file.parent.name, 'label': data['node'].upper() + ' · восстановить канал управления'})
                selected = ui.select_items('🗃 Архивы регистрации', rows)
                if selected and ui.confirm_operation('Восстановить регистрацию'):
                    ui.print('✅ Восстановлена нода ' + retirement.restore(selected).upper())
            elif choice == '1':
                target = node or ui.select_items('Выберите ноду', [{'id': n, 'label': n.upper()} for n in retirement.aliases(retirement.peer.SSH_CONFIG.read_bytes())])
                if not target:
                    continue
                report = retirement.plan(target)
                for row in report['reports']:
                    ui.print('🌐 ' + row['node'].upper() + ': зависимостей ' + str(len(row['dependencies'])) + ', неизвестных ' + str(len(row['problems'])))
                show_dependencies(ui, report['reports'])
                if report['blocked']:
                    ui.print('\n⛔ Удаление недоступно. Сначала перенесите или отключите указанные зависимости; недоступные ноды нужно проверить.')
                    ui.prompt('Enter — назад: ')
                    continue
                ui.print('Внешние DNS-записи, автономные клиенты и незарегистрированные серверы автоматически не проверены.')
                if not ui.yes_no('Они проверены, нода больше нигде не используется?', default=False):
                    continue
                if ui.confirm_operation('Убрать ' + target.upper() + ' из центрального управления, сохранив ключи и службы'):
                    operation = retirement.detach(target, report['fingerprint'], external_review=True)
                    ui.print('✅ Регистрация архивирована. Восстановление — пункт 2. Архив: ' + operation)
                    return
        except (ValueError, OSError, RuntimeError) as error:
            ui.print('⚠ ' + str(error))
            ui.prompt('Enter — назад: ')
