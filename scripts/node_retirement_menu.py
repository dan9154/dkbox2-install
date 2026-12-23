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
        raise PermissionError('Подключитесь по SSH к текущему координатору с административным ключом')
    role = json.loads(retirement.ROLE.read_text())
    if role.get('role') != 'primary':
        raise ValueError('Вывод нод доступен на текущем координаторе')
    while True:
        ui.title('📤 Вывод ноды · зависимости и восстановление')
        ui.print('Сначала очистите зависимости на сохраняемых нодах, затем уберите регистрацию.')
        ui.print('Ключи и архивы сохраняются. Диск уходящей VPS не стирается.')
        ui.menu('1. Проверить зависимости\n2. Восстановить регистрацию из архива\n3. Очистить зависимости и обновить подписки\n4. Завершить вывод архивированной ноды\n5. Проверка и откат незавершённой очистки')
        ui.menu('6. 📤 Полное удаление ноды · услуги, очередь, архив, DNS и подписки\n0. Назад')
        choice = ui.prompt()
        if choice == '0':
            return
        try:
            if choice=='6':
                from node_retirement_full import menu
                menu(ui,node)
            elif choice in ('3','5'):
                cleanup_view(ui,node,new=choice=='3')
            elif choice=='4':
                target=node or ui.select_items('Уходящая нода',[{'id':n,'label':n.upper()} for n in retirement.aliases(retirement.peer.SSH_CONFIG.read_bytes())])
                if not target:continue
                report=retirement.plan(target,retiring=True)
                if report['blocked']:
                    show_dependencies(ui,report['reports']);ui.print('⛔ Есть действующие зависимости или неизвестное состояние.');continue
                ui.print('На сохраняемых нодах зависимостей не найдено. Проверьте внешние DNS-записи и устройства со старыми профилями.')
                checksum=ui.prompt('SHA256 проверенного архива уходящей VPS (0 — назад): ').strip()
                if checksum=='0':continue
                if ui.confirm_operation('Архив проверен; убрать '+target.upper()+' из управления, сохранив ключи'):
                    operation=retirement.detach(target,report['fingerprint'],external_review=True,backup_sha256=checksum)
                    ui.print('✅ Нода выведена из управления. Архив регистрации: '+operation)
            elif choice == '2':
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
                    ui.print('✅ Регистрация архивирована. Для возврата выберите «Восстановить регистрацию из архива». Архив: ' + operation)
                    return
        except (ValueError, OSError, RuntimeError) as error:
            ui.print('⚠ ' + str(error))
            ui.prompt('Enter — назад: ')


def cleanup_view(ui,node=None,new=True):
    import node_retirement_batch as batch
    if new:
        target=node or ui.select_items('Какую ноду выводим?',[
            {'id':n,'label':n.upper()} for n in retirement.aliases(retirement.peer.SSH_CONFIG.read_bytes())])
        if not target:return
        ui.print('Проверяю все сохраняемые ноды и готовлю резервные копии. Настройки пока не применяются.')
        state=batch.prepare(target)
        for peer,plan in state['plans'].items():
            ui.print('🌐 '+peer.upper()+': профилей убрать '+str(len(plan['removed_profiles']))+
                     ', пользователей затронуто '+str(len(plan['changed_users'])))
            ui.print('Перезапуск: '+(', '.join(plan['services']) or 'не требуется'))
        ui.print('Личные ссылки и оставшиеся UUID сохраняются. Если у пользователя не останется VPN, операция будет заблокирована.')
        if not ui.confirm_operation('Убрать зависимости '+target.upper()+'; возможны короткие переподключения VPN'):return
        ui.print('После применения автоматически проверю службы, оставшиеся зависимости и HTTPS-подписки всех нод. Ошибка вызовет откат.')
        state=batch.apply_checked(state['id'])
        ui.print('✅ Автоматическая проверка пройдена. Проверка VPN с устройства остаётся отдельной.')
    else:
        rows=[s for s in batch.history() if s['state'] in ('awaiting_acceptance','needs_recovery','applying')]
        selected=ui.select_items('Незавершённые операции',[{'id':s['id'],'label':s['node'].upper()+' · '+{'awaiting_acceptance':'ожидает проверки','needs_recovery':'нужно восстановление','applying':'применение'}[s['state']]} for s in rows])
        if not selected:return
        state=batch.read(selected)
    ui.print('Проверьте подписки и VPN на устройстве. Без подтверждения изменения откатятся через 8 минут после применения каждой ноды.')
    choice=ui.select_items('Результат проверки',[
        {'id':'accept','label':'✅ Подписки и трафик проверены — сохранить'},
        {'id':'rollback','label':'↩ Вернуть прежние настройки'}])
    if choice=='accept':
        batch.verify(state['id'])
        batch.accept(state['id'])
        ui.print('✅ Очистка подтверждена. Проверьте архив и внешние зависимости, затем выберите «Завершить вывод архивированной ноды».')
    elif choice=='rollback':batch.rollback(state['id']);ui.print('✅ Прежние настройки восстановлены.')
