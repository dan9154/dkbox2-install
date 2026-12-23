#!/usr/bin/env python3
"""Local-admin-only registration console; unavailable via a forced peer key."""
import json
import os
from pathlib import Path
import peer_registration as peer
from management_ui import (prompt, title, menu, field, menu_section,
                           print, console, MainMenu)
import builtins


def public_line(value):
    # A wrapped SSH key cannot be copied reliably from a phone.
    console.mark_output()
    builtins.print(value)


def main():
    if os.geteuid() != 0 or os.environ.get('SSH_ORIGINAL_COMMAND'):
        raise PermissionError('Откройте ноду через обычный административный сеанс SSH.')
    return registration()


@menu_section
def registration():
    while True:
        settings = json.loads(Path('/etc/dkbox2/management.json').read_text())
        title('🔑 Связь между нодами · '+console.node_label(settings['node']))
        print('Рабочие ключи SSH сохраняются.')
        menu('1. Показать публичный ключ SSH и отпечаток этой ноды')
        menu('2. Разрешить ключ координатора с ограниченными командами')
        if settings['role'] == 'primary':
            menu('3. Подготовить ключ управления новой нодой')
            menu('4. Проверить и зарегистрировать новую ноду')
            menu('5. Добавить DNS ноды в резервы и подписки')
            menu('6. Добавить прямые подключения в подписку владельца')
        menu('0. Назад · M. Главное меню')
        c = prompt()
        if c == '0':return
        if c == '1':
            key = peer.public_key(Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text())
            public_line(key); public_line(peer.fingerprint(key)); continue
        if c == '2':
            primary = peer.identifier(settings['primary'])
            print('Доступ для координатора · '+console.node_label(primary))
            source = field('Исходящий IP координатора для SSH')
            key = field('Публичный ssh-ed25519 ключ от координатора')
            expected = field('Проверенный SHA256-отпечаток ключа координатора')
            print('Будет ДОБАВЛЕН ключ с запретом shell/forwarding и ограничением исходного IP. Существующие ключи не заменяются.')
            if prompt('Для подтверждения введите '+primary+' · 0 — назад: ') != primary:continue
            result=peer.authorize(primary, source, key, expected)
            print('Ключ разрешён.' if result['changed'] else 'Этот ключ уже разрешён.')
        elif c == '3' and settings['role'] == 'primary':
            node = peer.identifier(field('Имя ноды из установщика'))
            print('Будет создан отдельный ключ управления; приватная часть останется на этой ноде. Рабочие ключи не заменяются.')
            if prompt('Чтобы подготовить ключ, введите '+node+' · 0 — назад: ') != node:continue
            result = peer.prepare(node)
            print('На новой ноде выберите «Разрешить ключ координатора». Передайте только эти публичные данные:')
            public_line(result['public_key']); public_line(result['fingerprint'])
        elif c == '4' and settings['role'] == 'primary':
            node = peer.identifier(field('Имя ноды из установщика'))
            address = field('IPv4 SSH новой ноды')
            port = int(field('Порт SSH',22))
            key = field('Публичный ключ SSH-сервера из проверенной административной сессии')
            expected = field('Проверенный SHA256-отпечаток ключа SSH-сервера')
            print('Проверю закреплённый ключ и идентичность ноды до добавления канала. VPN/пользователи/SSH-служба не меняются.')
            if prompt('Для регистрации введите '+node+' · 0 — назад: ') != node:continue
            peer.register(node, address, port, key, expected, settings['node'])
            print('Нода зарегистрирована · '+console.node_label(node))
            from orbit_manual import membership_note
            try:
                note=membership_note(node)
                if note:print(note)
            except (KeyError,ValueError,OSError):
                print('Канал создан. Состав DNS подписок требует проверки в пункте 7 управления схемой.')
            import direct_enrollment,management_ui
            from link_monitor_fleet import sync_menu
            sync_menu(management_ui)
            direct_enrollment.menu(management_ui,node)
            import cascade_enrollment,management_ui
            cascade_enrollment.menu(management_ui,node)
            import dns_enrollment,management_ui
            dns_enrollment.menu(management_ui,node)
        elif c == '5' and settings['role'] == 'primary':
            import dns_enrollment,management_ui
            dns_enrollment.menu(management_ui)
        elif c == '6' and settings['role'] == 'primary':
            import direct_enrollment,management_ui
            direct_enrollment.menu(management_ui)


if __name__ == '__main__':
    try:main()
    except MainMenu:raise SystemExit(42)
    except (EOFError,KeyboardInterrupt):pass
