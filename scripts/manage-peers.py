#!/usr/bin/env python3
"""Local-admin-only registration console; unavailable via a forced peer key."""
import json
import os
from pathlib import Path
import peer_registration as peer
from management_ui import prompt, title, MainMenu


def main():
    if os.geteuid() != 0 or os.environ.get('SSH_ORIGINAL_COMMAND'):
        raise PermissionError('Use an existing unrestricted administrator SSH session on this node')
    settings = json.loads(Path('/etc/dkbox2/management.json').read_text())
    while True:
        title('🔑 Канал центрального управления · существующие SSH-ключи сохраняются')
        print('1. Показать публичный ключ SSH-сервера и отпечаток\n2. Разрешить ключ главной ноды с ограниченными командами')
        if settings['role'] == 'primary':print('3. Подготовить отдельный ключ для новой ноды\n4. Проверить и зарегистрировать новую ноду\n5. Добавить DNS зарегистрированной ноды в резервы и подписки\n6. Добавить прямые подключения ноды в общую подписку')
        print('0. Назад · M. Главное меню')
        c = prompt()
        if c == '0':return
        if c == '1':
            key = peer.public_key(Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text())
            print(key); print(peer.fingerprint(key)); continue
        if c == '2':
            primary = prompt('ID главной ноды: ')
            if settings['primary'] != primary:raise ValueError('Главная нода отличается от установленной роли; автоматическая смена роли запрещена')
            source = prompt('Исходящий IP главной ноды, с которого придёт SSH: ')
            key = prompt('Публичный ssh-ed25519 ключ из мастера главной ноды: ')
            expected = prompt('Проверенный SHA256-отпечаток ключа главной ноды: ')
            print('Будет ДОБАВЛЕН ключ с запретом shell/forwarding и ограничением исходного IP. Существующие ключи не заменяются.')
            if prompt('Введите ID главной ноды для подтверждения: ') != primary:continue
            print(json.dumps(peer.authorize(primary, source, key, expected), ensure_ascii=False))
        elif c == '3' and settings['role'] == 'primary':
            node = prompt('ID новой ноды: ')
            print('Будет создан отдельный ключ управления; приватная часть останется на этой ноде. Рабочие ключи не заменяются.')
            if prompt('Введите ID для подтверждения: ') != node:continue
            result = peer.prepare(node)
            print('На новой ноде выберите «Разрешить ключ главной ноды». Передайте только эти публичные данные:')
            print(result['public_key']); print(result['fingerprint']); print('Приватный файл:', result['private_path'])
        elif c == '4' and settings['role'] == 'primary':
            node = prompt('ID новой ноды: '); address = prompt('IPv4 SSH новой ноды: ')
            port = int(prompt('Порт SSH [22]: ') or '22')
            key = prompt('Публичный ключ SSH-сервера из проверенной административной сессии: ')
            expected = prompt('Проверенный SHA256-отпечаток ключа SSH-сервера: ')
            print('Проверю закреплённый ключ и идентичность ноды до добавления канала. VPN/пользователи/SSH-служба не меняются.')
            if prompt('Введите ID новой ноды для подтверждения: ') != node:continue
            print(json.dumps(peer.register(node, address, port, key, expected, settings['node']), ensure_ascii=False))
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
    except (KeyboardInterrupt, MainMenu):pass
