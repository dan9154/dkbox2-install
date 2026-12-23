"""Local root-only owner access card. Never sent through logs or management RPC."""
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlencode


def load(root, name):
    path = root / name.lstrip('/')
    return json.loads(path.read_text()) if path.is_file() else {}


def cards(root=Path('/')):
    node = load(root, '/opt/dkbox2/config/node.json') or load(root, '/var/lib/dkbox2/install/node.json')
    owner = node.get('owner', '')
    site = 'https://' + node['site'] if node.get('site') else ''
    address = 'https://' + node['address'] if node.get('address') else ''
    result = []
    sub = load(root, '/etc/dkbox-xray/subscription.json')
    if sub.get('path') and address:
        result.append(('VPN — личная подписка владельца', [address + sub['path'],
            'Для Incy: ' + address + sub['path'] + '?format=json',
            'Для текстовой подписки: ' + address + sub['path'] + '?format=text',
            'Импортируйте подписку, включите один профиль, откройте сайт и проверьте внешний IP.']))
    lampac = load(root, '/opt/lampac/init.conf')
    receipt = load(root, '/var/lib/dkbox2/install/fresh-lampac.json')
    fresh = load(root, receipt.get('credentials_file', '/nonexistent')) if receipt.get('credentials_file') else {}
    code = fresh.get('owner_code')
    known = {u.get('id') for u in lampac.get('accsdb', {}).get('users', [])}
    if site:
        if not lampac.get('accsdb', {}).get('enable'):
            result.append(('Lampac — открытый сайт', [site, 'Откройте каталог и несколько постеров.']))
        elif code and code in known:
            result.append(('Lampac — закрытый доступ владельца', [site + '/?' + urlencode({'account_email': code}),
                'Код доступа: ' + code, 'Откройте каталог, постеры и выбранный онлайн-модуль.']))
        else:
            result.append(('Lampac', ['Связь владельца с действующим кодом не подтверждена.',
                'Lampac → Авторизация → Пользователи и коды. Чужой код автоматически не выбирается.']))
    ts = lampac.get('TorrServer', {})
    if code and code in known and ts.get('defaultPasswd') and site:
        result.append(('Встроенный TorrServer Lampac', ['Адрес: ' + site + '/ts',
            'Логин: ' + code, 'Пароль: ' + ts['defaultPasswd'],
            'В Lampa выберите этот сервер: запустите разрешённый вам материал и проверьте перемотку.',
            'Загрузка постера и открытие страницы TS не заменяют эту проверку.']))
    standalone = load(root, '/etc/dkbox2-torrserver/registry.json')
    login = standalone.get('owner')
    if login and login in standalone.get('users', {}) and node.get('torrserver_site'):
        result.append(('Отдельный TorrServer', ['Адрес: https://' + node['torrserver_site'],
            'Логин: ' + login, 'Пароль: ' + standalone['users'][login],
            'Проверьте вход, воспроизведение и перемотку. Администрирование — через меню DKBOX.']))
    mtg = load(root, '/etc/dkbox2-mtproto/registry.json')
    if mtg and mtg.get('owner') in mtg.get('users', {}):
        from mtproto_model import secret
        login = mtg['owner']
        host = node.get('telegram_address') or node.get('telegram_site')
        if host:
            result.append(('Telegram-прокси', ['https://t.me/proxy?' + urlencode({
                'server': host, 'port': 443, 'secret': secret(mtg, login)}),
                'Доступ: ' + ('включён' if mtg['users'][login].get('enabled') else 'выключен'),
                'Проверьте подключение в Telegram, получение сообщения и загрузку небольшого файла.']))
    dns = load(root, '/etc/dkbox2/dns-keys.json')
    if dns.get('owner') and address:
        result.append(('DNS владельца', ['DoH: ' + address + '/resolve/' + dns['owner'],
            'DoT: ' + node.get('dns_host', node.get('address', '')),
            'DNS для VPN уже задаётся в поддерживаемом формате подписки; это отдельные адреса для устройств.']))
    return owner, result


def show(ui):
    if os.name != 'posix' or os.geteuid() != 0:
        raise PermissionError('Доступы показывает только локальный root в SSH.')
    owner, entries = cards()
    state=load(Path('/'),'/var/lib/dkbox2/install/transaction.json').get('state')
    if state in ('expired','failed'):
        ui.message('Установка ещё не принята', 'Доступы сохранены, но новые VPN/TS/Telegram могут быть остановлены защитой установки. Их адреса не означают, что сервис уже работает. Сначала устраните ошибки приёмки.')
    while True:
        choice = ui.select('🔐 Доступы владельца · ' + owner,
            [(str(i), name) for i, (name, _) in enumerate(entries)] + [('back', '← Назад')],
            help='Выберите сервис. Секреты появятся только на этом экране; не отправляйте его посторонним.')
        if choice in (None, 'back'):
            return
        name, lines = entries[int(choice)]
        ui.message(name, '\n\n'.join(lines))


def main():
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit('Откройте доступы в интерактивной SSH-сессии; перенаправление в журнал запрещено.')
    from setup_terminal import run_operator
    run_operator(show)


if __name__ == '__main__':
    main()
