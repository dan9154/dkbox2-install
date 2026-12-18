#!/usr/bin/env python3
"""Interactive public configuration wizard. Plan first; no manual JSON required."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from node_config import validate_node

ROOT = Path(__file__).resolve().parents[1]
TESTED_XRAY = '26.11.9'


def ask(label, default=None, read=input):
    value = read(label + (' [' + default + ']' if default else '') + ': ').strip()
    if value.lower() in ('отмена', 'cancel'):raise KeyboardInterrupt
    return value or default or ''


def choose(label, choices, default, read=input):
    value = ask(label + ' (' + ', '.join(choices) + ')', default, read)
    if value not in choices:raise ValueError('Недопустимый вариант: ' + label)
    return value


def domain(value):
    return value.lower().rstrip('.').encode('idna').decode('ascii')


def collect(read=input):
    node_id = ask('ID новой ноды, например ru2', read=read)
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}', node_id):raise ValueError('Некорректный ID ноды')
    address = str(ipaddress.IPv4Address(ask('Публичный IPv4 этой VPS', read=read)))
    region = choose('Маршрутизация: ru — российская, foreign — зарубежная', ('ru', 'foreign'), 'foreign', read)
    site_zone = domain(ask('Корневой домен сайтов и маскировки', read=read))
    vpn_zone = domain(ask('Корневой домен подключений; тот же для одного домена', site_zone, read))
    site = domain(ask('Имя сайта этой ноды', node_id + '.' + site_zone, read))
    vpn = domain(ask('Имя подключения и подписки', node_id + '.' + vpn_zone, read))
    owner = ask('Логин владельца', read=read)
    if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}', owner):raise ValueError('Некорректный логин владельца')
    version = ask('Версия Xray, проверенная этим комплектом', TESTED_XRAY, read)
    node = validate_node({'node': node_id, 'ipv4': address, 'routing_region': region, 'site': site,
                          'address': vpn, 'own_zones': list(dict.fromkeys([site_zone, vpn_zone])),
                          'owner': owner, 'xray_version': version})
    role = choose('Инфраструктура: primary — создать новую, secondary — присоединиться к существующей', ('primary', 'secondary'), 'secondary', read)
    primary = node_id if role == 'primary' else '@plan'
    lampac = choose('Lampac: closed — по коду, open — открытая маскировка', ('closed', 'open'), 'closed', read)
    ts = choose('Встроенный TorrServer', ('yes', 'no'), 'no', read) if lampac == 'closed' else 'no'
    modules = ask('Модули закрытого Lampac через запятую, либо none', 'online', read) if lampac == 'closed' else ''
    if modules == 'none':modules = ''
    from fresh_lampac import validate_selection
    validate_selection(lampac, [x for x in modules.split(',') if x] + (['torrserver'] if ts == 'yes' else []))
    dns = choose('Установить собственный OxiDNS с DoH/DoT', ('yes', 'no'), 'no', read)
    if dns == 'yes':
        node['dns_host'] = domain(ask('Отдельное нейтральное имя DoH/DoT',
                                      'edge-' + node_id + '.' + vpn_zone, read))
        validate_node(node)
    modes = ('keep', 'own', 'public') if dns == 'yes' else ('keep', 'public')
    system_dns = choose('DNS операционной системы', modes, 'keep', read)
    xray_dns = choose('DNS серверного Xray', modes, 'keep', read)
    client_dns = choose('DNS подписки владельца', modes, 'keep', read)
    if client_dns=='own':print('Свой ключ выдаётся только владельцу. Будущие пользователи получают публичные резервы, пока им не выданы отдельные ключи.')
    reserves = ask('Два аварийных DNS/53 для ОС через пробел', '1.1.1.1 8.8.8.8', read).split() if system_dns != 'keep' else ['1.1.1.1', '8.8.8.8']
    from system_dns import addresses
    addresses(reserves)
    providers = ask('Резервные DoH: cloudflare google quad9 adguard controld dnssb; минимум два', 'cloudflare google', read).split() if xray_dns != 'keep' else ['cloudflare', 'google']
    from xray_dns_policy import candidate
    candidate({}, 'public', providers, 2000)
    client_providers=ask('DoH подписок по порядку, минимум два', 'cloudflare google', read).split() if client_dns!='keep' else ['cloudflare','google']
    candidate({},'public',client_providers,2000)
    management = ask('IP администратора для исключения Guard; пусто — из SSH-сессии', read=read)
    if management:management = str(ipaddress.ip_address(management))
    guard_mode=choose('Guard: standard — стандартная защита, observe — наблюдение',('standard','observe'),'standard',read)
    options = ['--role', role, '--primary', primary, '--lampac', lampac, '--lampac-modules', modules,
               '--torrserver', ts, '--dns', dns, '--system-dns', system_dns, '--xray-dns', xray_dns,
               '--dns-reserves', *reserves, '--xray-dns-providers', *providers,'--client-dns',client_dns,'--client-dns-providers',*client_providers]
    if management:options += ['--management-ip', management]
    options+=['--guard-mode',guard_mode]
    telegram=choose('Установить Telegram-прокси на своём 443',('yes','no'),'no',read)
    options+=['--telegram',telegram]
    if telegram=='yes':
        node['telegram_site']=domain(ask('Отдельное имя маскировки Telegram', 'media.'+node_id+'.'+site_zone, read))
        node['telegram_address']=domain(ask('Отдельное имя подключения Telegram', 'connect.'+node_id+'.'+vpn_zone, read))
        validate_node(node)
    standalone=choose('Установить отдельный TorrServer с личными доступами',('yes','no'),'no',read)
    options+=['--standalone-torrserver',standalone]
    if standalone=='yes':
        node['torrserver_site']=domain(ask('Отдельное HTTPS-имя TorrServer','video.'+node_id+'.'+site_zone,read))
        validate_node(node)
    options+=['--warp',choose('Установить отдельный WARP (без назначения трафика)',('yes','no'),'yes',read)]
    if choose('Подключить подготовленный кластер управления',('yes','no'),'no',read)=='yes':
        path=Path(ask('Путь к приватному плану подключения этой ноды',read=read)).expanduser().resolve()
        options+=['--cluster-plan',str(path)]
        print('Будет проверен подготовленный план. Общий HTTPS и DNS-переключение требуют отдельной проверки; рабочие SSH-ключи не заменяются.')
        if choose('Подготовить общий адрес подписок',('yes','no'),'no',read)=='yes':
            node['subscription_address']=domain(ask('Общий нейтральный адрес подписок',read=read))
            node['subscription_origin']=node['address']
            if choose('Подготовить отдельный сайт',('yes','no'),'no',read)=='yes':
                style=choose('Оформление: journal — журнал, gallery — галерея, notes — заметки',
                             ('journal','gallery','notes'),'journal',read)
                title=ask('Название отдельного сайта этой ноды',read=read)
                description=ask('Краткое описание сайта',read=read)
                articles=[]
                for number in range(1,4):
                    articles.append({'title':ask('Заголовок материала '+str(number),read=read),
                                     'text':ask('Текст материала '+str(number),read=read)})
                node['subscription_website']={'title':title,'description':description,'style':style,'articles':articles}
            else:
                node['subscription_lampac_redirect']=True
            validate_node(node)
            print('Публикация общего HTTPS требует проверки сертификата и маршрута на каждой ноде.')
            orbit=choose('DNS подписок: manual — вручную без токена, https — обычный HTTPS, create/join — зона с API',('https','manual','create','join'),'manual',read)
            if orbit=='manual':
                options.append('--orbit-manual')
            elif orbit=='join':
                options.append('--orbit-join')
            elif orbit=='create':
                from subscription_https import credentials
                ini=credentials(Path(ask('Приватный INI Cloudflare на первой ноде',read=read)).expanduser().resolve())
                options+=['--orbit-authority','--subscription-https-credentials',str(ini)]
            elif choose('Подготовить сертификат и применить отдельный HTTPS после установки адаптера',('yes','no'),'no',read)=='yes':
                credential=Path(ask('Путь к приватному INI-файлу Certbot Cloudflare',read=read)).expanduser().resolve()
                from subscription_https import credentials
                credentials(credential)
                options+=['--subscription-https-credentials',str(credential)]
                print('Нужен установленный модуль Certbot dns-cloudflare. Записи A/AAAA этим этапом не переключаются.')
    if any(flag in options for flag in ('--orbit-manual','--orbit-join','--orbit-authority')):
        if choose('Автовыбор с ограниченными ключами для 3–7 нод. Для двух останется ручная передача',('yes','no'),'no',read)=='yes':
            options.append('--coordinator-auto')
    if role=='secondary' and '--cluster-plan' not in options:
        coordinator=ask('Имя действующего координатора',read=read)
        if not re.fullmatch('[a-z][a-z0-9-]{0,20}',coordinator) or coordinator==node_id:
            raise ValueError('Проверьте имя действующего координатора')
        options[options.index('--primary')+1]=coordinator
    return node, options


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true', help='Установка после предпросмотра и подтверждения')
    parser.add_argument('--plain', action='store_true', help='Текстовый режим без управления курсором')
    parser.add_argument('--status', action='store_true', help='Ход установки, журнал и внешняя приёмка')
    parser.add_argument('--legacy', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not sys.stdin.isatty():raise ValueError('Interactive terminal required; use install-native.py for explicit unattended options')
    if not args.legacy:
        from setup_wizard import main as wizard_main
        return wizard_main(apply=args.apply,plain=args.plain,status=args.status)
    if args.apply:
        if os.geteuid() != 0 or ROOT != Path('/opt/dkbox2'):raise ValueError('Run reviewed repository as root from /opt/dkbox2')
        for value in ('/etc/x-ui', '/usr/local/x-ui', '/etc/dkbox-xray', '/opt/lampac'):
            if Path(value).exists():raise ValueError('Существующая установка: свежая установка запрещена; используйте dkbox2')
    print('🧰 DKBOX 2.0 · чистая установка без 3x-ui\nНа любом вопросе «отмена» завершает мастер. Действующие ноды не переустанавливаются.')
    node, options = collect()
    print('\nНода:', node['node'], '· IPv4:', node['ipv4'], '· политика:', node['routing_region'])
    print('Сайт/SNI:', node['site'], '\nПодключение:', node['address'],
          '\nDoH/DoT:', node.get('dns_host', 'не устанавливается'),
          '\nСобственные зоны:', ', '.join(node['own_zones']))
    print('Владелец:', node['owner'], '\nНовые учётные записи создаются отключёнными. Подключение вторичной ноды к главной — отдельная операция.')
    with tempfile.TemporaryDirectory(prefix='dkbox-native-setup-') as tmp:
        config = Path(tmp) / 'node.json'; config.write_text(json.dumps(node, ensure_ascii=False), encoding='utf-8')
        command = [sys.executable, str(ROOT / 'scripts/install-native.py'), 'fresh', '--config', str(config), *options]
        subprocess.run(command, check=True)
        if not args.apply:
            print('План проверен. Для установки запустите этот мастер с --apply; нода не изменена.')
            return
        if ask('Для установки введите точный ID ' + node['node']) != node['node']:
            print('Установка отменена.'); return
        subprocess.run(command + ['--apply'], check=True)
        print('После внешних проверок откройте новую SSH-сессию и подтвердите accept-native-install.py accept --external-tested'+(' --telegram-tested' if node.get('telegram_site') else '')+'.')


if __name__ == '__main__':
    try:main()
    except KeyboardInterrupt:print('\nУстановка отменена.');sys.exit(130)
