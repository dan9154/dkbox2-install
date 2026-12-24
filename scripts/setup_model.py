"""Installer forms and translation to the existing native installer contract.

No server writes, process execution or remote-node changes in this module.
"""
import ipaddress
import re
from pathlib import Path
from dataclasses import dataclass
from node_config import validate_node

TESTED_XRAY = '26.11.9'
YES = [('yes', 'Да'), ('no', 'Нет')]
CASCADE_PAIRS = [('base','Базовый набор · до 8 пар'),('same','Одинаковые · до 6 пар'),
                 ('mixed','Смешанные · до 30 пар'),('all','Все сочетания · до 36 пар'),
                 ('pick','Выбрать пары при подключении ноды')]
CASCADE_IP = [('available','Все доступные режимы'),('v4','IPv4'),('v6','IPv6'),('auto','AUTO')]
TRANSLIT = dict(zip('абвгдеёжзийклмнопрстуфхцчшщъыьэюя',
    ['a','b','v','g','d','e','yo','zh','z','i','y','k','l','m','n','o','p','r','s','t','u','f','kh','ts','ch','sh','sch','','y','','e','yu','ya']))


def explain(error):
    text=str(error)
    translations=[
        ('Existing state','На VPS уже найдены данные сервисов. Чистая установка поверх них запрещена.'),
        ('Port unavailable','Нужный порт занят. Освободите его на новой VPS или выберите другую машину.'),
        ('2 GiB','Недостаточно памяти: для установки нужно минимум 2 ГиБ RAM + подкачка.'),
        ('4 GiB','Для установки нужно минимум 4 ГиБ свободного места.'),
        ('IPv4 is not assigned','Выбранный IPv4 не назначен этой VPS.'),
        ('supports Ubuntu','Эта установка поддерживает Ubuntu 24.04 / 26.04; опубликованный выпуск проверен на 24.04 amd64.'),
        ('architecture','Архитектура не поддержана выбранными компонентами.'),
        ('amd64','Для выбранных DNS/медиакомпонентов нужна amd64.'),
        ('systemd','Не удалось подтвердить работу systemd. Проверьте состояние установки.'),
        ('Host outside own zones','Имя сервиса не входит в указанные корневые домены.'),
        ('hostname','Проверьте домены: для отдельных сервисов нужны разные имена внутри своих зон.'),
        ('DNS hostname','Для DNS нужно отдельное имя, не занятое другими сервисами.'),
        ('new SSH session','Сначала откройте новую SSH-сессию и подтвердите вход прежним ключом.'),
        ('deadline expired','Срок приёмки истёк. Проверьте сохранённое состояние восстановления.'),
        ('configuration changed','Настройки изменились после проверки. Приёмка остановлена.'),
        ('Configuration changed','Настройки изменились после проверки. Приёмка остановлена.'),
    ]
    if any('а'<=c.lower()<='я' for c in text):return text
    for needle,message in translations:
        if needle in text:return message
    return 'Проверка не завершена. Проверьте выбранные настройки, доступность сети и приватный журнал установки.'


def slug(value):
    value = ''.join(TRANSLIT.get(c, c) for c in value.lower())
    value = re.sub('[^a-z0-9]+', '-', value).strip('-')[:21].rstrip('-')
    if not value or not value[0].isalpha():
        value = 'node-' + value
    return value[:21]


def hostname(value):
    value = value.strip().rstrip('.').lower().encode('idna').decode('ascii')
    if len(value) > 253 or '.' not in value or any(not re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in value.split('.')):
        raise ValueError('Введите доменное имя без https://, порта и пути')
    try: ipaddress.ip_address(value)
    except ValueError: return value
    raise ValueError('Нужно доменное имя. Установка с сертификатом на IP ещё не поддержана')


@dataclass
class Field:
    key: str
    label: str
    default: str = ''
    choices: tuple = ()
    help: str = ''
    secret: bool = False
    multiple: bool = False


def field(key, label, default='', choices=(), help='', secret=False, multiple=False):
    return Field(key, label, default, tuple(choices), help, secret, multiple)


def steps(values):
    v = values
    closed = v.get('lampac', 'closed') == 'closed'
    own = v.get('dns', 'yes') == 'yes'
    identity = [field('name', 'Название новой ноды', help='Например: Варшава. Служебное имя создаётся автоматически.'),
        field('ipv4', 'Публичный IPv4 VPS', v.get('_ipv4', ''), help='Адрес этой новой VPS, не домашнего роутера.'),
        field('country_code','Страна и флаг','AUTO',help='AUTO — определить по публичному IP (country.is). Можно исправить кодом RU, PL, DE и т. д.; ZZ — неизвестно. Это не меняет правила маршрутизации.'),
        field('region', 'Маршрутизация', 'foreign', [('foreign','Зарубежная нода'),('ru','Российская нода')]),
        field('role', 'Инфраструктура DKBOX', 'secondary', [('primary','Создать новую инфраструктуру'),('secondary','Присоединиться к существующей')],
            'Первая нода запускается самостоятельно. Для подключения к существующей схеме нужен проверенный план или отдельная привязка после установки.'),
        field('owner', 'Имя владельца', help='Русское имя преобразуется в латинский логин автоматически.')]
    services = [field('lampac','Доступ к Lampac','closed',[('closed','Закрытый, по личным кодам'),('open','Открытый сайт без медиамодулей')],
        'Lampac используется базовой установкой. Старые серверы и их коды не изменяются.')]
    if closed:
        services += [field('embedded_ts','Встроенный TorrServer','no',YES),field('modules','Модули закрытого Lampac','online',
            [('online','Онлайн'),('adult','Для взрослых'),('catalog','Каталог'),('dlna','DLNA'),('jacred','Поиск торрентов'),
             ('sync','Синхронизация'),('timecode','Позиция просмотра'),('tracks','Дорожки'),('transcoding','Перекодирование'),('weblog','Веб-журнал')],
             'Метаданные включены всегда. Выберите нужное; перекодирование требует ресурсов.',multiple=True)]
    services += [field('dns','Собственный DNS: OxiDNS / DoH / DoT','yes',YES),
        field('warp','Установить WARP','yes',YES,'На прямом входе РФ YouTube работает только через WARP. Для каскадов доступны схемы 1–7.'),
        field('standalone_ts','Отдельный TorrServer','no',YES),field('telegram','Telegram-прокси','no',YES)]
    services += [
        field('cascade_pairs','Обычные каскады · транспорты','base',CASCADE_PAIRS,
              'Устройство → вход и вход → выход. В базовом наборе одинаковые пары и XHTTP TLS → XHTTP REALITY или ML-KEM. Создание после подтверждения.'),
        field('cascade_ip','Обычные каскады · между нодами','available',CASCADE_IP,
              'На каждую пару создаётся отдельный профиль для каждого выбранного режима. IPv6 и AUTO требуют IPv6 на обеих нодах.')]
    if v.get('warp','yes')=='yes':
        services.append(field('warp_pairs','WARP при добавлении ноды','pick',
            [('pick','Предложить выбор транспортов'),('base','Одинаковые + две смешанные пары'),('all','Все сочетания')],
            'Схема 7 предпочитает регион RU для YouTube. Создание только после просмотра и подтверждения.'))
    domains = [field('site_zone','Корневой домен сайтов'),field('vpn_zone','Корневой домен подключений',v.get('site_zone','')),
        field('site','Имя Lampac и TLS-маскировки',derived(v,'site')),
        field('address','Имя подключения и подписки',derived(v,'address')),
        field('website','Что открывается на адресе подключения','site',[('site','Отдельный обычный сайт'),('lampac','Lampac этой ноды')],
            'Служебные пути подписки и транспортов сохраняются. Обычный сайт не открывает медиадоступ.')]
    if own: domains.append(field('dns_host','Отдельное нейтральное имя DNS',derived(v,'dns_host')))
    if v.get('standalone_ts') == 'yes': domains.append(field('torrserver_site','Имя отдельного TorrServer',derived(v,'torrserver_site')))
    if v.get('telegram') == 'yes': domains += [field('telegram_site','Имя сайта Telegram-прокси',derived(v,'telegram_site')),field('telegram_address','Имя подключения Telegram',derived(v,'telegram_address'))]
    pages = [('Нода',identity),('Сервисы',services),('Домены',domains)]
    if v.get('website','site') == 'site':
        pages.append(('Обычный сайт',[field('web_style','Оформление','journal',[('journal','Журнал — светлый'),('gallery','Галерея — тёмная'),('notes','Заметки — светлые')]),
            field('web_title','Название сайта'),field('web_description','Описание сайта'),
            field('web_heading','Заголовок материала'),field('web_text','Текст материала',help='Свои материалы для этой ноды. Одинаковые тексты на разных нодах не используйте.')]))
    modes = [('keep','Оставить текущий'),('public','Публичные с резервом')]
    if own: modes.append(('own','Наш DNS с публичным резервом'))
    dns_fields=[
        field('system_dns','DNS операционной системы','own' if own else 'keep',modes,
            'Сейчас: '+v.get('_system_dns','не прочитан')+'. Свой DNS: ОС → OxiDNS на этой VPS.'),
        field('xray_dns','DNS серверного Xray','own' if own else 'public',modes),
        field('server_routing','Проверка IP назначения на сервере','ondemand',
              [('standard','Обычная · IPIfNonMatch'),('ondemand','IPOnDemand · защита при отказе DNS')],
              'IPOnDemand проверяет адрес через DNS. Без ответа общий выход закрыт. Явные доменные правила сохраняются.'),
        field('client_dns','DNS VPN-клиента владельца','own' if own else 'public',modes,
            'Персональный DNS выдаётся владельцу. Публичный резерв сохраняется.')]
    if v.get('xray_dns','own' if own else 'public')!='keep':
        dns_fields.append(field('providers','Аварийные DoH Xray','cloudflare google',help='Обход своего DNS при отказе: cloudflare google quad9 adguard controld dnssb.'))
    if v.get('client_dns','own' if own else 'public')!='keep':
        dns_fields.append(field('client_providers','Аварийные DoH VPN-клиента','cloudflare google',help='Независимый от серверного список, минимум два провайдера.'))
    if v.get('system_dns','own' if own else 'keep')!='keep':
        dns_fields.append(field('reserves','Аварийные IP DNS для ОС','1.1.1.1 8.8.8.8'))
    dns_fields += [field('guard','Режим Guard','standard',[('standard','Стандартная защита'),('observe','Наблюдение')]),
        field('management_ip','IP администратора',v.get('_management_ip',''),help='Исключение от блокировки. В SSH подставляется адрес текущего подключения.')]
    pages.append(('DNS и защита',dns_fields))
    pages.append(('Проверка и выпуск',[
        field('version','Версия Xray',TESTED_XRAY,help='Проверенная комплектом версия. Другую версию необходимо проверить до выдачи пользователям.'),
        field('dns_prepare','DNS-записи','manual',[('manual','Записи готовы / управляю вручную'),('cloudflare','Создать отсутствующие через Cloudflare')]),
    ]))
    if v.get('dns_prepare') == 'cloudflare':
        pages[-1][1].append(field('cf_token','Cloudflare API token',help='Zone Read + DNS Write. Не попадёт в конфигурацию ноды, общий журнал или Git.',secret=True))
    pages[-1][1].append(field('cluster','Подключение управления','later', [('later','После установки'),('prepared','У меня есть проверенный план кластера')],
        'Подготовленные планы прежнего мастера поддерживаются. Автоматическое создание доверия и общего DNS ещё не завершено.'))
    if v.get('cluster') == 'prepared':
        extra=[field('cluster_plan','Приватный файл плана на этой VPS'),
            field('common_https','Подготовить общий HTTPS подписок','no',YES)]
        if v.get('common_https') == 'yes':
            extra.append(field('subscription_address','Общий нейтральный адрес подписок'))
            extra.append(field('subscription_origin','Домен исходных ссылок на странице',v.get('address') or derived(v,'address')))
            extra.append(field('orbit_authority','Как настроить общий адрес подписок','manual',[
                ('manual','Вручную у любого DNS-провайдера, без токена'),
                ('no','Обычный HTTPS'),('yes','Создать свободную зону в Cloudflare на первой ноде'),('join','Добавить в действующую зону')],
                'Для независимой зоны нужны 2–7 участников и свободные UDP и TCP 53. Для ручного режима выберите его на всех нодах. Записи A, AAAA и NS покажет пункт 7 управления схемой. Файл INI требуется только для варианта с API Cloudflare. Сертификаты выпускаются после подтверждения состава.'))
            if v.get('orbit_authority','manual') in ('manual','join','yes'):
                extra.append(field('coordinator_auto','Автоматическая смена координатора','no',YES,
                    'Для двух нод передача ручная, обе должны быть на связи. Для 3–7 нод добавляются ограниченные ключи. Для записи нужно большинство, ручной перенос отключается.'))
            if v.get('orbit_authority','manual') not in ('manual','join'):
                extra.append(field('subscription_credentials','Приватный файл Certbot Cloudflare',help='Файл INI с правами 0600.'))
            if v.get('orbit_authority','manual') not in ('manual','yes','join'):
                extra.append(field('dns_quorum','Голосование нод за переключение DNS','no',YES,
                    'Требуется план этой ноды с адресами всех реплик. Решение принимает большинство.'))
                if v.get('dns_quorum')=='yes':
                    extra.append(field('failover_plan','Приватный план голосования этой ноды'))
        else:
            extra.append(field('failover','Следить за репликами и переключать DNS','no',YES,
                'Только на отдельном наблюдателе. Нужны готовые реплики HTTPS и свободное имя.'))
            if v.get('failover')=='yes':
                extra.append(field('failover_plan','Приватный план переключения и возврата DNS'))
        pages.append(('Подготовленное управление',extra))
    elif v.get('role','secondary')=='secondary':
        pages[-1][1].append(field('primary_name','Имя действующего координатора',help='Без плана доверие между нодами настраивается отдельно.'))
    return pages


def derived(v, key):
    ident = slug(v.get('name','')) if v.get('name') else ''
    zone = v.get('site_zone','') if key in ('site','torrserver_site','telegram_site') else v.get('vpn_zone',v.get('site_zone',''))
    prefix = {'site':'','address':'','dns_host':'edge-','torrserver_site':'video-','telegram_site':'media-','telegram_address':'room-'}[key]
    return prefix+ident+'.'+zone if ident and zone else ''


def fill_defaults(values, fields):
    for f in fields:
        if f.key not in values: values[f.key] = f.default


def validate_field(f, value):
    if f.secret:
        if not value.strip() or any(c.isspace() for c in value): raise ValueError('Введите токен без пробелов')
        return value
    value = value.strip()
    if any(ord(c)<32 or ord(c)==127 for c in value): raise ValueError('Управляющие символы не допускаются')
    if f.multiple:
        if set(value.split())-set(dict(f.choices)):raise ValueError('Неизвестный модуль')
        return ' '.join(dict.fromkeys(value.split()))
    if not value: raise ValueError('Заполните поле: '+f.label)
    if f.choices and value not in dict(f.choices): raise ValueError('Выберите один из предложенных вариантов')
    if f.key in ('site_zone','vpn_zone','site','address','dns_host','torrserver_site','telegram_site','telegram_address'):
        return hostname(value)
    if f.key == 'country_code':
        value=value.upper()
        if value not in ('AUTO','ZZ') and not re.fullmatch('[A-Z]{2}',value):raise ValueError('Укажите AUTO или двухбуквенный код страны')
    if f.key == 'ipv4':
        try: return str(ipaddress.IPv4Address(value))
        except ValueError: raise ValueError('Неверный IPv4-адрес') from None
    if f.key == 'management_ip':
        try: return str(ipaddress.ip_address(value))
        except ValueError: raise ValueError('Неверный IP администратора') from None
    if f.key == 'primary_name' and not re.fullmatch('[a-z][a-z0-9-]{0,20}',value): raise ValueError('Нужно служебное имя главной ноды из её меню')
    if f.key == 'version' and not re.fullmatch(r'\d+\.\d+\.\d+',value): raise ValueError('Версия имеет вид 26.11.9')
    if f.key == 'reserves':
        from system_dns import addresses
        try:addresses(value.split())
        except ValueError:raise ValueError('Укажите два корректных резервных IP-адреса DNS') from None
        if len(value.split()) != 2: raise ValueError('Укажите ровно два резервных адреса')
    if f.key in ('providers','client_providers'):
        from xray_dns_policy import candidate
        try:candidate({},'public',value.split(),2000)
        except ValueError:raise ValueError('Выберите минимум два разных провайдера DoH из предложенного списка') from None
    if f.key in ('subscription_address','subscription_origin'):return hostname(value)
    if f.key in ('cluster_plan','subscription_credentials','failover_plan'):
        p=Path(value).expanduser().resolve()
        if not p.is_file():raise ValueError('Не найден подготовленный приватный файл на этой VPS')
        if p.stat().st_mode & 0o077:raise ValueError('Приватный файл должен иметь права 0600')
        return str(p)
    if len(value)>12000: raise ValueError('Слишком длинное значение')
    return value


def configuration(values):
    v = dict(values)
    for _,fields in steps(v):
        fill_defaults(v,fields)
        for f in fields: v[f.key] = validate_field(f,v[f.key])
    # Hidden values are not applied by keep mode, but CLI requires defaults.
    for key,default in [('reserves','1.1.1.1 8.8.8.8'),('providers','cloudflare google'),('client_providers','cloudflare google')]:
        if not any(f.key==key for _,fs in steps(v) for f in fs):v[key]=default
    ident=slug(v['name']);owner=slug(v['owner'])
    node={'node':ident,'owner':owner,'ipv4':v['ipv4'],'routing_region':v['region'],
        'site':v['site'],'address':v['address'],'own_zones':list(dict.fromkeys([v['site_zone'],v['vpn_zone']])),
        'xray_version':v['version']}
    node['server_routing']=v['server_routing']
    node['cascade_pairs']=v['cascade_pairs']
    node['cascade_ip']=v['cascade_ip']
    if v['warp']=='yes':node['warp_pairs']=v['warp_pairs']
    code=v.get('_detected_country','') if v['country_code']=='AUTO' else v['country_code']
    node['country_code']=code or 'ZZ'
    if v.get('cluster')=='prepared' and v['role']=='secondary':v['primary_name']='@plan'
    if v['role']=='secondary' and ident==v['primary_name']: raise ValueError('Имя новой ноды совпало с главной. Измените название новой ноды.')
    if v['dns']=='yes':node['dns_host']=v['dns_host']
    if v['standalone_ts']=='yes':node['torrserver_site']=v['torrserver_site']
    if v['telegram']=='yes':node.update(telegram_site=v['telegram_site'],telegram_address=v['telegram_address'])
    if v['website']=='site':
        if node['site']==node['address']: raise ValueError('Для отдельного сайта задайте разные имена Lampac и подключения')
        from cover_website import validate
        node['cover_website']=validate({'title':v['web_title'],'description':v['web_description'],'style':v['web_style'],
            'articles':[{'title':v['web_heading'],'text':v['web_text']}]})
    if v.get('cluster')=='prepared' and v.get('common_https')=='yes':
        node['subscription_address']=v['subscription_address']
        node['subscription_origin']=v['subscription_origin']
        if not any(v['subscription_origin'].endswith('.'+z) or v['subscription_origin']==z for z in node['own_zones']):
            raise ValueError('Домен исходных ссылок вне своих зон')
        if not node.get('cover_website') and v['lampac'] in ('open','closed'):node['subscription_lampac_redirect']=True
        if node.get('cover_website'):node['subscription_website']=dict(node['cover_website'])
    validate_node(node)
    closed=v['lampac']=='closed'
    args=['--role',v['role'],'--primary',ident if v['role']=='primary' else v['primary_name'],
        '--lampac',v['lampac'],'--lampac-modules',','.join(v['modules'].split()) if closed else '',
        '--torrserver',v.get('embedded_ts','no') if closed else 'no',
        '--dns',v['dns'],'--warp',v['warp'],'--telegram',v['telegram'],'--standalone-torrserver',v['standalone_ts'],
        '--guard-mode',v['guard'],'--management-ip',v['management_ip'],
        '--system-dns',v['system_dns'],'--xray-dns',v['xray_dns'],'--client-dns',v['client_dns'],
        '--dns-reserves',*v['reserves'].split(),'--xray-dns-providers',*v['providers'].split(),
        '--client-dns-providers',*v['client_providers'].split()]
    if v.get('cluster')=='prepared':
        args+=['--cluster-plan',v['cluster_plan']]
        if v.get('common_https')=='yes' and v.get('orbit_authority') not in ('manual','join'):args+=['--subscription-https-credentials',v['subscription_credentials']]
        delegated=v.get('common_https')=='yes' and v.get('orbit_authority') in ('manual','yes','join')
        if delegated:args.append({'manual':'--orbit-manual','join':'--orbit-join','yes':'--orbit-authority'}[v['orbit_authority']])
        voting=not delegated and v.get('common_https')=='yes' and v.get('dns_quorum')=='yes'
        if delegated and v.get('coordinator_auto')=='yes':args.append('--coordinator-auto')
        if voting or (v.get('common_https')!='yes' and v.get('failover')=='yes'):
            from subscription_dns_bootstrap import observer_plan
            c=observer_plan(Path(v['failover_plan']),node)
            if voting and not c.get('quorum'):raise ValueError('Требуется план голосования')
            args+=['--subscription-failover-plan',v['failover_plan']]
    return node,args


def summary(node,args):
    role=args[args.index('--role')+1]
    from node_identity import flag
    rows=[('Нода',flag(node.get('country_code',''))+' '+node['node']),('Страна',node.get('country_code','не определена')),('Владелец',node['owner']),('IPv4',node['ipv4']),
        ('Инфраструктура','Новая' if role=='primary' else 'Существующая · требуется подтверждение подключения'),
        ('Lampac / SNI',node['site']),('Подключение / подписка',node['address']),
        ('Корень адреса подключения','Обычный сайт' if node.get('cover_website') else 'Lampac')]
    for key,label in [('dns_host','DoH / DoT'),('torrserver_site','TorrServer'),('telegram_site','Сайт Telegram'),('telegram_address','Telegram')]:
        if node.get(key):rows.append((label,node[key]))
    for key,label in [('--dns','Свой DNS'),('--warp','WARP'),('--torrserver','Встроенный TS'),('--standalone-torrserver','Отдельный TS'),('--telegram','Telegram-прокси')]:
        rows.append((label,'Установить' if args[args.index(key)+1]=='yes' else 'Не устанавливать'))
    if node.get('routing_region')=='ru':
        enabled=args[args.index('--warp')+1]=='yes'
        rows.append(('YouTube · прямой вход РФ','WARP этой ноды · предпочтение региона RU' if enabled
                     else 'Закрыт до настройки WARP'))
    rows.append(('Обычные каскады',dict(CASCADE_PAIRS)[node.get('cascade_pairs','base')]+' · '+
                 dict(CASCADE_IP)[node.get('cascade_ip','available')]+' · при добавлении ноды с подтверждением'))
    if node.get('warp_pairs'):
        rows.append(('Каскады WARP · 1–7',{'pick':'Выбор в меню','base':'Базовые пары','all':'Все сочетания'}[node['warp_pairs']]+' · после подтверждения'))
    rows.append(('Проверка IP сервера','IPOnDemand · защита DNS' if node.get('server_routing')=='ondemand' else 'IPIfNonMatch'))
    rows += [('Xray',node['xray_version']),('После установки','Внешние проверки и новый вход SSH: до 60 минут после установки, в пределах общего срока 2 часа; иначе новые сервисы остановятся')]
    if '--subscription-failover-plan' in args:
        import json
        c=json.loads(Path(args[args.index('--subscription-failover-plan')+1]).read_text())
        if c.get('quorum'):
            count=len(c['endpoints'])
            rows.append(('Голоса за смену DNS',f'{count//2+1} из {count}'))
        rows.append(('Автовозврат DNS',c['hostname']+' · '+' → '.join(e['node'] for e in c['endpoints'])))
    elif '--cluster-plan' in args and not any(opt.startswith('--orbit-') for opt in args):rows.append(('Кластер','Подготовленный план; DNS-переключение отдельно'))
    if '--orbit-join' in args:rows.append(('Независимый DNS подписок','Подключение после подтверждения состава кластера'))
    if '--orbit-authority' in args:rows.append(('Независимый DNS подписок','Создать NS в Cloudflare после готовности всех участников'))
    if '--orbit-manual' in args:rows.append(('Независимый DNS подписок','Вручную без токена · записи в пункте 7 управления схемой'))
    if '--orbit-authority' in args or '--orbit-join' in args or '--orbit-manual' in args:
        rows.append(('При отказе источника','Последняя подтверждённая подписка, восстановление копий большинством'))
        rows.append(('Архив управления','Зашифрованные части на нодах. Запись пользователей остаётся на координаторе'))
    if node.get('subscription_address'):rows.append(('Общий HTTPS подписок',node['subscription_address']))
    return rows


def dns_summary(values):
    own=values.get('dns','yes')=='yes'
    current='Сейчас DNS ОС: '+values.get('_system_dns','не удалось прочитать')
    rows=[current]
    if own:
        primary='Яндекс (77.88.8.8)' if values.get('region')=='ru' else 'Cloudflare'
        rows += ['OxiDNS: основной источник — '+primary,
            'Резервы OxiDNS: '+('Cloudflare, ' if values.get('region')=='ru' else '')+'Google, Quad9, AdGuard, Control D, DNS.SB.',
            'Резервы включаются по задержке/ошибке; это не отправка каждого запроса всем сразу.']
    for key,label in [('system_dns','ОС'),('xray_dns','Xray'),('client_dns','VPN-клиент')]:
        mode=values.get(key,'own' if own else 'keep' if key=='system_dns' else 'public')
        target={'keep':'сохранить текущий DNS','own':'наш OxiDNS → основной источник и его резервы','public':'публичные DNS'}[mode]
        rows.append(label+': '+target)
        if mode!='keep':
            reserve=values.get('reserves','1.1.1.1 8.8.8.8') if key=='system_dns' else values.get('providers' if key=='xray_dns' else 'client_providers','cloudflare google')
            rows.append('Аварийный резерв '+label+': '+reserve)
    return '\n'.join(rows)
