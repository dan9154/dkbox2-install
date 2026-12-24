"""State-first operator workspaces. Read-only data, bounded summaries, no secrets."""
import datetime
import json
import re
import subprocess
import os
import shutil
from pathlib import Path
import operator_console as console

# A task menu opens a small related group; existing backend action IDs are preserved.
GROUPS = {
 'central_menu': [('Подключения и защита', '1 2 3 4 5 16'), ('Сервисы', '6 8 9 17'), ('Обслуживание ноды', '10 11 12 13 14 15')],
 'xray_settings_menu': [('Подключения и маршруты', '1 5 6 7 10'), ('Проверка и журнал', '2 3 4'), ('Ядро и DNS', '8 9')],
 'dns_settings_menu': [('Источники, кеш и фильтры', '1 2 3'), ('Устройства, списки и проверка', '4 5 6')],
 'native_guard_maintenance_menu': [('Состояние и диагностика', '1 2 6 9 10 15'), ('Блокировки и исключения', '3 5 12 13'), ('Правила и защита', '4 7 8 14 16'), ('Источники списков', '11 17')],
 'native_lampac_maintenance_menu': [('Модули и TorrServer', '1 2 6 7'), ('Режим доступа и коды', '3 4 5 9'), ('Перезапуск службы', '8')],
 'system_menu': [('Ресурсы и сеть', '1 2 3 13'), ('Службы, HTTPS и журналы', '4 5 6 7'), ('Управление и обслуживание', '8 9 10 11 12')],
 'maintenance_menu': [('Перечитать или перезапустить службу', '1 2 3 4'), ('Геобазы', '5 6'), ('Диагностика, история и восстановление', '7 8 9 10')],
 'mtproto_menu': [('Учётные записи', '1 2 3 4 5 8'), ('Подключение и проверка', '7 9'), ('Восстановление', '6')],
 'standalone_ts_menu': [('Состояние и воспроизведение', '1 2 7'), ('Личные доступы', '3 4 6'), ('История и восстановление', '5')],
}

SOURCES = {
 'main': [('services', None)], 'central_menu': [('services', None)],
 'lampac_menu': [('lampac-access-status', None), ('embedded-ts-status', None)],
 'lampac_accounts_menu': [('lampac-accounts', None)],
 'standalone_ts_menu': [('standalone-ts-status', None)],
 'mtproto_menu': [('mtproto-status', None)], 'mtproto_ingress_menu': [('mtproto-ingress-status', None)],
 'guard_menu': [('guard-overview', None)], 'guard_policy_menu': [('guard-modules', None)],
 'guard_rules_menu': [('guard-rules', None)], 'guard_sources_menu': [('guard-sources', None)],
 'backup_menu': [('backup-list', None)], 'xray_settings_menu': [('xray-settings', None)],
 'connections_menu': [('connections-list', None)], 'core_menu': [('core-status', None)],
 'xray_dns_menu': [('xray-dns-status', None)], 'system_dns_menu': [('system-dns-status', None)],
 'dns_settings_menu': [('dns-settings', None)], 'dns_menu': [('dns-settings', None)],
 'dns_rules_menu': [('dns-list', None)], 'doh_devices_menu': [('doh-devices', None)],
 'routing_menu': [('routing-list', {'search': ''})],
 'maintenance_menu': [('services', None), ('maintenance-status', None)],
 'system_menu': [('services', None)],
 'subscriber_dns_menu': [('subscriber-dns-status', None)], 'client_dns_menu': [('client-dns-status', None)],
}

# Hints are presentation only. The keys are handler IDs, before local renumbering.
# On the home screen roles can change the order, so identify the actual section.
HOME_GUIDE = {
 'Мои доступы': ('Доступ', 'Ваши ссылки, коды и пароли', 'владелец свой ключ пароль лампак vpn'),
 'Пользователи и подписки': ('Доступ', 'Выдать доступ или настроить лимиты', 'лимит устройства трафик места пин pin ip hwid пользователь создать подписка ссылка'),
 'Подключения VLESS': ('Подключения', 'Прямой профиль или каскад на этой ноде', 'прямые прямой профиль резерв xray транспорт диагностика'),
 'Каскады': ('Подключения', 'Создать цепочку или изменить готовую', 'цепочка создать маршрут резерв тест ступени'),
 'Маршруты и обход VPN': ('Подключения', 'Куда идёт трафик сайта или приложения', 'правила сайт домен поиск путь обход приложение директ категории'),
 'WARP': ('Подключения', 'Выходы Cloudflare, регион и резервы YouTube', 'cloudflare youtube ютуб регион ipv4 ipv6 авто резерв'),
 'DNS': ('Подключения', 'DNS подписки, сервера и отдельных устройств', 'doh dot oxidns фильтры телефон роутер'),
 'Защита · Guard': ('Управление', 'Блокировки, причины и защита SSH', 'бан блокировки блокировка защита firewall атаки события исключения ssh ссш порт'),
 'Сервисы и установка': ('Управление', 'Lampac, TorrServer и установка сервисов', 'lampac torrserver telegram mtproto телеграм установить'),
 'Ноды и управление': ('Управление', 'Серверы, задания и управление подписками', 'нода координатор копии задания очередь кластер'),
 'Сервер и обновления': ('Управление', 'Диагностика, копии и обновления этой ноды', 'резервная копия восстановление логи журналы журнал нагрузка cpu память диск обновить'),
}

GUIDE = {
 'jobs_menu': {
  '1': ('Очередь', 'Загрузить последние задания и их состояние', 'обновить'),
  '2': ('Очередь', 'Уточнить результат без повторного запуска', 'нет ответа'),
  '3': ('Отмена', 'Отменить задание, пока оно не началось', 'ожидает'),
  '4': ('Результаты', 'Выбрать команду и прочитать ответ ноды', 'история'),
  '5': ('Результаты', 'Отзыв возможен только до старта на ноде', 'ошибка'),
 },
 'bypass_menu': {
  '1': ('Список', 'Найти приложение в действующем списке', 'android пакет'),
  '2': ('Список', 'По названию, ссылке магазина или ID пакета', 'обход добавить'),
  '3': ('Список', 'Убрать приложение из списка обхода', 'удалить'),
  '4': ('Изменения', 'Убрать свои изменения в этом списке', 'вернуть'),
  '5': ('Изменения', 'Вернуть предыдущую версию списка', 'откат'),
  '6': ('Область действия', 'Когда обновить подписку и что изменится', 'помощь'),
  '7': ('Область действия', 'Исключения одного пользователя', 'личный'),
 },
 'backup_menu': {
  '1': ('Архивы', 'Какие копии есть на выбранной ноде', 'архив'),
  '2': ('Архивы', 'Создать архив и проверить его целостность', 'сохранить'),
  '3': ('Архивы', 'Проверить копию без восстановления', 'целостность'),
  '4': ('Восстановление', 'Вернуть только настройки DNS из архива', 'откат'),
 },
 'core_menu': {
  '1': ('Версии', 'Что запущено и что готово к установке', 'версия'),
  '2': ('Версии', 'Только подготовка. Версия пока не меняется.', 'загрузить'),
  '3': ('Установка', 'Переход на выбранную версию Xray', 'обновить'),
  '4': ('Проверка с устройства', 'Оставить версию после проверки подключения', 'закрепить'),
  '5': ('Проверка с устройства', 'Отменить неподтверждённое обновление', 'откат'),
 },
 'client_dns_menu': {
  '1': ('Подписка', 'Проверить режим и наличие ключей на нодах', 'статус'),
  '2': ('Подписка', 'Выбрать источники DNS для VPN-клиента', 'серверы'),
  '3': ('Подписка', 'Вернуться к исходному режиму подписки', 'сброс'),
  '4': ('После проверки', 'Сохранить после проверки на телефоне', 'принять'),
  '5': ('После проверки', 'Вернуть настройки до изменения', 'отмена'),
  '6': ('Личный доступ', 'Выдать или отозвать личный ключ DoH', 'пользователь'),
 },
 'system_dns_menu': {
  '1': ('Проверка', 'Какие DNS использует сама нода', 'linux'),
  '2': ('Источники', 'Свой DNS в приоритете, два IP в резерве', 'резерв'),
  '3': ('Источники', 'Два внешних IP для программ ноды', 'публичные'),
 },
 'xray_dns_menu': {
  '1': ('Проверка', 'Как Xray находит адреса для маршрутов', 'правила'),
  '2': ('Источники', 'Свой DNS и запасные серверы. Перезапуск Xray.', 'резерв'),
  '3': ('Источники', 'Только внешние DoH. Перезапуск Xray.', 'публичные'),
 },
 'doh_devices_menu': {
  '1': ('Личный DoH', 'Кому выдан доступ на этой ноде', 'список'),
  '2': ('Личный DoH', 'Создать доступ для телефона или роутера', 'добавить'),
  '3': ('Личный DoH', 'Старый адрес DoH перестанет работать', 'перевыпуск'),
  '4': ('Личный DoH', 'Закрыть доступ по выбранному ключу', 'удалить'),
  '5': ('Личный DoH', 'Показать адрес с секретным ключом', 'ссылка'),
  '6': ('Публичный DoT', 'Имя для частного DNS в Android', 'андроид'),
 },
 'standalone_ts_menu': {
  '1': ('TorrServer', 'Состояние отдельной службы и её доступы', 'статус'),
  '2': ('TorrServer', 'Сколько памяти отдать под кеш', 'память'),
  '3': ('Доступы', 'Выдать логин для отдельного TorrServer', 'пользователь'),
  '4': ('Доступы', 'Отозвать выбранный доступ', 'запрет'),
  '5': ('Доступы', 'Прошлые изменения и возврат настроек', 'откат'),
  '6': ('Доступы', 'Секретные данные выбранной учётной записи', 'пароль'),
  '7': ('Торренты', 'Выбрать загрузку для просмотра или остановки', 'раздача'),
 },
 'mtproto_menu': {
  '1': ('Telegram', 'Работает ли служба и кто ей пользуется', 'диагностика'),
  '2': ('Учётные записи', 'Создать запись. Включение отдельно.', 'создать'),
  '3': ('Учётные записи', 'Разрешить доступ выбранной записи', 'активировать'),
  '4': ('Учётные записи', 'Временно закрыть доступ без удаления', 'пауза'),
  '5': ('Учётные записи', 'Удаление доступно после отключения', 'удалить'),
  '6': ('Обслуживание', 'Операции и возврат прошлой конфигурации', 'откат'),
  '7': ('Обслуживание', 'Проверка и настройка входа через порт 443', 'порт'),
  '8': ('Подключение', 'Показать секретную ссылку для Telegram', 'доступ'),
  '9': ('Подключение', 'Проверить доступность Telegram с этой ноды', 'проверка'),
 },
 'system_hub': {
  '1': ('Проверки', 'Нагрузка, диски, сеть, журналы и HTTPS', 'логи cpu память'),
  '2': ('Проверки', 'Запросить диагностику этой ноды', 'здоровье'),
  '3': ('Обслуживание', 'Перезапуски, геобазы и восстановление', 'nginx xray dns'),
  '4': ('Обслуживание', 'Что запускалось и чем закончилось', 'лог журнал'),
  '5': ('Копии и обновления', 'Создать архив или восстановить DNS', 'бэкап откат'),
  '6': ('Копии и обновления', 'Проверить и обновить DKBOX на этой ноде', 'релиз'),
  '7': ('Копии и обновления', 'Выбрать и проверить версию Xray', 'ядро'),
 },
 'connections_menu': {
  '1': ('Подключения', 'Что доступно для создания на этой ноде', 'каталог'),
  '2': ('Подключения', 'Новая пара из готового входа и выхода', 'профиль'),
  '3': ('Подключения', 'Выбрать свободный профиль этого мастера', 'удаление'),
  '4': ('После проверки', 'Оставить проверенный на устройстве профиль', 'принять'),
  '5': ('После проверки', 'Вернуться к предыдущему состоянию', 'отмена'),
  '6': ('Все ноды', 'Выбрать вход и следующие ноды цепочки', 'резерв мастер'),
 },
 'dns_home_menu': {
  '1': ('Проверка', 'Проверить OxiDNS, DoH, DoT и DNS системы', 'ошибка диагностика'),
  '2': ('На сервере', 'Откуда OxiDNS получает ответы и что фильтрует', 'реклама списки кеш'),
  '3': ('На сервере', 'DNS для программ самой ноды', 'система linux'),
  '4': ('На сервере', 'Как Xray находит IP для серверных правил', 'vpn маршруты'),
  '5': ('На устройствах', 'Общий DNS подписок и личные настройки', 'телефон клиент'),
  '6': ('На устройствах', 'Отдельный доступ для роутера или телефона', 'телефон роутер ключ'),
 },
 'routing_menu': {
  '19': ('Правила', 'Выберите сервер, на котором менять правила.', 'сервер'),
  '15': ('Правила', 'Что направить, для кого и через какой выход', 'добавить сайт домен категория ip'),
  '16': ('Правила', 'Изменить или удалить своё правило', 'список изменить удалить'),
  '11': ('Правила', 'Что идёт через VPN и что обходит его на устройстве', 'телефон клиент напрямую директ'),
  '10': ('Путь трафика', 'Проверить правила конкретного подключения', 'диагностика домен'),
  '17': ('Путь трафика', 'Найти адреса сервиса или собрать свою категорию', 'поиск geosite geoip'),
  '18': ('Путь трафика', 'Где обрабатывать YouTube в цепочке нод', 'youtube'),
  '8': ('Путь трафика', 'Выбранные приложения выходят в сеть с телефона.', 'android пакет приложение'),
  '1': ('Путь трафика', 'Первое подходящее правило определяет маршрут.', 'приоритет'),
 },
 'cascades_home': {
  '1': ('Создать', 'Выберите вход, следующие ноды и транспорты.', 'новый вручную'),
  '2': ('Мои каскады', 'Изменить настройки или назначить пользователей', 'назначить пользователи'),
  '3': ('Мои каскады', 'Завершить изменение, найти историю или удалить', 'история удалить откат'),
  '4': ('Мои каскады', 'Как идут YouTube и остальной интернет', 'youtube схема резерв'),
  '5': ('Автоматически', 'Подобрать недостающие варианты для ноды', 'шаблоны авто'),
  '6': ('Автоматически', 'Выбрать схему WARP и транспорты', 'шаблоны тест авто'),
 },
 'warp_home': {
  '1': ('Подключения', 'Выбрать, какой трафик направить через WARP', 'включить профиль'),
  '2': ('Подключения', 'Проверить адрес, который видят сайты', 'проверка диагностика'),
  '3': ('Подключения', 'Где уже включён WARP и как его выключить', 'отключить профиль'),
  '4': ('Нода', 'Режим по умолчанию для этой ноды', 'авто'),
  '5': ('Нода', 'Что менялось в соединении с Cloudflare', 'журнал'),
  '6': ('Нода', 'Параметры подключения к Cloudflare', 'туннель'),
  '7': ('Нода', 'Проверка и подготовка отдельных выходов', 'слоты'),
  '8': ('Нода', 'Как WARP получает адреса сайтов', 'источники'),
  '9': ('Нода', 'Проверить, чего не хватает для установки', 'установка'),
  '10': ('Регион и резервы', 'Предпочтение для будущих назначений', 'youtube страна'),
  '11': ('Регион и резервы', 'Проверки YouTube и причины смены выхода', 'youtube история журнал'),
  '12': ('Регион и резервы', 'Техническая информация о соединении', 'состояние'),
  '13': ('Регион и резервы', 'Порядок выходов для выбранного подключения', 'youtube ютуб приоритет резервы ютуба'),
  '14': ('Регион и резервы', 'Когда использовать имя сайта вместо IP', 'youtube ютуб оптимизация ipv4 ipv6 auto'),
 },
 'user_card': {
  '1': ('Доступ', 'Показать данные доступа этого пользователя', 'пароль ключ'),
  '2': ('Доступ', 'Что уже есть в подписке', 'список'),
  '3': ('Доступ', 'Выбрать профили для подписки', 'назначить каскад'),
  '4': ('Доступ', 'Изменить доступ только к VPN', 'пауза'),
  '5': ('Доступ', 'Новое имя для отображения в меню', 'переименовать'),
  '6': ('Доступ', 'Ключи импортированных профилей сохранятся.', 'перевыпуск'),
  '7': ('Доступ', 'Удаление учётной записи', 'удалить'),
  '8': ('Настройки', 'DNS только этого пользователя', 'личный'),
  '9': ('Настройки', 'Услуги и сроки действия', 'срок доступ'),
  '10': ('Настройки', 'Управление всеми услугами пользователя', 'заморозка'),
  '11': ('Настройки', 'Ссылка для браузера и импорта в приложение', 'общая ссылка'),
  '12': ('Настройки', 'Какие приложения выходят в сеть с устройства', 'android'),
  '13': ('Настройки', 'Места, одновременные IP и расход трафика', 'лимит ip hwid места гигабайты'),
  '14': ('Безопасность', 'Старые ключи отключатся на всех устройствах.', 'перевыпуск'),
  '15': ('Безопасность', 'ПИН для самостоятельной замены ссылки и ключей', 'pin'),
 },
}


# Only visual boundaries. Keep the existing order and skip missing actions.
BANDS={
 'system_menu':{'1':'Ресурсы','4':'Службы и HTTPS','8':'Сеть и обслуживание'},
 'maintenance_menu':{'1':'Службы','5':'Геобазы','7':'Диагностика и восстановление'},
 'connections_menu':{'1':'Подключения','4':'Незавершённые изменения','6':'Между нодами'},
 'client_dns_menu':{'1':'DNS подписки','4':'После проверки','6':'Персональный доступ'},
 'xray_settings_menu':{'1':'Проверки и журнал','5':'Маршруты','8':'Ядро и подключения'},
 'system_hub':{'1':'Проверки и обслуживание','5':'Копии и обновления'},
}


def record_guides(visible, *, guard):
 tips={
  'overview':('События','Сводка работы защиты на этой ноде','состояние'),
  'groups':('События','Какие угрозы заметил Guard','атаки'),
  'blocked':('События','Посмотреть блокировки по адресу','бан ip'),
  'history':('События','Из-за чего сработало правило','история журнал'),
  'offenders':('Защита','Какие адреса замечены на этой ноде','нарушения'),
  'sources':('Защита','Откуда берутся внешние списки адресов','источники'),
  'settings':('Защита','Режим защиты и настройки SSH','порт ssh'),
  'rules':('Защита','Условия и длительность блокировки','порог бан'),
  'diagnostics':('Проверки','Состояние компонентов защиты','тест'),
  'live':('Проверки','Показать сводку с обновлением','мониторинг'),
  'refresh':('Проверки','Запросить свежие данные','обновить'),
  'period':('Проверки','За какой срок показывать события','время'),
  'nodes':('Проверки','Открыть Guard на другом сервере','сервер'),
  'media_auth':('Проверки','Защита от подбора пароля к сервисам','пароль перебор'),
 } if guard else {
  '__create__':('Действия','Выдать доступ новому пользователю','добавить'),
  '__check__':('Действия','Проверить обновление подписок','проверка'),
  '__recover__':('Действия','Проверить незавершённые изменения','восстановить'),
 }
 default=('Пользователи','Подключения, услуги и настройки пользователя','')
 return {str(i):tips.get(key,default) for i,(key,_) in enumerate(visible,1)
         if not guard or key in tips}


def guides(section, displayed, numbered):
 result={}
 group=''
 for kind,key,label in displayed:
  if kind=='heading':
   group=label.capitalize()
   continue
  group=BANDS.get(section,{}).get(numbered.get(key,key),group)
  if section=='main':
   guide=HOME_GUIDE.get(re.sub(r'^[^\w]+','',label))
  else:
   guide=GUIDE.get(section,{}).get(numbered.get(key,key))
  if guide or group:result[key]=guide or (group,'','')
 return result


def value(v):
 return console.scalar(v)

def short_list(items, limit=4):
 rows=list(items)
 return rows[:limit] + ([f'… ещё {len(rows)-limit}; полный состав — в подробностях'] if len(rows)>limit else [])

def summary(action,d):
 if action=='services':
  # systemctl show is deliberately a plain-text read-only response.
  if isinstance(d,str):
   blocks=re.split(r'\n\s*\n',d.strip());rows=[]
   for b in blocks:
    fields=dict(line.split('=',1) for line in b.splitlines() if '=' in line)
    if fields.get('Id'):rows.append(fields['Id'].removesuffix('.service')+': '+value(fields.get('ActiveState','неизвестно')))
   return short_list(rows,5) or ['Службы: подробности доступны в диагностике']
 if action=='lampac-access-status':
  return [('Lampac: работает' if d['service'] else 'Lampac: не работает'), 'Доступ: '+('по кодам' if d['enabled'] else 'открытая маскировка')+' · кодов '+str(d['users']), 'Модули: '+(', '.join(console.LABELS.get(k,k) for k,v in d['modules'].items() if v) or 'выключены')]
 if action=='embedded-ts-status':return ['Встроенный TorrServer: '+('включён' if d['enabled'] else 'выключен')+(' · кеш '+str(d['cache_mb'])+' МБ' if d['cache_mb'] is not None else '')]
 if action=='lampac-accounts':return ['Доступ: '+('закрыт' if d['closed'] else 'открыт')+' · записей '+str(len(d['lampac_accounts']))]+short_list(r['label']+' · '+('действует' if r['active'] else 'не действует')+' · до '+r['expires'][:10] for r in d['lampac_accounts'])
 if action=='routing-list':return ['Правил: '+str(len(d))+' · своих: '+str(sum(bool(r['custom']) for r in d))]+short_list((', '.join(r['domain'][:2]) or ', '.join(r['ip'][:2]) or r['id'] or 'Служебное правило')+' → '+str(r['destination']) for r in d[:3])
 if action=='dns-list':return ['Доменных исключений: '+str(len(d['exceptions']))]+short_list(d['exceptions'])
 if action=='doh-devices':return ['Отдельных устройств: '+str(sum(r['independent_device'] for r in d['identities']))+' · защищённых ключей: '+str(sum(r['protected'] for r in d['identities']))]+short_list(r['id'] for r in d['identities'] if r['independent_device'])
 if action=='xray-settings':
  transports=list(dict.fromkeys(r['transport']+'/'+r['security'] for r in d['inbounds']))
  return [f"Входов: {len(d['inbounds'])} · выходов: {len(d['outbounds'])}", 'Транспорты: '+', '.join(transports), f"AUTO-групп: {len(d['balancers'])} · правил: {d['routing_rules']}", 'Журнал: '+value(d['log_level'])]
 if action=='dns-settings':
  c=d['cache']
  reserve=lambda protocol: ', '.join(dict.fromkeys(r['tag'].removeprefix('dot_reserve_').removeprefix('plain_reserve_') for r in d['sources'] if r['protocol']==protocol)) or 'не задан'
  return ['DoH: '+' → '.join(d['doh_order']), 'Резерв DoT: '+reserve('tls'),'Резерв DNS/53: '+reserve('udp'),f"Кеш: {c['size']} записей · TTL до {c['max_positive_ttl']} с",'Отрицательные ответы: '+value(c['cache_negative'])+' · '+str(c['max_negative_ttl'])+' с','Реклама: '+('блокируется' if d.get('ads_filter') else 'без фильтра' if d.get('ads_filter') is False else 'нужна проверка')+' · RU-DNS: '+value(d.get('ru_selection')),'Журнал: '+value(d['log']['level'])]
 if action=='xray-dns-status':
  mode='по умолчанию' if d.get('fallback_disabled') is None else 'отключено' if d['fallback_disabled'] else 'включено'
  return short_list(r['endpoint'] for r in d['sources'])+['Резервирование: '+mode+' · параллельно: '+value(d['parallel'])]
 if action=='system-dns-status':return ['Режим: '+('свой DNS первым' if d['own_first'] else 'внешние DNS'),'Адреса: '+' → '.join(d['nameservers']),'Управляется DKBOX: '+value(d['managed'])]
 if action=='guard-overview':
  g=d['guard_firewall'];return ['Firewall: '+('работает' if g['active'] else 'не работает'),'Автоблокировки: '+value(g['automatic_bans'])+' · автозапуск: '+value(g['persistent']), 'Блокировок: '+str(d['blocks']['total'])+' · исключений: '+str(g['trusted']), 'Сводка Guard: '+datetime.datetime.fromisoformat(d['generated_at']).astimezone().strftime('%d.%m %H:%M:%S')]
 if action=='guard-modules':return ['Профиль: '+d['profile']+' · режим: '+value(d['mode'])]+short_list(m['title']+': '+value(m['effective_mode']) for m in d['modules'])
 if action=='guard-rules':return ['Режим: '+value(d['global_mode'])+' · правил '+str(len(d['rules']))]+short_list(r.get('name',r['id'])+': '+value(r['mode']) for r in d['rules'])
 if action=='guard-sources':return short_list(r['id']+': '+('включён' if r['enabled'] else 'выключен')+' · '+str(r['entries'])+' записей' for r in d['sources']) or ['Источников пока нет']
 if action=='core-status':return ['Установлено: '+d['current_version']]+short_list(r['version']+' · '+value(r['state']) for r in d['stages'])
 if action=='backup-list':return ['Копий: '+str(len(d))]+short_list(r['id']+' · '+str(round(r['bytes']/1048576,1))+' МБ' for r in d)
 if action=='connections-list':return [f"Входных транспортов: {len(d['sources'])} · направлений: {len(d['destinations'])}",f"Создано мастером: {len(d['managed'])} · ждут подтверждения: {len(d['pending'])}", 'Публикация: '+('доступна' if d['publication_supported'] else 'нужен перенос подписки')]+short_list((r['label'] for r in d['destinations']),2)
 if action=='client-dns-status':return ['Общая политика: '+('настроена' if d['default'] else 'из базовой подписки'), 'Личных политик: '+str(len(d['overrides']))+' · ожидают проверки: '+str(len(d['pending']))]
 if action=='subscriber-dns-status':return ['Личных операций: '+str(len(d['subscriber_dns']))+' · прежних ключей: '+str(len(d['legacy_keys']))]+short_list(r['user']+': '+value(r['state'])+' · '+', '.join(r['nodes']) for r in d['subscriber_dns'])
 if action in ('mtproto-status','standalone-ts-status'):
  if not d.get('installed',True):return ['Служба не установлена. Создавать доступы пока нельзя.']
  return ['Учётных записей: '+str(len(d.get('accounts',[])))]+short_list(r['id'] for r in d.get('accounts',[]))
 if action in ('mtproto-ingress-status','maintenance-status'):
  return ['Операций: '+str(len(d['operations']))]+short_list(r.get('kind',r.get('operation',''))+' · '+value(r['state']) for r in d['operations'])
 # Bounded human-readable fallback for uncommon read-only inventories.
 lines=[]
 def walk(v,prefix='',depth=0):
  if len(lines)>=6 or depth>2:return
  if isinstance(v,dict):
   for k,x in v.items():
    if k in console.HIDDEN or any(s in k.lower() for s in ('secret','token','password','uuid','key','path')):continue
    walk(x,console.label(k),depth+1)
  elif isinstance(v,list):
   lines.append(prefix+': '+str(len(v))+' записей')
   for x in v[:2]:walk(x,prefix,depth+1)
  else:lines.append(prefix+': '+value(v))
 walk(d)
 return lines[:6] or ['Записей пока нет']


SERVICE_NAMES={'dkbox-xray':'Xray','dkbox2-dns':'DNS','lampac':'Lampac','nginx':'Nginx',
        'dkbox2-subscription':'Подписки','dkbox-guard-collect':'Сбор событий Guard',
        'dkbox-guard-firewall':'Сетевые правила Guard','dkbox2-mtproto':'Telegram',
        'dkbox-guard-collect.timer':'Guard · сбор по расписанию',
        'dkbox-guard-audit.timer':'Guard · проверка защиты',
        'dkbox-guard-update.timer':'Guard · обновление списков',
        'dkbox2-guard-dns-observer.timer':'Guard · наблюдение за DNS',
        'dkbox2-media-guard':'Защита Lampac и TorrServer','fail2ban':'Fail2ban',
        'dkbox-guard-enforce':'Прежняя служба Guard',
        'dkbox2-torrserver':'TorrServer','dkbox2-torrserver-guard':'Защита TorrServer'}


def backup_name(name):
 match=re.fullmatch(r'(\d{8}T\d{6}Z)(.*)',name)
 if not match:return name
 try:created=datetime.datetime.strptime(match[1],'%Y%m%dT%H%M%SZ')
 except ValueError:return name
 return created.strftime('%d.%m.%Y · %H:%M:%S UTC')+match[2]


def service_lines(raw,details):
 names=SERVICE_NAMES
 rows=[]
 for block in re.split(r'\n\s*\n|\n(?=Id=)',raw.strip()):
  fields=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
  if not fields.get('Id'):continue
  key=fields['Id'].removesuffix('.service')
  state=fields.get('ActiveState')
  if key=='dkbox-guard-enforce' and fields.get('LoadState')=='not-found':
   rows.append(('⚠ Старая версия проверки','Откройте Guard на самой ноде'))
   continue
  if fields.get('LoadState')=='not-found':label='⚪ Нет службы'
  elif key=='dkbox-guard-collect' and fields.get('ExecMainStatus','0')!='0':label='❌ Ошибка сбора'
  elif state=='active':label='✅ Работает'
  elif state=='failed':label='❌ Ошибка'
  elif state=='inactive' and key=='dkbox-guard-collect':label='⏱ Сейчас не выполняется'
  elif state=='inactive':label='⚠ Остановлена'
  elif state=='activating':label='⏳ Запускается'
  else:label='⚠ Состояние неизвестно'
  rows.append((label,names.get(key,key)))
 if not rows:return ['⚠ Не удалось прочитать список служб.']
 alerts=[name for label,name in rows if label.startswith(('❌','⚠'))]
 total=sum(not label.startswith(('⚪','⏱')) for label,_ in rows)
 active=sum(label.startswith('✅') for label,_ in rows)
 icon='🔴' if any(label.startswith('❌') for label,_ in rows) else '⚠' if alerts or active!=total else '🟢'
 result=[f'{icon} Службы · работают {active} из {total}' if total else '⚪ Нет постоянных служб в списке']
 if alerts:result.append('Проверьте · '+', '.join(alerts))
 if details:
  result.extend(label+' · '+name for label,name in rows)
  if any(label.startswith('⚪') for label,_ in rows):
   result.append('Серым отмечены службы, которых нет в systemd этой ноды.')
 return result


def overview(section,node,rpc,output,details=False):
 sources=SOURCES.get(section,[])
 if not sources:return
 if section=='system_menu' and node is None:
  try:
   memory=dict(line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines())
   total=int(memory['MemTotal'].split()[0]);available=int(memory['MemAvailable'].split()[0])
   disk=shutil.disk_usage('/')
   output('Нагрузка CPU за 1 мин: '+str(round(os.getloadavg()[0],2)))
   output('ОЗУ: '+str(round((total-available)/1048576,2))+' / '+str(round(total/1048576,2))+' ГБ')
   output('Диск /: '+str(round(disk.used/1073741824,1))+' / '+str(round(disk.total/1073741824,1))+' ГБ')
  except (OSError,ValueError,KeyError,AttributeError):output('⚠ Ресурсы ОС: не удалось прочитать текущее состояние')
 for action,params in sources:
  try:
   result=rpc(action,params,node=node,display=False)
   if not result or not result.get('ok'):raise ValueError('unavailable')
   raw=result.get('output','')
   try:data=json.loads(raw)
   except (ValueError,TypeError):data=raw
   if action=='services' and isinstance(data,str) and (details or section=='main'):
    for row in service_lines(data,details):output(row)
    if not details:return
    continue
   rows=summary(action,data)
   for row in rows:output(row)
  except (OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError) as error:
   output('⚠ '+console.ACTION_NAMES.get(action,'Раздел')+': состояние не получено; R — повторить')
 if details:output('Время проверки · '+datetime.datetime.now(datetime.timezone.utc).strftime('%H:%M:%S UTC'))
 else:output('Состояние запрошено: '+datetime.datetime.now().strftime('%H:%M:%S'))
 output('')


def options(lines):
 result=[]
 for line in lines:
  for part in re.split(r'\s+·\s+(?=[0-9A-Z]\.)',line):
   m=re.match(r'^\s*([0-9A-Z]+)\.\s*(.+)$',part)
   if m and m[1] not in ('0','M'):result.append((m[1],m[2]))
 return result
