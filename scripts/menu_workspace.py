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


def service_lines(raw,details):
 names={'dkbox-xray':'Xray','dkbox2-dns':'DNS','lampac':'Lampac','nginx':'Nginx',
        'dkbox2-subscription':'Подписки','dkbox-guard-collect':'Сбор событий Guard',
        'dkbox-guard-firewall':'Сетевые правила Guard','dkbox2-mtproto':'Telegram',
        'dkbox-guard-collect.timer':'Guard · сбор по расписанию',
        'dkbox-guard-audit.timer':'Guard · проверка защиты',
        'dkbox-guard-update.timer':'Guard · обновление списков',
        'dkbox2-guard-dns-observer.timer':'Guard · наблюдение за DNS',
        'dkbox2-media-guard':'Защита Lampac и TorrServer','fail2ban':'Fail2ban',
        'dkbox-guard-enforce':'Прежняя служба Guard',
        'dkbox2-torrserver':'TorrServer','dkbox2-torrserver-guard':'Защита TorrServer'}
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
