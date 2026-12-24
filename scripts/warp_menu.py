"""Compact WARP card; drafts never pretend to be applied settings."""
MODES={'ipv4-only':'IPv4','ipv6-only':'IPv6','auto':'AUTO — переключение при отказе','prefer-ipv4':'AUTO, сначала IPv4 (прежний режим)','prefer-ipv6':'AUTO, сначала IPv6 (прежний режим)'}
# User-facing routing choices; transport parameters belong in advanced settings.
TRAFFIC={'off':'Отключить WARP — вернуть обычный маршрут',
         'youtube':'Только YouTube через WARP',
         'all':'Весь разрешённый трафик через WARP'}

def region_label(value,default=None):
 if value=='auto':return 'по схеме · '+default if default else 'авто, без предпочтения'
 return value[-2:]+' · '+('YouTube' if value.startswith('youtube-') else 'весь WARP')

def region_choice(ui,mode,current='auto',default=None,suggest='auto'):
 ui.print('Сравниваем IPv4, IPv6 и доступные дополнительные выходы для YouTube. Если нужной страны нет, используется исправный выход. Геолокация других сайтов может отличаться.')
 ui.print('Сейчас: '+region_label(current,default))
 options=[{'id':'auto','label':'Вернуть настройки схемы'+(' · '+default if default else '')},
          {'id':'RU','label':'🇷🇺 Россия'},{'id':'DE','label':'🇩🇪 Германия'},{'id':'other','label':'Другая страна по коду'}]
 if suggest!='auto':options.insert(0,{'id':'inherit','label':'Настройка ноды · '+region_label(suggest)})
 code=ui.select_items('Предпочтительный регион YouTube',options)
 if code=='inherit':return suggest
 if not code or code=='auto':return code
 if code=='other':
  import re
  code=ui.prompt('Код страны, например FI или PL (0 — назад): ').strip().upper()
  if not re.fullmatch('[A-Z]{2}',code):
   if code!='0':ui.print('Нужны две латинские буквы.')
   return None
 scope='youtube'
 if mode=='all':
  scope=ui.select_items('Какой трафик пойдёт через выбранный выход?',[{'id':'youtube','label':'Только YouTube'},{'id':'all','label':'Весь разрешённый трафик WARP этого профиля'}])
 return scope+'-'+code if scope else None

def check(ui,node):
 result=ui.read_payload('warp-health',node=node)
 if result:
  ui.title('🩺 Проверка WARP сейчас')
  if result.get('warp_ok'):
   ui.print('✅ Выход через Cloudflare подтверждён.')
   ui.print('Ваш выходной IP через WARP: '+str(result['ip']))
   ui.print('Этот IP видят сайты для трафика, направленного через WARP.')
  else:ui.print('⚠ Выход через WARP не подтверждён.')
  for row in result.get('probes',[]):
   ui.print(('✅ ' if row['ok'] else '⚠ ')+row['name']+' · '+(str(row['seconds'])+' с' if row['seconds'] is not None else 'нет ответа'))
   if row.get('error'):ui.print('  '+row['error'])
  if result.get('reason'):ui.print(result['reason'])
  ui.print('Проверяется выход этой ноды, а не выбранный VPN на телефоне.')
 ui.prompt('Enter — назад: ')

def history(ui,node):
 result=ui.read_payload('warp-history',node=node)
 if result is not None:
  ui.title('📋 Изменения соединения с Cloudflare')
  ui.print('Назначения подключениям записываются в общую историю операций ноды.')
  labels={'applied':'✅ Применено и проверено','restored':'↩ Откат подтверждён','restore_unverified':'⚠ Возврат настроек требует проверки','unknown':'⚠ Нет подтверждённого результата'}
  if not result['operations']:ui.print('Параметры соединения с Cloudflare ещё не изменялись через это меню.')
  for row in result['operations']:ui.print(row['updated_at']+' · '+labels.get(row['state'],labels['unknown']))
 ui.prompt('Enter — назад: ')

def connection_mode(ui,node):
 s=ui.read_payload('warp-status',node=node)
 if not s or not s['installed']:
  ui.print('Сначала необходимо установить отдельный выход WARP.');ui.prompt('Enter — назад: ');return
 ui.title('🌐 Как нода подключается к Cloudflare')
 ui.print('Сейчас: '+MODES.get(s.get('outer_mode'),'режим не задан'))
 ui.print('IPv4 и IPv6 — строго выбранное семейство. AUTO использует доступный путь и меняет его при отказе; исправный туннель сохраняется.')
 ui.print('Это соединение до Cloudflare, не выбор семейства IP сайтов.')
 mode=ui.select_items('Режим соединения',[{'id':k,'label':MODES[k]} for k in ('ipv4-only','ipv6-only','auto')])
 if not mode:return
 p=ui.read_payload('warp-mode-plan',{'mode':mode},node=node)
 if not p:return
 if not p['allowed']:
  for reason in p['reasons']:ui.print('⚠ '+reason)
  ui.prompt('Enter — назад: ');return
 ui.print(p['scope']);ui.print('⚠ '+p['interruption'])
 response=ui.rpc('warp-mode-set',{'mode':mode,'expected':p['expected'],'revision':p['policy_revision']},node=node,mutation=True,display=False)
 if response:
  ui.print('✅ Режим сохранён, выход WARP проверен.' if response.get('ok') else '⚠ Изменение не подтверждено. Проверьте историю и восстановление WARP.')
 ui.prompt('Enter — назад: ')

def dns(ui,node):
 from warp_dns import CHOICES
 s=ui.read_payload('warp-status',node=node)
 if not s or not s['installed']:return
 ui.title('🔎 DNS выхода WARP')
 if not s.get('shared'):ui.print('Общий выход: '+CHOICES.get(s.get('dns_provider'),'отдельная конфигурация'))
 for f,mode in s.get('slot_dns',{}).items():
  ui.print(('IPv4' if f=='ipv4-only' else 'IPv6')+' · '+CHOICES.get(mode,'свои настройки'))
 ui.print('AUTO использует DNS выбранного выхода. DNS телефона и системы не меняется.')
 provider=ui.select_items('Кто разрешает имена сайтов?', [{'id':k,'label':('IPv4 и IPv6 · ' if k in ('fleet','slots-cloudflare') else 'Общий · ')+v} for k,v in CHOICES.items() if not s.get('shared') or k in ('fleet','slots-cloudflare')])
 if provider is None or (provider not in ('fleet','slots-cloudflare') and provider==s.get('dns_provider')):return
 p=ui.read_payload('warp-dns-plan',{'provider':provider},node=node)
 if not p:return
 if not p['allowed']:
  for reason in p['reasons']:ui.print('⚠ '+reason)
  ui.prompt('Enter — назад: ');return
 ui.print(p['scope']);ui.print('⚠ '+p['interruption'])
 ui.menu('1. Применить DNS и проверить WARP\n0. Назад без изменений')
 if ui.prompt()!='1':return
 response=ui.rpc('warp-dns-set',{'provider':provider,'expected':p['expected'],'revision':p['policy_revision']},node=node,mutation=True,display=False)
 if response:
  ui.print('✅ DNS сохранён, проверка WARP пройдена.' if response.get('ok') else '⚠ Изменение не подтверждено. Результат отката — в истории WARP.')
 ui.prompt('Enter — назад: ')

def advanced(ui,node):
 while True:
  s=ui.read_payload('warp-status',node=node)
  if s is None:return
  if s.get('shared'):
   ui.title('⚙️ Настройки по умолчанию')
   ui.print('Для назначений с режимом ноды. Индивидуальные назначения сохраняются.')
   ui.menu('1. Режим соединения\n2. DNS выходов и резервы\n0. Назад')
   option=ui.prompt()
   if option=='0':return
   if option=='1':connection_mode(ui,node)
   if option=='2':dns(ui,node)
   continue
  ui.title('⚙️ Соединение ноды с Cloudflare')
  ui.print('Эти параметры не выбирают, какие сайты идут через WARP.')
  if s['installed']:
   ui.print('Сервер Cloudflare (IP и порт): '+s['endpoint'])
   ui.print('Это адрес назначения туннеля, не IP вашей VPS и не выходной IP WARP.')
   ui.print('MTU — размер пакета в туннеле: '+str(s['mtu']))
  p=ui.read_payload('warp-mode-plan',{'mode':s.get('outer_mode') if s.get('outer_mode') in ('ipv4-only','ipv6-only','auto') else 'auto'},node=node)
  if not p:return
  if not p['allowed']:
   ui.print('Проверка не пройдена. Текущее соединение сохранено.')
   ui.print('Для назначения трафика используйте «Выбрать подключение» в меню WARP.')
   ui.menu('1. Почему нельзя применить изменения?\n0. Назад · M. Главное меню')
   choice=ui.prompt()
   if choice=='0':return
   if choice=='1':
    for reason in p['reasons']:ui.print('⚠ '+reason)
    ui.prompt('Enter — назад: ')
   continue
  ui.menu('1. Изменить параметры соединения\n2. Проверить и применить подготовленные изменения\n0. Назад · M. Главное меню')
  choice=ui.prompt()
  if choice=='0':return
  if choice=='1':edit(ui,s,node)
  elif choice=='2':
   p=ui.read_payload('warp-plan',node=node)
   if not p:continue
   if not p['allowed']:
    for reason in p['reasons']:ui.print('⚠ '+reason)
    ui.prompt('Enter — назад: ');continue
   ui.print(p['scope']);ui.print(p['interruption'])
   ui.print('Сервер Cloudflare: '+p['from']+' → '+p['to'])
   ui.rpc('warp-apply',{'expected':p['expected'],'revision':p['draft_revision']},node=node,mutation=True)

def regional_view(ui,node):
 from operator_console import node_label
 from report_cards import text
 while True:
  data=ui.read_payload('warp-region-report',node=node)
  if not data:return
  ui.title('🌍 WARP · '+node_label(node))
  routes=data.get('routes')
  if routes and routes['total']:
   ui.print('Маршруты с предпочтением RU · '+str(routes['total']))
   ui.print('🇷🇺 Выбран RU · '+str(routes['ru'])+' · с подтверждённо разными IPv4 и IPv6 · '+str(routes['backup']))
   if routes['other']:ui.print('🌐 Временный выход в другом регионе · '+str(routes['other']))
   if routes['unknown']:ui.print('⚠ Выход не подтверждён · '+str(routes['unknown']))
  elif routes is None:ui.print('Нет свежей сводки по маршрутам.')
  else:ui.print('Нет назначений с предпочтением RU в основном Xray.')
  if 'ready_ru' in data:ui.print('▶ Местных выходов RU для YouTube · '+str(data['ready_ru']))
  if data.get('search'):
   ui.print('🔎 Поиск RU · '+data['search'])
   if data.get('listener'):ui.print(data['listener'])
   if data.get('protected'):ui.print(data['protected'])
   elif data.get('retry_seconds'):ui.print('Повтор не раньше чем через '+str((data['retry_seconds']+59)//60)+' мин')
  ui.menu('1. ▶ Какие выходы прошли проверку YouTube\n2. 🔄 Когда и почему менялся выход\n3. 📊 Адреса сейчас и стабильность за сутки\n4. ↻ Обновить сводку\n0. Назад · M. Главное меню')
  action=ui.prompt()
  if action=='1':
   lines=[r['name']+' · '+r.get('country','—')+' · '+r['status']+
         (' · '+str(r['age'])+' с назад' if 'age' in r else '') for r in data['checks']]
   text(ui,'▶ Выходы этой ноды',lines+['','Проверяем ролик и комментарии. Регион определяет YouTube.',
        'У каждого маршрута свой набор выходов. Резерв может находиться на другой ноде.'])
  elif action=='2':
   text(ui,'🔄 Смена выхода · UTC',data.get('history') or ['Переключений пока нет.'])
  elif action=='3':
   text(ui,'📊 Адреса сейчас · проверки за сутки',(data.get('totals') or ['Пока нет проверок.'])+
        ['','Считаем проверки с начала наблюдения. Для обычных сайтов проверяем HTTPS через WARP.'])
  elif action!='4':return


def view(ui,node=None):
 from operator_console import node_label
 while True:
  s=ui.read_payload('warp-status',node=node)
  if s is None:return
  ui.title('☁ WARP · '+node_label(node),section='warp_home',node=node)
  if s['installed']:
   status={'active':'🟢 Запущен','inactive':'⚪ Остановлен','failed':'🔴 Сбой службы'}.get(s.get('service'),'⚠ Статус неизвестен')
   mode=MODES.get(s.get('outer_mode'),'').split(' — ')[0]
   if s.get('outer_family'):mode+=(' → ' if mode else '')+'IPv'+str(s['outer_family'])
   ui.print(status+(' · '+mode if mode else ''))
   y=(s.get('recovery') or {}).get('youtube')
   if s.get('stale'):ui.print('⚠ Данные устарели · выберите «Проверить выходной IP»')
   elif y:ui.print('🟢 YouTube отвечает' if y.get('ok') else '⚠ YouTube не прошёл проверку')
  else:ui.print('На этой ноде выход WARP ещё не установлен.')
  ui.print('🛟 Резервы YouTube · 13 Enter')
  ui.menu('1. 🔀 Выбрать подключение\n2. 🩺 Проверить выходной IP\n3. 📌 Назначения и отключение\n4. 🌐 Режим ноды · IPv4/IPv6/AUTO\n5. 📋 История соединений\n6. ⚙️ Настройки туннеля\n7. 🔌 Выходы IPv4, IPv6 и AUTO\n8. 🔎 DNS WARP и резервы\n9. 📦 Установить WARP на ноду\n10. 🌍 Регион YouTube для новых назначений\n11. 🌍 Регион и переключения\n12. 📊 Подробности соединения\n13. 🛟 YouTube · выход и резервы\n14. ⚡ Оптимизация YouTube\n0. Назад · M. Главное меню')
  choice=ui.prompt()
  if choice=='0':return
  if choice=='1':profiles(ui,node)
  elif choice=='2':check(ui,node)
  elif choice=='3':profiles(ui,node,active_only=True)
  elif choice=='4':connection_mode(ui,node)
  elif choice=='5':history(ui,node)
  elif choice=='6':advanced(ui,node)
  elif choice=='7':slots(ui,node)
  elif choice=='8':dns(ui,node)
  elif choice=='9':install(ui,node)
  elif choice=='14':
   import warp_names
   warp_names.menu(ui,node)
  elif choice=='13':
   import warp_priority
   warp_priority.menu(ui,node)
  elif choice=='12':
   ui.title('📊 WARP · '+node_label(node))
   if s['installed']:
    ui.print('Режим ноды: '+MODES.get(s.get('outer_mode'),'не задан'))
    if s.get('outer_family'):ui.print('До Cloudflare · IPv'+str(s['outer_family']))
    if s.get('payload_families'):ui.print('Адреса сайтов внутри WARP: '+', '.join('IPv'+str(f) for f in s['payload_families']))
    ui.print('DNS выхода WARP: '+{'fleet':'OxiDNS → другие ноды → Cloudflare → Google','slots-cloudflare':'Cloudflare','cloudflare':'Cloudflare 1.1.1.1','oxidns':'наш OxiDNS на этой ноде','custom':'отдельная конфигурация','system':'системный резолвер'}.get(s.get('dns_provider'),'не определён'))
    ui.print('DNS подписок настраивается отдельно в разделе DNS.')
    ui.print('Откройте «Выбрать подключение» и укажите, какой трафик пойдёт через WARP.')
    if s.get('stale'):ui.print('⚠ Данные устарели. Выберите «Проверить выходной IP».')
   else:ui.print('Выберите «Установить WARP на ноду».')
   ui.prompt('Enter — назад · M — главное: ')
  elif choice=='11':regional_view(ui,node)
  elif choice=='10':
   p=ui.read_payload('warp-region-default',node=node)
   if not p:continue
   ui.print('Только новые назначения WARP. Существующие профили не меняются. Схема 7 всегда предпочитает RU.')
   value=region_choice(ui,'youtube',p['region'])
   if value and value!=p['region']:
    ui.rpc('warp-region-default-set',{'region':value,'previous':p['region']},node=node,mutation=True)

def profiles(ui,node=None,active_only=False,profile=None,*,traffic=None):
 MODES=TRAFFIC
 while True:
  data=ui.read_payload('warp-profiles-list',node=node)
  if data is None:return
  ui.title('📌 Назначения WARP' if active_only else '🔀 Выберите подключение')
  ui.print('Настройка действует на выбранной ноде; трафик WARP выходит здесь в Интернет.')
  rows=[r for r in data['profiles'] if r['available'] and (not active_only or r['mode']!='off')]
  if not active_only and profile is None:
   rows.extend(r for r in data['profiles'] if not r['available'])
  if profile is not None:
   rows=[r for r in data['profiles'] if r['id']==profile]
   if rows and not rows[0]['available']:
    ui.print('⚠ '+rows[0]['reason']);ui.prompt('Enter — назад: ');return
  if not rows:
   ui.print('Назначений через это меню пока нет.' if active_only else 'На этой ноде нет доступных подключений для назначения.')
   ui.print('Отдельные тестовые WARP-каскады в этот список не входят.')
   ui.prompt('Enter — назад: ');return
  if profile is None and any(r.get('direct') for r in rows) and any(not r.get('direct') for r in rows):
   kind=ui.select_items('Тип подключения',[{'id':'direct','label':'Прямое · одна нода'},
                                          {'id':'cascade','label':'Каскад · WARP на входе'}])
   if not kind:return
   rows=[r for r in rows if bool(r.get('direct'))==(kind=='direct')]
  selected=profile or ui.select_items('🔀 WARP · выберите подключение',[{'id':r['id'],'label':r['label']+' · '+(('WARP выключен' if r['mode']=='off' else MODES[r['mode']]) if r['available'] else 'недоступно · узнать причину')} for r in rows])
  if not selected:return
  row=next(r for r in rows if r['id']==selected)
  if not row['available']:
   ui.print('⚠ '+row['label']+' · '+row['reason']);ui.prompt('Enter — назад: ');continue
  ui.title(row['label']);ui.print('Сейчас: '+('WARP выключен' if row['mode']=='off' else MODES[row['mode']]));ui.print('Учётных записей: '+str(row['accounts']))
  families={'node':'как у ноды','ipv4-only':'свой IPv4','ipv6-only':'свой IPv6','auto':'свой AUTO'}
  if row.get('region','auto')!='auto':ui.print('Регион · '+region_label(row['region']))
  if row['mode']!='off':ui.print('Соединение с Cloudflare: '+families.get(row.get('family','node'),'неизвестно'))
  ui.print('Выбор касается всех учётных записей этого профиля. Более ранние правила сохраняют приоритет.')
  options=[{'id':k,'label':v} for k,v in MODES.items()]
  if row.get('direct'):
   name=ui.console.node_label(node)
   ui.print(f'Вход · {name}. Это базовые настройки WARP. Резервы YouTube имеют приоритет.')
   ui.print(f'Только YouTube · {name} → WARP → YouTube и Google Video. Остальное — по правилам {name}.')
   options.append({'id':'rule','label':'Отдельное правило для сайта, IP или категории'})
  else:
   ui.print('Выбранный трафик выйдет через WARP входной ноды и не пойдёт дальше по каскаду. WARP на следующей ноде задаётся в карточке каскада.')
  if traffic=='all':
   ui.print('Весь разрешённый трафик через WARP на входе. Приоритетные правила YouTube сохраняются.')
  mode=traffic or ui.select_items('Какой трафик направить через WARP?',options)
  if mode is None:return
  if mode=='rule':
   import route_menu
   try:route_menu.server(ui,node,pinned=selected)
   except ValueError as exc:ui.print(str(exc))
   ui.prompt('Enter — назад: ')
   if profile is not None:return
   continue
  family='node'
  if traffic=='all':
   family='auto'
   ui.print('WARP AUTO · переключение между IPv4 и IPv6 на этой ноде.')
  elif mode!='off':
   family=ui.select_items('Соединение с Cloudflare для этого профиля',[{'id':'node','label':'Следовать настройкам ноды'},{'id':'ipv4-only','label':'Свой режим: IPv4'},{'id':'ipv6-only','label':'Свой режим: IPv6'},{'id':'auto','label':'Свой режим: AUTO'}])
   if family is None:return
  params={'profile':selected,'mode':mode,**({'family':family} if family!='node' else {})}
  if mode!='off' and 'region' in row:
   region=region_choice(ui,mode,row['region'],suggest=data.get('region_default','auto'))
   if not region:
    if traffic:return
    continue
   params['region']=region
   ui.print('Регион: '+region_label(region))
  p=ui.read_payload('warp-profiles-plan',params,node=node)
  if not p:
   if traffic:return
   continue
  ui.print(p['scope'])
  if p.get('slot_preparation_required'):ui.print('Будет подготовлен отдельный WARP-выход с собственной регистрацией. Настройки WARP остальных подключений сохранятся.')
  if not p['changed']:
   ui.print('✅ Этот режим уже установлен.');ui.prompt('Enter — назад: ')
   if profile is not None:return
   continue
  ui.print('⚠ '+p['interruption'])
  ui.menu('1. Подтвердить изменение и перезапуск Xray\n0. Назад без изменений')
  if ui.prompt()=='1':
   import json
   response=ui.rpc('warp-profiles-apply',{**params,'expected':p['expected']},node=node,mutation=True,display=False)
   if response is None:
    if profile is not None:return
    continue
   if not response.get('ok'):
    ui.print('⚠ Применение не подтверждено. Проверьте историю операций и состояние ноды.')
   else:
    receipt=json.loads(response['output']);transaction=receipt['transaction']
    ui.print('✅ Настройки сохранены, Xray запущен.' if transaction.get('verified') else '⚠ Результат требует проверки.')
    if transaction.get('verified'):
     ui.print('Режим · '+MODES[mode])
     if receipt.get('label',{}).get('ok') is False:ui.print('⚠ Не удалось обновить облачко в названии профиля.')
    if transaction.get('transaction'):ui.print('Операция и резервная копия: '+transaction['transaction'])
    ui.print('Проверка сайта с устройства нужна отдельно: запуск службы не доказывает работу всего маршрута.')
   ui.prompt('Enter — назад к подключениям: ')
  if profile is not None:return


def edit(ui,s,node):
 c=s['draft']
 while True:
  ui.title('⚙️ Параметры соединения с Cloudflare')
  ui.print('Подготовка изменений. После сохранения нужно отдельно проверить и применить их.')
  ui.print('Режим: '+MODES[c['outer_mode']]);ui.print('IPv4 по порядку: '+', '.join(c['ipv4_endpoints']))
  ui.print('IPv6 по порядку: '+', '.join(c['ipv6_endpoints']))
  ui.print('Лимит CPU в плане · '+str(c['cpu_quota_percent'])+'% одного ядра')
  ui.print('Этот раздел не меняет лимит CPU сервера. Если значения не совпадают, применить план нельзя.')
  ui.menu('1. Режим IPv4, IPv6 или AUTO\n2. Порядок адресов IPv4\n3. Лимит CPU · только для подготовки\n4. Сохранить без применения\n5. Порядок адресов IPv6\n0. Назад без сохранения')
  choice=ui.prompt()
  if choice=='0':return
  if choice=='1':
   key=ui.select_items('Внешний туннель WARP',[{'id':k,'label':v} for k,v in MODES.items()])
   if key:c['outer_mode']=key
  elif choice in ('2','5'):
   key='ipv4_endpoints' if choice=='2' else 'ipv6_endpoints'
   raw=ui.prompt(('IPv4:порт' if choice=='2' else '[IPv6]:порт')+' через пробел (пусто — оставить): ')
   if raw:
    import warp_settings
    candidate=dict(c,**{key:raw.split()})
    try:c=warp_settings.validate(candidate)
    except ValueError as e:ui.print(str(e))
  elif choice=='3':
   raw=ui.prompt('Укажите действующий лимит CPU · 10–100% одного ядра · Enter — оставить: ')
   if raw.isdecimal() and 10<=int(raw)<=100:c['cpu_quota_percent']=int(raw)
   elif raw:ui.print('Нужно число от 10 до 100.')
  elif choice=='4':
   ui.rpc('warp-draft',{'settings':c,'expected':s['draft_revision']},node=node,mutation=True)
   return


def slot_summary(r):
 if not r['installed']:return 'не подготовлен'
 if r['stale']:return 'данные устарели'
 if r.get('transport')=='selector':
  selection=r.get('selection') or {}
  selected={'ipv4-only':'IPv4','ipv6-only':'IPv6','blocked':'выход пока не выбран'}.get(selection.get('selected'),'неизвестно')
  if selection.get('status')=='both_unhealthy':return 'AUTO · оба WARP-выхода не прошли проверку'
  if r['healthy']:return 'AUTO · выбран WARP '+selected+' · YouTube проверен'
 if r.get('transport_healthy'):
  check=r.get('youtube') or {};api=check.get('api')
  if api and api.get('http_code') in (403,429):return 'туннель работает; YouTube отклоняет запросы (HTTP '+str(api['http_code'])+')'
  if not api:return 'туннель работает; нет свежей проверки API YouTube'
  return 'выход проверен' if r['healthy'] else 'туннель работает; проверка YouTube не пройдена'
 return 'выход проверен' if r['healthy'] else {'starting':'соединение устанавливается; повторный запуск отложен','restart_budget':'повторные запуски временно ограничены','unknown_start_time':'время запуска неизвестно; нужен осмотр'}.get(r.get('recovery_wait'),'нужна проверка / восстановление')


def slots(ui,node=None):
 while True:
  rows=ui.read_payload('warp-slots-status',node=node)
  if rows is None:return
  labels={'ipv4-only':'IPv4','ipv6-only':'IPv6','auto':'AUTO'}
  items=[]
  for r in rows:
   state=slot_summary(r)
   items.append({'id':r['family'],'label':labels[r['family']]+' · '+state})
  family=ui.select_items('🌐 Независимые WARP-выходы для подключений',items,
      intro='Общий режим ноды сохраняется. Выход выбирается в карточке подключения.')
  if family is None:return
  row=next(r for r in rows if r['family']==family)
  if row['installed'] and row.get('transport_healthy'):
   ui.print(slot_summary(row))
   if row.get('transport')=='selector':
    ui.print('AUTO выбирает отдельный WARP IPv4/IPv6 по проверке YouTube. IPv4 в приоритете; возврат после трёх новых успешных проб.')
    ui.print('Если оба выхода неисправны, прямой обход не включается. Межсерверный резерв задаётся отдельно у подключения или каскада.')
   elif family=='auto':ui.print('Прежний AUTO выбирает транспорт до Cloudflare. Резерв YouTube задаётся отдельно у подключения или каскада.')
   y=row.get('youtube') or {}
   for name,check in zip(('YouTube','Обложки YouTube'),y.get('checks',[])):
    ui.print(name+' · '+str(check.get('http_code') or 'нет ответа'))
   api=y.get('api') or {}
   ui.print('API YouTube · '+str(api.get('http_code') or 'нет ответа'))
   cause={'PERMISSION_DENIED':'API отказал в доступе','RESOURCE_EXHAUSTED':'Исчерпан лимит запросов','UNAUTHENTICATED':'API требует авторизацию','html':'Вместо ответа API получена веб-страница'}
   if api.get('rejection') in cause:ui.print(cause[api['rejection']])
   ui.print('Отказ API не исправляется перезапуском исправного туннеля. Фоновые проверки продолжаются.')
   ui.prompt('Enter — назад: ');continue
  action='warp-slots-resume' if row['installed'] else 'warp-slots-install'
  ui.print('Будет проверен и при необходимости перезапущен только этот отдельный выход. Основной Xray и общий WARP не перезапускаются.')
  ui.rpc(action,{'family':family},node=node,mutation=True)


def install(ui,node=None):
 p=ui.read_payload('warp-install-plan',node=node)
 if not p:return
 ui.title('📦 Установка WARP')
 if p['installed']:
  ui.print('Общий WARP уже установлен: ключи и настройки сохраняются. Будут добавлены только отсутствующие выходы; существующие проверяются без переустановки.')
 ui.print('Установка: общий WARP, отдельный IPv4, IPv6 при наличии маршрута и AUTO с проверкой YouTube. На зарубежной ноде поиск RU использует отдельный выход. Для новых выходов создаются регистрации Cloudflare; включается фоновая проверка и восстановление. VPN, маршруты системы и назначения пользователей не меняются.')
 ui.print('При наличии обоих выходов установится межнодовый резерв. Новые TLS-каскады в AUTO пробуют IPv4, затем IPv6. Действующие маршруты сохраняются.')
 ui.print('Установка требует доступности Cloudflare. Регистрация означает принятие условий WARP.')
 ui.menu('1. Установить недостающие выходы и проверить WARP\n0. Назад без изменений')
 if ui.prompt()!='1':return
 response=ui.rpc('warp-install-apply',node=node,mutation=True,display=False)
 ui.print('✅ Установка завершена; теперь выберите подключения для WARP.' if response and response.get('ok') else '⚠ Установка не подтверждена. Ключи сохранены; проверьте журнал операций.')
 ui.prompt('Enter — назад: ')
