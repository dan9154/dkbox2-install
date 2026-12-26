"""Central cascade workspace. Reading and cancelling never applies a change."""
LINK_LABELS={'off':'🔗 К следующей ноде без WARP','node':'через WARP · режим ноды','ipv4-only':'через WARP IPv4','ipv6-only':'через WARP IPv6','auto':'через WARP AUTO'}
STATUS_TRAFFIC={'off':'WARP выключен','youtube':'YouTube через WARP','all':'весь разрешённый трафик через WARP'}


def select_profile(ui,rows,direction=True,*,intro='Выберите подключение. Просмотр настроек ничего не меняет.'):
 """Direction -> tests/ordinary -> transport -> variant. No mutations."""
 if not rows:ui.print('Нет доступных каскадов.');return None
 directions=list(dict.fromkeys(r['menu']['direction'] for r in rows))
 while True:
  chosen=ui.select_items('🌍 Куда идёт трафик?',[{'id':d,'label':d} for d in directions]) if direction else directions[0]
  if chosen is None:return None
  subset=[r for r in rows if r['menu']['direction']==chosen] if direction else rows
  while True:
   tests=[r for r in subset if r['menu'].get('test_number')]
   ordinary=[r for r in subset if not r['menu'].get('test_number')]
   groups=([{'id':'tests','label':'🧪 WARP-тесты · '+str(len(tests))}] if tests else [])+([{'id':'ordinary','label':'🔗 Обычные каскады · '+str(len(ordinary))}] if ordinary else [])
   group=ui.select_items(chosen,groups) if len(groups)>1 else groups[0]['id']
   if group is None:break
   selected=tests if group=='tests' else ordinary
   while True:
    transports=list(dict.fromkeys(r['menu']['transport'] for r in selected))
    transport=ui.select_items('🔌 Транспорт · '+chosen,[{'id':t,'label':t} for t in transports]) if len(transports)>1 else None
    if len(transports)>1 and transport is None:break
    variants=[r for r in selected if transport is None or r['menu']['transport']==transport]
    variants=sorted(variants,key=lambda r:(r['menu'].get('test_number') or 0,{'IPv4':0,'IPv6':1,'AUTO 6→4':2}.get(r['menu']['family'],3),r['menu']['family'],r['id']))
    def caption(row):
     family=row['menu']['family']
     if group!='tests':return family
     number=row['menu']['test_number']
     if row['id'].startswith('cascade-ondemand-'):return '🧪 ТЕСТ '+str(number)+' · IPOnDemand'
     return ('☁ СХЕМА 7' if number==7 else '🧪 ТЕСТ '+str(number))+' · '+family
    labels=[caption(r) for r in variants]
    options=[{'id':r['id'],'label':label+(' · вариант '+str(i+1) if labels.count(label)>1 else '')} for i,(r,label) in enumerate(zip(variants,labels))]
    picked=ui.select_items(('🧪 WARP-тесты' if group=='tests' else transport or transports[0])+' · '+chosen,options,intro=intro)
    if picked is not None:return picked
    if len(transports)==1:break
   if len(groups)==1:break
  if not direction:return None


def select_managed(ui,data):
 from connection_policy import profile_id
 import json
 from pathlib import Path
 local=json.loads(Path('/etc/dkbox2/management.json').read_text())['node']
 removed={r.get('chain_operation') for r in data['operations'] if r['state']=='removed'}
 rows=[r for r in data['operations'] if r['state']=='committed' and r.get('intent') in ('create','adopt') and r['operation'] not in removed]
 routes=sorted(set(tuple(r['nodes']) for r in rows))
 if not routes:
  ui.print('Нет каскадов с настройкой по ступеням. Откройте «Настроить каскад» и выберите WARP.');return None
 while routes:
  picked=ui.select_items('🧭 Какой маршрут показать?',[{'id':str(i),'label':' → '.join(ui.console.node_label(n) for n in route)} for i,route in enumerate(routes)],
   intro='Здесь каскады с управлением по ступеням. Все подключения и назначения — в пункте 2.')
  if picked is None:return None
  route=routes[int(picked)]
  catalog=ui.read_payload('connections-list',node=None if route[0]==local else route[0])
  if catalog is None:return None
  matches={}
  for r in rows:
   if tuple(r['nodes'])!=route:continue
   key=r.get('profile') if r['intent']=='adopt' else profile_id(r['name'])
   if key in matches and matches[key]['intent']==r['intent']:
    ui.print('Найдены противоречивые записи каскада. Настройки не изменены.');return None
   if key not in matches or r['intent']=='adopt':matches[key]=r
  profiles=[r for r in catalog.get('profiles',[]) if r['id'] in matches]
  selected=select_profile(ui,profiles,False,intro='Покажу отдельно путь YouTube, остальных сайтов и резерв. Настройки сохраняются только после подтверждения.')
  if selected is not None:return matches[selected]['operation']
 return None


def exit_point(rows,youtube):
 """Resolve the first terminal rule separately for video and general traffic."""
 for i,r in enumerate(rows):
  choice=r.get('choice') or {}
  policy=(r.get('youtube_path') or {}).get('policy') if youtube else None
  if not r.get('available') or policy=='unknown' or choice.get('traffic') not in STATUS_TRAFFIC:return None
  if policy=='entry-direct':return i,'без WARP'
  if choice['traffic']=='all' or youtube and choice['traffic']=='youtube':
   info=r.get('channel',{})
   if info.get('backup') in ('ipv4-only','ipv6-only') and info.get('primary') in ('ipv4-only','ipv6-only'):
    return i,'WARP AUTO'
   return i,warp_channel(choice.get('family'))
  if policy=='local-warp':return None
 return len(rows)-1,'без WARP'


def warp_channel(mode):
 return {'off':'без WARP','ipv4-only':'WARP IPv4','ipv6-only':'WARP IPv6','node':'WARP ноды','auto':'WARP AUTO'}.get(mode,'WARP')


def selection_line(where,current):
 if current=='extra':return '🟢 '+where+' · выбран дополнительный WARP'
 if current=='failed':return '⚠ '+where+' · оба пути не прошли проверку'
 family={'ipv4-only':'IPv4','ipv6-only':'IPv6','node':'режим ноды','auto':'AUTO','next':'резерв на следующей ноде'}.get(current)
 return ('🟢 '+where+' · выбран '+family) if family else ('⚪ '+where+' · выбор не подтверждён')


def youtube_status(rows,names):
 for i,r in enumerate(rows[:-1]):
  if r.get('reserve'):
   current=(r.get('channel') or {}).get('current')
   if current=='next':
    return ['🛟 Для YouTube выбран резерв · WARP '+names[i+1]]
   if current=='failed':
    return ['⚠ Для YouTube оба пути не прошли проверку']
   if current in ('ipv4-only','ipv6-only','auto','node','extra'):
    mode={'ipv4-only':' · IPv4','ipv6-only':' · IPv6','auto':' · AUTO','extra':' · доп. выход'}.get(current,'')
    return ['▶ Для YouTube выбран основной WARP '+names[i]+mode]
   return ['⚪ Текущий выход YouTube не подтверждён']
 return []


def reserve_summary(rows,names):
 lines=[]
 modes={'ipv4-only':'IPv4','ipv6-only':'IPv6','auto':'AUTO','node':'режим ноды'}
 for i,r in enumerate(rows):
  info=r.get('channel',{})
  if r.get('via_warp')=='auto' and i+1<len(rows):
   where=names[i]+' → '+names[i+1]
   if info.get('tls_retry'):
    lines+=['🛟 '+where+' · IPv4 → IPv6','При сбое TLS пробуем запасной WARP.','Каждое новое соединение начинает с IPv4.']
   elif info.get('auto_managed'):
    lines+=['🛟 Между нодами · IPv4 → IPv6',selection_line(where,info.get('auto_current'))]
   else:lines.append('⚪ '+where+' · резерв AUTO не подтверждён')
  if r.get('reserve'):
   if i+1<len(rows):
    lines.append('🛟 Резерв YouTube · WARP '+names[i]+' → WARP '+names[i+1])
   elif info.get('backup') in modes and info.get('primary') in modes:
    label='Выход '+names[i]
    count=info.get('extra_count',0)
    suffix=' · доп. WARP: '+str(count) if count else ''
    lines.append('🛟 '+label+' · '+modes[info['primary']]+' → '+modes[info['backup']]+suffix)
    if count and info.get('current')=='failed':
     lines.append('⚠ '+label+' · ни один выход не прошёл проверку')
    elif not info.get('current') and info.get('live_family') in ('ipv4-only','ipv6-only'):
     lines.append('⚪ '+label+' · выбран '+modes[info['live_family']]+'. Ждём проверку доступности.')
    else:lines.append(selection_line(label,info.get('current')))
   else:lines.append('🛟 На '+names[i]+' есть запасной WARP')
  elif (r.get('choice') or {}).get('family')=='auto' and r['choice']['traffic']!='off' and info.get('auto_managed'):
   lines+=['🛟 Выход '+names[i]+' · IPv4 → IPv6',selection_line('Выход '+names[i],info.get('auto_current'))]
 return lines


def regional_summary(rows):
 if len(rows)!=2 or rows[0].get('display',{}).get('number') not in (7,8) or not rows[0].get('reserve'):return []
 entry,exit=(r['node'].upper() for r in rows)
 info=rows[0].get('channel',{})
 lines=[entry+' → '+exit+' · '+warp_channel(rows[0].get('via_warp','off')),
        '▶ YouTube · предпочтение RU, при равных условиях WARP '+exit,
        '🛟 Второй выход · WARP '+entry]
 if rows[1].get('available') and rows[1].get('choice',{}).get('traffic')=='youtube':
  lines.append('🌐 Остальное · '+exit+' без WARP, с учётом правил')
 else:lines.append('⚠ Проверьте настройки выходной ноды')
 current=info.get('current')
 if current=='next':lines.append('Выбран WARP '+exit)
 elif current=='failed':lines.append('⚠ Обе проверки не прошли')
 elif current in ('ipv4-only','ipv6-only','auto','node'):lines.append('Выбран WARP '+entry)
 else:lines.append('Текущий выход не подтверждён')
 for k,n in [('local_gl',entry),('remote_gl',exit)]:
  if info.get(k):lines.append('Регион YouTube на '+n+' · '+info[k])
 return lines


def traffic_summary(data):
 """Show independent link and exit policies, never infer live availability."""
 from operator_console import width,cells
 rows=data['stages']
 if not rows:return ['Сведения о ступенях недоступны.']
 if regional_summary(rows):return regional_summary(rows)
 names=[r['node'].upper() for r in rows]
 exits=[exit_point(rows,True),exit_point(rows,False)]
 table=[('📱 Устройство → '+names[0],'VPN')]
 for i in range(len(rows)-1):
  r=rows[i]
  via=warp_channel(r.get('via_warp','off'))
  if not r.get('available') or not r.get('next_node'):via='нет данных'
  if all(e and e[0]<=i for e in exits):via='только резерв' if r.get('reserve') else 'не используется'
  table.append(('🔗 '+names[i]+' → '+names[i+1],via))
 for label,point in zip(('▶️ YouTube','🌐 Остальные сайты'),exits):
  icon,site=label.split(' ',1)
  if point is None:table.append((label,'данные недоступны'))
  else:table.append((icon+' '+names[point[0]]+' → '+site,point[1]))
 col=max(cells(a) for a,b in table)
 lines=youtube_status(rows,names)
 if lines:lines.append('Основной маршрут по настройкам')
 for a,b in table:
  if col+cells(b)+4<=width():lines.append(a+' '*(col-cells(a))+' │ '+b)
  elif cells(a)+cells(b)+4<=width():lines.append(a+' │ '+b)
  else:lines.extend([a,'   └ '+b])
 if not any(r.get('reserve') for r in rows[:-1]) and all(exits) and exits[0][0]<exits[1][0]:
  lines.append('YouTube выходит с '+names[exits[0][0]]+'. Дальше идут остальные сайты.')
 lines.extend(reserve_summary(rows,names))
 for r in rows:
  audit=r.get('youtube_path') or {}
  if audit.get('repair_required'):lines.append('⚠ '+r['node'].upper()+' · '+(audit.get('reason') or 'Проверьте маршрут YouTube'))
 if any(r.get('via_warp','off')!='off' for r in rows[:-1]):lines.append('Между нодами прямого обхода нет.')
 lines.append('Обход на телефоне · выбранные приложения не входят в каскад.')
 lines.append('Исключения и блокировки сохраняются.')
 if any(r.get('channel') for r in rows):
  lines.append('Выбор Xray на момент открытия карточки.')
 else:lines.append('Показаны настройки, без проверки связи.')
 return lines


def link_choice(ui,entry,peer):
 return ui.select_items('Как соединить '+entry.upper()+' → '+peer.upper()+'?', [{'id':k,'label':v} for k,v in LINK_LABELS.items()],
  intro='Только связь между серверами. Где выйдут в интернет YouTube и остальные сайты, выберете дальше.')


def route_summary(ui,entry,hops,policies):
 ui.title('📋 Маршрут перед созданием')
 nodes=[entry]+[h['node'] for h in hops]
 rows=[{'node':n,'available':True,'choice':policies[n],
        'next_node':nodes[i+1] if i<len(hops) else None,
        'via_warp':hops[i].get('via_warp','off') if i<len(hops) else 'off'}
       for i,n in enumerate(nodes)]
 for line in traffic_summary({'stages':rows}):ui.print(line)
 for hop in hops:
  ui.print('Адрес '+hop['node'].upper()+' · '+{'v4':'IPv4','v6':'IPv6'}[hop['family']])
 ui.print('Перед подтверждением проверьте маршрут.')


def stage_label(ui,node,index,total,choice,reason=None):
 from warp_menu import MODES
 role='Вход' if index==0 else 'Выход' if index==total-1 else 'Ступень '+str(index+1)
 prefix=ui.console.node_label(node)+' · '+role+' · '
 if reason is not None or not choice:return prefix+(reason or 'Нет данных о WARP')
 state=STATUS_TRAFFIC[choice['traffic']]
 if choice['traffic']!='off':
  state+=' · '+('как у ноды' if choice['family']=='node' else MODES[choice['family']])
 return prefix+state


def stage_choice(ui,node,current):
 from warp_menu import TRAFFIC
 traffic=ui.select_items('☁ '+ui.console.node_label(node)+' · какой трафик?', [{'id':k,'label':v} for k,v in TRAFFIC.items()])
 if traffic is None:return None
 family=current['family']
 if traffic!='off':
  family=ui.select_items('Соединение с Cloudflare на '+node.upper(),[{'id':'node','label':'Как у этой ноды'},{'id':'ipv4-only','label':'Отдельный IPv4'},{'id':'ipv6-only','label':'Отдельный IPv6'},{'id':'auto','label':'Отдельный AUTO'}])
  if family is None:return None
 return {'traffic':traffic,'family':family}


def creation_policies(ui,nodes):
 values={n:{'traffic':'off','family':'node'} for n in nodes}
 while True:
  ui.title('☁ WARP по ступеням · '+' → '.join(n.upper() for n in nodes))
  ui.print('Выход через WARP завершает маршрут этого трафика. Остальное идёт дальше по каскаду. Независимые выходы IPv4/IPv6/AUTO должны быть подготовлены на выбранной ноде.')
  warn_duplicate_youtube(ui,nodes,values)
  picked=ui.select_items('☁ Выход в интернет · '+' → '.join(n.upper() for n in nodes),[{'id':'stage:'+n,'label':stage_label(ui,n,i,len(nodes),values[n])} for i,n in enumerate(nodes)]+[{'id':'done','label':'▶ Продолжить с этими настройками'}],
   intro='Трафик выходит на первой выбранной для него ноде. Остальное идёт дальше. Для обычного каскада оставьте WARP выключенным.')
  if picked is None:return None
  if picked=='done':return values
  node=picked.removeprefix('stage:');selected=stage_choice(ui,node,values[node])
  if selected is not None:values[node]=selected


def route_tree(data):
 """Draw the common prefix once, then branch where each policy exits."""
 rows=data['stages']
 if not rows:return ['Сведения о ступенях недоступны.']
 if regional_summary(rows):return ['📱 Устройство → '+rows[0]['node'].upper()]+regional_summary(rows)
 names=[r['node'].upper() for r in rows]
 points=[exit_point(rows,True),exit_point(rows,False)]
 labels=['▶️ YouTube','🌐 Остальные сайты']
 lines=youtube_status(rows,names)+['Основной маршрут по настройкам','📱 Устройство','  │ VPN']
 for i,r in enumerate(rows):
  lines.append('  '+names[i])
  branches=[(labels[j],p[1]) for j,p in enumerate(points) if p and p[0]==i]
  more=any(p and p[0]>i for p in points)
  for j,(site,mode) in enumerate(branches):
   prefix='  ├─ ' if more or j+1<len(branches) else '  └─ '
   lines.append(prefix+site+' · '+mode)
  if not more:break
  lines.append('  │ '+warp_channel(r.get('via_warp','off')))
  lines.append('  ↓')
 for j,p in enumerate(points):
  if not p:lines.append('⚪ '+labels[j]+' · путь не подтверждён')
 lines.extend(reserve_summary(rows,names))
 for r in rows[:-1]:
  if r.get('next_node') and r.get('via_warp') in ('ipv4-only','ipv6-only'):
   lines.append('⚪ '+r['node'].upper()+' → '+r['next_node'].upper()+' · резерв WARP выключен')
 return lines


def route_card(data):
 rows=data['stages']
 if not rows:return ['Сведения о ступенях недоступны.']
 display=rows[0].get('display',{})
 lines=[]
 if display.get('transport'):
  lines.append('📡 '+display['transport']+(' · '+str(display['port']) if display.get('port') else ''))
 lines.extend(traffic_summary(data))
 observed=rows[-1].get('region_observed')
 if observed:
  import time
  source='дополнительный WARP' if observed['extra'] else 'основная пара WARP'
  lines.append('▶ YouTube на '+rows[-1]['node'].upper()+' · '+observed['country']+' · '+source+' · '+str(max(0,int(time.time()-observed['checked_at'])))+' с назад')
 if rows[-1].get('region','auto')!='auto':
  from warp_menu import region_label
  lines.append('🌍 Предпочтение на '+rows[-1]['node'].upper()+' · '+region_label(rows[-1]['region']))
 for r in rows[:-1]:
  if r.get('next_node') and r.get('via_warp') in ('ipv4-only','ipv6-only'):
   lines.append('⚪ '+r['node'].upper()+' → '+r['next_node'].upper()+' · резерв WARP выключен')
 return lines


def route_history(ui,data):
 from link_monitor import stamp
 ui.title('🛟 Переключения WARP')
 labels={'reserve':'переход на резерв','primary':'основной выход','manual_test_primary':'проверка основного','manual_test_fallback':'проверка резерва','recovering_primary':'восстановление'}
 shown=False
 for r in data['stages']:
  for e in reversed(r.get('channel',{}).get('changes',[])):
   shown=True
   ui.print(r['node'].upper()+' · '+stamp(e['at']))
   ui.print(labels.get(e['status'],'изменение выхода'))
   ui.print('YouTube API · основной '+str(e.get('primary_http') or 'нет ответа')+' · резерв '+str(e.get('fallback_http') or 'нет ответа'))
 if not shown:ui.print('В доступной истории нет подтверждённых переключений.')
 ui.print('До трёх последних смен выхода на ноду. Коды относятся к моменту проверки.')
 ui.prompt('Enter — назад: ')


def route_checks(ui,data,operation):
 from link_monitor import LABELS,stamp
 from node_config import load_node
 ui.title('🩺 Проверка каскада')
 if data.get('intent')=='create':
  probe=ui.read_payload('chain-route-probe',{'operation':operation})
  if probe:
   ui.print('Проверено '+stamp(probe['checked_at']))
   hop=probe.get('hop',{})
   if 'tcp_ms' in hop:
    name=' → '.join(r['node'].upper() for r in data['stages'][:2])
    ui.print(name+' · '+warp_channel(hop['via'])+(' · TCP ' if hop['via']=='off' else ' · ответ локального прокси ')+(str(hop['tcp_ms'])+' мс' if hop['tcp_ms'] is not None else 'нет ответа'))
   ui.print('IP для ipify через профиль · '+str(probe.get('exit_ip','нет ответа')))
   ui.print('YouTube · HTTP '+str(probe.get('youtube_http') or 'нет ответа')+' · API '+str(probe.get('youtube_api') or 'нет ответа'))
   if 'tls_ms' in probe:ui.print('До установки TLS с YouTube · '+str(probe['tls_ms'])+' мс')
   ui.print('UDP/DNS · '+('ответ получен' if probe.get('udp') else 'сбой'))
   ui.print('IP для YouTube может отличаться. Проверка с координатора без входа в аккаунт.')
 ui.print('Прямые пути между нодами без WARP')
 local=load_node(required=True)['node']
 for r in data['stages'][:-1]:
  if not r.get('next_node'):continue
  name=r['node'].upper()+' → '+r['next_node'].upper()
  result=ui.read_payload('link-monitor-json',node=None if local==r['node'] else r['node'])
  targets=[t for t in (result or {}).get('targets',[]) if t['target'] in (r['next_node']+'-ipv4',r['next_node']+'-ipv6')]
  if not targets:ui.print(name+' · нет свежих измерений')
  for t in targets:
   ui.print(name+' · IPv'+t['target'][-1]+' · '+LABELS.get(t['state'],'неизвестно'))
   if t['state']=='ok' and 0<=t['age_seconds']<=90:
    ui.print('TCP '+str(t.get('tcp_ms') or '—')+' мс · TLS '+str(t.get('tls_ms') or '—')+' мс · '+str(t['age_seconds'])+' с назад')
 ui.prompt('Enter — назад: ')


def route_more(ui,data,operation):
 from node_config import load_node
 node=data['stages'][0]['node']
 remote=None if node==load_node(required=True)['node'] else node
 while True:
  actions=[{'id':'history','label':'🛟 История переключений'}]
  if data.get('intent')=='create':actions.append({'id':'rules','label':'📋 Правила клиентского профиля'})
  if data.get('profile'):actions.append({'id':'users','label':'👥 Карточка и пользователи'})
  actions.append({'id':'id','label':'🔧 Техническое имя'})
  choice=ui.select_items('Управление каскадом',actions)
  if choice is None:return
  if choice=='id':ui.print(data['name']);ui.prompt('Enter — назад: ')
  if choice=='history':route_history(ui,data)
  if choice=='users':
   from connection_menu import card
   card(ui,data['profile'],remote);return
  if choice=='rules':
   result=ui.read_payload('chain-route-rules',{'operation':operation})
   if result is None:continue
   rules=result['rules']
   if not rules:ui.print('Правила недоступны.');continue
   kinds={'domain':'домен','ip':'IP','port':'порт','inboundTag':'вход'}
   while True:
    picked=ui.select_items('Правила клиента',[{'id':str(i),'label':r['action']+' · '+kinds[r['kind']]+' · '+r['value']} for i,r in enumerate(rules)],intro='Условия из базового профиля. Указаны в порядке правил. Серверные ограничения применяются отдельно.')
    if picked is None:break
    rule=rules[int(picked)]
    ui.print(rule['action']+' · '+rule['value']);ui.prompt('Enter — назад: ')


def stages(ui,operation=None):
 if operation is None:
  data=ui.read_payload('chain-list',{'node':None})
  if not data:return
  operation=select_managed(ui,data)
  if operation is None:return
 editing=False
 while True:
  data=ui.read_payload('chain-warp-status',{'operation':operation})
  if not data:return
  heading=' → '.join(ui.console.node_label(r['node']) for r in data['stages'])
  if not editing:
   repair=(data['stages'][0].get('youtube_path') or {}).get('repair_required')
   via=data['stages'][0].get('via_warp')
   links=[{'id':'link','label':'🛟 Связь между нодами · '+('отключить резерв IPv6, оставить WARP IPv4' if via=='auto' else 'добавить резерв IPv6 к WARP IPv4')}] if len(data['stages'])==2 and via in ('ipv4-only','auto') else []
   number=data['stages'][0].get('display',{}).get('number')
   title=('☁ СХЕМА 7' if number==7 else '🧪 ТЕСТ '+str(number) if number else '🧭 Каскад')+' · '+heading
   options=[{'id':'map','label':'🗺 Показать схему маршрута'},{'id':'edit','label':'⚙ Настроить WARP и резервы'}]+links
   if repair:options.append({'id':'youtube','label':'🔧 Передавать YouTube далее по каскаду'})
   options.extend([{'id':'probe','label':'🩺 Проверить IP и задержку' if data.get('intent')=='create' else '🩺 Задержка между нодами'},{'id':'details','label':'📋 Правила, история и пользователи'},{'id':'refresh','label':'🔄 Обновить сведения'}])
   action=ui.select_items(title,options,intro='\n'.join(route_card(data)))
   if action is None:return
   if action=='map':
    if ui.console.cursor_enabled():
     from report_cards import report
     report(ui,'🗺 '+heading,route_tree(data))
    else:
     ui.title('🗺 '+heading)
     ui.print('\n'.join(route_tree(data)))
     ui.prompt('Enter — назад: ')
    continue
   if action=='probe':route_checks(ui,data,operation);continue
   if action=='details':route_more(ui,data,operation);continue
   if action=='link':
    params={'operation':operation,'family':'ipv4-only' if via=='auto' else 'auto'}
    plan=ui.read_payload('chain-link-plan',params)
    if plan:
     ui.print('Меняется только WARP между этими нодами. Адрес назначения, выход YouTube и подписки сохраняются. В AUTO приоритет у IPv4, резерв — IPv6. Для каналов с повтором TLS путь выбирается при каждом новом соединении. Прямого обхода нет.')
     ui.print('⚠ Перезапустятся Xray и адаптер подписок на '+data['stages'][0]['node'].upper()+'. При ошибке проверки — откат.')
     ui.rpc('chain-link-set',{**params,'expected':plan['expected']},mutation=True)
    continue
   if action=='youtube':
    plan=ui.read_payload('chain-youtube-plan',{'operation':operation})
    if plan and plan['changed']:
     ui.print('YouTube этого каскада будет передаваться следующей ноде. WARP на входе, если выбран, сохраняет приоритет; прямые исключения и блокировки сохраняются. Явный выбор YouTube напрямую с входа будет заменён. Перезапустится Xray только входной ноды; при ошибке — откат.')
     ui.rpc('chain-youtube-set',{'operation':operation,'expected':plan['expected']},mutation=True)
    continue
   if action!='edit':continue
   editing=True
  ui.title('☁ Настройки WARP · '+heading)
  rows=data['stages']
  for row in rows:
   if row.get('next_node'):ui.print(row['node'].upper()+' → '+row['next_node'].upper()+': '+LINK_LABELS[row.get('via_warp','off')])
  active=any(r.get('reserve') for r in rows[:-1])
  for i,r in enumerate(rows[:-1]):
   pair=rows[i:i+2]
   warn_duplicate_youtube(ui,[v['node'] for v in pair],{v['node']:v['choice'] for v in pair if v['choice']},bool(r.get('reserve')))
  from warp_menu import region_label,region_choice
  end=rows[-1]
  mode=(end.get('choice') or {}).get('traffic')
  default=end.get('region_default')
  region_options=[]
  if mode in ('youtube','all'):
   region_options=[{'id':'geo-exit','label':'🌍 Регион выхода '+end['node'].upper()+' · '+region_label(end.get('region','auto'),default)}]
  selected=ui.select_items('Какую ступень изменить?',[{'id':r['node'],'label':stage_label(ui,r['node'],i,len(rows),r['choice'] if r['available'] else None,None if r['available'] else r['reason'])} for i,r in enumerate(rows)]+region_options+[{'id':'reserve','label':'🛟 Резерв YouTube на следующую ступень: '+('включён' if active else 'выключен')},{'id':'local-reserve','label':'🛟 Резерв WARP на выходной ноде: '+('включён' if rows[-1].get('reserve') else 'выключен')}])
  if selected is None:editing=False;continue
  if selected=='geo-exit':
   if default=='RU':ui.print('Схема 7 сохраняет приоритет RU между нодами. Здесь выбирается регион только внутри выходной ноды.')
   value=region_choice(ui,mode,end.get('region','auto'),default)
   if not value:continue
   params={'operation':operation,'region':value}
   p=ui.read_payload('chain-region-plan',params)
   if p and p.get('changed'):
    ui.print('Регион выхода '+end['node'].upper()+' · '+region_label(value,default))
    ui.print('Только этот каскад. Регион применяется к трафику, дошедшему до выхода. Правило имеет приоритет над местным резервом. Перезапустится Xray выходной ноды.')
    ui.rpc('chain-region-set',{**params,'expected':p['expected']},mutation=True)
   elif p:ui.print('Регион уже настроен.')
   continue
  if selected=='local-reserve':
   family=ui.select_items('Независимый запасной туннель WARP на '+rows[-1]['node'].upper(),[{'id':'ipv4-only','label':'IPv4'},{'id':'ipv6-only','label':'IPv6'},{'id':'auto','label':'AUTO'}])
   if family is None:continue
   params={'operation':operation,'enabled':not rows[-1].get('reserve',False),'family':family}
   p=ui.read_payload('chain-local-reserve-plan',params)
   if p:
    ui.print('⚠ Перезапустится Xray выходной ноды. Резерв охватывает выбранный трафик WARP этой ступени, включая режим «Весь трафик». Это резерв туннеля, не всей VPS; прямой обход не включается.')
    ui.rpc('chain-local-reserve-set',{**params,'expected':p['expected']},mutation=True)
   continue
  if selected=='reserve':
   target=rows[0]['node'] if len(rows)==2 else ui.select_items('Где настроить резерв на следующую ступень?',[{'id':r['node'],'label':ui.console.node_label(r['node'])+' → '+ui.console.node_label(rows[i+1]['node'])+' · '+('включён' if r.get('reserve') else 'выключен')} for i,r in enumerate(rows[:-1])])
   if target is None:continue
   current=next(r for r in rows if r['node']==target)
   params={'operation':operation,'node':target,'enabled':not current.get('reserve',False)}
   p=ui.read_payload('chain-reserve-plan',params)
   if p:
    ui.print('⚠ Перезапуск Xray ноды '+target.upper()+'. Новые соединения переключаются после обнаружения отказа; при отказе всех настроенных WARP прямого обхода нет.')
    ui.rpc('chain-reserve-set',{**params,'expected':p['expected']},mutation=True)
   continue
  row=next(r for r in rows if r['node']==selected)
  if not row['available']:ui.print(row['reason']);ui.prompt('Enter — назад: ');continue
  if data.get('intent')=='create' and row is rows[0] and row.get('reserve') and row['choice']['traffic']=='youtube':
   family=ui.select_items('YouTube · WARP на '+selected.upper()+' · резерв через '+rows[1]['node'].upper()+' сохранится',[
    {'id':'auto','label':'🔄 AUTO · переключать IPv4 и IPv6'},
    {'id':'ipv4-only','label':'Только IPv4'},
    {'id':'ipv6-only','label':'Только IPv6'}])
   value={'traffic':'youtube','family':family} if family else None
  else:value=stage_choice(ui,selected,row['choice'])
  if value is None:continue
  params={'operation':operation,'node':selected,'choice':value}
  p=ui.read_payload('chain-warp-plan',params)
  if not p:continue
  if not p['changed']:ui.print('✅ Уже настроено.');continue
  ui.print('⚠ Перезапустится основной Xray ноды '+selected.upper()+'. Активные соединения этой ноды могут прерваться. При ошибке применяется откат. Другие ступени сохраняются.')
  ui.rpc('chain-warp-set',{**params,'expected':p['expected']},mutation=True)


def transport_options(rows):
 labels=[r.get('label') or r['id'] for r in rows]
 names=[]
 for label in labels:
  parts=label.split(' • ')
  names.append(parts[2] if len(parts)==4 and 'ПРЯМОЙ' in parts[1] else label)
 return [{'id':r['id'],'label':name if names.count(name)==1 else label} for r,name,label in zip(rows,names,labels)]


def create(ui):
 data=ui.read_payload('chain-list',{'node':None})
 if not data:return
 if len(data['nodes'])<2:ui.print('Для каскада нужна ещё одна нода. Сначала добавьте её в «Ноды».');return
 entry=ui.select_items('📱 Куда подключится устройство?',[{'id':n,'label':ui.console.node_label(n)} for n in data['nodes']],
  intro='Создадим один каскад. Выберите вход, затем следующий сервер и выход в интернет. В конце можно добавить пользователей.')
 if entry is None:return
 info=ui.read_payload('chain-list',{'node':entry})
 if not info:return
 source=ui.select_items('🔌 Устройство → '+entry.upper(),transport_options(info['node']['sources']),intro='Как приложение подключится к первому серверу?')
 if source is None:return
 hops=[];used={entry};legs=[]
 while len(used)<min(len(data['nodes']),8):
  previous=hops[-1]['node'] if hops else entry
  peer=ui.select_items('🌍 Куда дальше из '+previous.upper()+'?',[{'id':n,'label':ui.console.node_label(n)} for n in data['nodes'] if n not in used],
   intro='Устройство → '+' → '.join(n.upper() for n in [entry]+[h['node'] for h in hops])+'. Можно закончить на следующей ноде или продолжить цепочку.')
  if peer is None:return
  remote=ui.read_payload('chain-list',{'node':peer})
  if not remote:return
  leg=previous.upper()+' → '+peer.upper()
  options=transport_options(remote['relay']['sources'])
  target=ui.select_items('🔌 '+leg,options,intro='Соединение между серверами. Транспорт может отличаться от входного.')
  if target is None:return
  legs.append(leg+' · '+next(r['label'] for r in options if r['id']==target))
  families=[{'id':'v4','label':'IPv4'}]
  if remote['relay']['ipv6']:
   if len(remote['relay']['ipv6'])==1:families[0]['label']='IPv4 · резерв IPv6 для прямого участка'
   families.append({'id':'v6','label':'IPv6 · резерв IPv4 для прямого участка'})
  family=ui.select_items('🌐 '+leg+' · какой адрес использовать первым?',families,intro='Это адрес следующего сервера.'+(' У него нет подтверждённого IPv6.' if not remote['relay']['ipv6'] else ''))
  if family is None:return
  ipv6=None
  if family=='v6':
   addresses=remote['relay']['ipv6']
   ipv6=addresses[0] if len(addresses)==1 else ui.select_items('IPv6 следующей ноды',[{'id':a,'label':a} for a in addresses])
   if ipv6 is None:return
  via=link_choice(ui,previous,peer)
  if via is None:return
  hops.append({'node':peer,'source':target,'family':family,'ipv6':ipv6,**({'via_warp':via} if via!='off' else {})});used.add(peer)
  if len(used)>=min(len(data['nodes']),8) or not ui.yes_no('Добавить ещё одну ноду?',False):break
 if not hops:return
 policies=creation_policies(ui,[entry]+[h['node'] for h in hops])
 if policies is None:return
 region='auto'
 mode=policies[hops[-1]['node']]['traffic']
 if mode in ('youtube','all'):
  from warp_menu import region_choice,region_label
  region=region_choice(ui,mode,suggest=remote['relay'].get('region_default','auto'))
  if not region:return
  ui.print('Регион выхода: '+region_label(region))
 name=ui.named_id('Название каскада, например «'+' — '.join(n.upper() for n in [entry]+[h['node'] for h in hops])+'»',[r['id'] for r in info['node']['managed']])
 users=[]
 if info['node'].get('users'):
  users=ui.select_items('Кому выдать каскад после проверки?',info['node']['users'],multiple=True,selected=(),intro='Можно никому. Прежние назначения и состояние доступа сохранятся.')
  if users is None:return
 route_summary(ui,entry,hops,policies)
 ui.print('Устройство → '+entry.upper()+' · '+next(r['label'] for r in transport_options(info['node']['sources']) if r['id']==source))
 for leg in legs:ui.print(leg)
 ui.print('Новых назначений пользователям · '+str(len(users))+'. Прежние назначения сохранятся.')
 if region!='auto':ui.print('Регион выхода · '+region_label(region))
 ui.print('⚠ Применение перезапустит службы участвующих нод. После внешнего теста подтвердите результат за 5 минут, иначе откат.')
 ui.rpc('chain-create',{'spec':{'name':name,'entry':entry,'source':source,'hops':hops,'warp':policies,**({'region':region} if region!='auto' else {}),**({'users':users} if users else {})}},mutation=True)

def operation_rows(chain,relay,local):
 """The old inventory also lists the local leg of newer managed chains."""
 from connection_policy import profile_id
 rows=[]
 retired={r['chain_operation'] for r in chain['operations']
          if r.get('state')=='removed' and r.get('chain_operation')}
 owned=set()
 for api,journal in [('chain',chain),('relay',relay)]:
  for item in journal['operations']:
   r=dict(item,api=api)
   r['nodes']=tuple(r.get('nodes') or (local,r.get('peer','?')))
   if api=='chain' and r.get('operation') in retired:r['state']='removed'
   rows.append(r)
   if api=='chain' and r['state']=='committed':
    if r['intent']=='create':owned.add((r['nodes'][0],profile_id(r['name'])))
    elif r.get('profile'):owned.add((r['nodes'][0],r['profile']))
 available={r['id'] for r in relay.get('managed',[]) if relay.get('primary')}
 for r in rows:
  r['retry']=(r['api']=='chain' and r['state']=='committed' and r['intent']=='create'
              and r.get('assignment_state') in ('pending','needs_retry'))
  r['pending']=r['retry'] or r['state'] not in ('committed','rolled_back','removed')
  r['removable']=(r['intent']=='create' and r['state']=='committed' and not r['retry']
                  and (r['api']=='chain' or (r['name'] in available and (local,profile_id(r['name'])) not in owned)))
 return rows


def operation_title(row,label=None):
 what={'create':'Создание','remove':'Удаление','adopt':'Управление WARP'}.get(row['intent'],'Изменение')
 state={'committed':'применено','awaiting_acceptance':'ждёт проверки','rolled_back':'отменено',
        'removed':'удалено','preparing':'подготовка'}.get(row['state'],'требует проверки')
 if row['retry']:state='осталось назначить пользователей'
 return what+' · '+state+' · '+(label or row['name'])


def route_text(row):
 return ' → '.join(n.upper() for n in row['nodes'])


def describe_result(ui,row):
 """Describe the actual receipt. A successful command can still require a test."""
 import time
 state=row.get('state')
 if not state:return False
 if row.get('nodes'):ui.print('🔗 '+route_text(row))
 if row.get('name'):ui.print('Каскад · '+row['name'])
 if state=='awaiting_acceptance':
  left=max(0,int((row.get('deadline') or 0)-time.time()))
  if not left:
   ui.print('⚠ Срок проверки истёк. Проверьте результат отката в «Каскады → 3».')
   return True
  ui.print('⏳ До автоматического отката · '+str(left)+' с')
  if row.get('intent')=='remove':
   ui.print('Обновите подписку. Убедитесь, что выбранный каскад исчез, а остальные подключения работают.')
  elif row.get('intent')=='create' and row.get('nodes') and 'assignment_state' in row:
   ui.print('Нового профиля в подписке ещё нет. Откройте «Каскады → 3», выберите его и нажмите «Проверить до публикации».')
   ui.print('После проверки выберите «Сохранить и опубликовать» или отмените создание.')
   return True
  else:
   ui.print('Обновите подписку. Проверьте этот каскад и прежние подключения на устройстве.')
  ui.print('Если всё работает, откройте «Каскады → 3», выберите изменение и подтвердите проверку.')
 elif state=='committed':
  if row.get('assignment_state') in ('pending','needs_retry'):
   ui.print('⚠ Каскад сохранён. В «Каскады → 3» повторите назначение пользователей.')
  elif row.get('assignment_state')=='assigned' and row.get('intent')=='create':
   from connection_policy import profile_id
   ui.print('✅ Каскад сохранён. Назначений подтверждено · '+str(row['assignment_count']))
   users=ui.read_payload('users-list')
   if isinstance(users,list):
    profile=profile_id(row['name'])
    recipients=[u['name']+('' if u['enabled'] else ' (доступ выключен)') for u in users
                if u.get('role')!='owner' and profile in u['profiles']]
    if recipients:
     ui.print('👥 Кому назначен · '+', '.join(recipients[:5]))
     if len(recipients)>5:ui.print('Ещё · '+str(len(recipients)-5)+'. Полный список в карточке каскада.')
   ui.print('Обновите подписку в приложении, чтобы увидеть новый профиль.')
  elif row.get('intent')=='create':
   ui.print('✅ Каскад сохранён. Теперь обновите подписку и проверьте его на устройстве.')
  else:ui.print('✅ Изменение сохранено.')
 elif state=='removed':ui.print('✅ Удаление подтверждено.')
 elif state=='rolled_back':ui.print('↩ Изменение отменено.')
 else:ui.print('⚠ Завершение не подтверждено. Проверьте состояние в «Каскады → 3».')
 return True


def history_lines(rows,profiles):
 from connection_policy import profile_id
 labels={}
 for p in profiles:
  if p.get('kind')!='cascade' or not p.get('menu'):continue
  m=p['menu']
  test=m.get('test_number')
  prefix=('Схема 7' if test==7 else 'Тест '+str(test))+' · ' if test else ''
  labels[p['id']]=prefix+m['transport']+' · '+m['family']
 lines=[]
 for r in sorted(rows,key=lambda r:r.get('deadline') or 0,reverse=True):
  label=None
  if r['state']=='committed':
   key=profile_id(r['name']) if r['intent']=='create' else r.get('profile')
   label=labels.get(key)
  lines.append(operation_title(r,label))
 return lines


def check_before_publish(ui,row):
 import chain_management as chains
 import subprocess
 from operator_console import waiting_call
 try:
  result=waiting_call(lambda:chains.check_pending(row['operation']),'Проверяю каскад с входной ноды')
 except (ValueError,RuntimeError,KeyError,OSError,subprocess.SubprocessError):
  ui.print('⚠ Проверка не прошла. Профиль не опубликован. Повторите проверку или отмените создание.')
  return False
 ui.print('✅ TCP, HTTPS и DNS по UDP прошли с входной ноды.')
 ui.print('Выход для обычного сайта · '+('WARP ' if result['warp'] else '')+result['exit'].upper())
 if result['video']:ui.print('YouTube, изображения и API отвечают.')
 return True


def pending_action(ui,row):
 import time
 deadline=row.get('deadline') or 0
 choices=[{'id':'keep','label':'← Вернуться без изменений'}]
 intro=operation_title(row)
 staged=row.get('api')=='chain' and row.get('intent')=='create' and not row['retry']
 if row['retry']:
  choices.append({'id':'accept','label':'👥 Повторить назначение пользователей'})
 else:
  if row['state']=='awaiting_acceptance' and deadline>time.time():
   intro+='\nОсталось '+str(int(deadline-time.time()))+' с.'
   if staged:
    intro+=' Профиль пока скрыт. Проверка запустит временный клиент на входной ноде.'
    choices.append({'id':'check','label':'🔎 Проверить до публикации'})
   else:
    intro+=' Проверьте подключения и обновление подписки на устройстве.'
    choices.append({'id':'accept','label':'✅ Проверил на устройстве, сохранить'})
  elif row['state']=='awaiting_acceptance':
   intro+='\nСрок подтверждения истёк. Проверьте результат отката.'
  intro+='\nВосстановление сверит состояние нод и может отменить незавершённое изменение.'
  choices.append({'id':'recover','label':'↩ Отменить создание' if staged and row['state']=='awaiting_acceptance' else '🛠 Восстановить согласованное состояние'})
 choice=ui.select_items(route_text(row),choices,intro=intro)
 if not any(c['id']==choice for c in choices):return
 if choice=='check':
  if not check_before_publish(ui,row):return
  if time.time()>=deadline:
   ui.print('Срок истёк. Проверьте результат отката.');return
  choice=ui.select_items('Проверка прошла',[{'id':'keep','label':'← Вернуться без публикации'},
        {'id':'accept','label':'✅ Сохранить и опубликовать'}],
        intro='До отката · '+str(int(deadline-time.time()))+' с. После сохранения обновите подписку на устройстве.')
  if choice!='accept' or time.time()>=deadline:return
 if choice not in ('recover','accept'):return
 params={'operation':row['operation']}
 if choice=='accept':params['external_tested']=True
 ui.rpc(row['api']+'-'+choice,params,mutation=True)


def remove_selected(ui,rows,local):
 from connection_policy import profile_id
 entry=rows[0]['nodes'][0]
 catalog=ui.read_payload('connections-list',node=None if entry==local else entry)
 if not catalog:return
 matches={profile_id(r['name']):r for r in rows}
 if len(matches)!=len(rows):
  ui.print('⚠ Найдены повторяющиеся записи. Удаление недоступно.');return
 variants=[p for p in catalog.get('profiles',[]) if p.get('kind')=='cascade' and p['id'] in matches]
 selected=select_profile(ui,variants,False,intro='Выберите каскад для проверки перед удалением.')
 if selected is None:return
 record=matches[selected]
 profile=next(p for p in variants if p['id']==selected)
 if profile.get('assigned_users')!=[]:
  ui.print('🔒 Удаление недоступно. Проверьте назначения в «Настроить каскад → Пользователи подключения».');return
 choice=ui.select_items('Удалить каскад?',[
  {'id':'keep','label':'← Оставить каскад'},
  {'id':'remove','label':'🗑 Перейти к подтверждению удаления'}],
  intro=route_text(record)+'\n'+profile['title']+'\n'+record['name']+
        '\nИзменятся подписки. Возможен перезапуск Xray. После удаления проверьте подписку и вернитесь в пункт 3.')
 if choice=='remove':ui.rpc(record['api']+'-remove',{'id':record['name']},mutation=True)


def operations_menu(ui):
 import json
 from pathlib import Path
 from report_cards import report
 local=json.loads(Path('/etc/dkbox2/management.json').read_text())['node']
 while True:
  chain=ui.read_payload('chain-list',{'node':None})
  relay=ui.read_payload('relay-list',{'peer':None})
  if not all(isinstance(d,dict) and isinstance(d.get('operations'),list) for d in (chain,relay)):
   ui.print('⚠ Не удалось прочитать оба журнала каскадов. Изменения недоступны.');return
  rows=operation_rows(chain,relay,local)
  pending=[r for r in rows if r['pending']]
  active=[r for r in rows if r['removable'] or r['retry']]
  adopted=sum(r['intent']=='adopt' and r['state']=='committed' for r in rows)
  intro=['⏳ Требуют внимания · '+str(len(pending)) if pending else '✅ Незавершённых изменений нет.',
         'Созданы мастером · '+str(len(active))+' (только записи журнала)']
  if adopted:intro.append('Управление WARP для прежних каскадов · '+str(adopted))
  if pending:intro.append('Сначала завершите изменения. До этого удаление недоступно.')
  else:intro.append('Все каскады и пользователи — в пункте 2.')
  choices=[{'id':str(i),'label':'⏳ '+route_text(r)+' · '+operation_title(r)} for i,r in enumerate(pending)]
  choices.append({'id':'history','label':'📋 История по направлениям'})
  if active and not pending:choices.append({'id':'remove','label':'🗑 Выбрать каскад для удаления'})
  action=ui.select_items('📋 Изменения каскадов',choices,intro='\n'.join(intro))
  if action is None:return
  if action.isdigit():
   pending_action(ui,pending[int(action)]);continue
  source=rows if action=='history' else active
  if not source:ui.print('Записей пока нет.');continue
  registered=set(chain.get('nodes',[]))
  archive={route_text(r) for r in source if registered and not set(r['nodes'])<=registered}
  routes=sorted({route_text(r) for r in source},key=lambda d:(d in archive,d))
  route=ui.select_items('История изменений' if action=='history' else 'Удаление · выберите направление',
                         [{'id':d,'label':d+' · '+str(sum(route_text(r)==d for r in source))+(' · архив' if d in archive else '')} for d in routes])
  if route is None:continue
  subset=[r for r in source if route_text(r)==route]
  if action=='history':
   entry=subset[0]['nodes'][0]
   catalog={} if route in archive else ui.read_payload('connections-list',node=None if entry==local else entry)
   report(ui,'📋 История · '+route,history_lines(subset,(catalog or {}).get('profiles',[])))
  elif action=='remove' and not pending:
   if route in archive:ui.print('⚠ В маршруте есть незарегистрированная нода. Удаление недоступно.');continue
   remove_selected(ui,subset,local)


def configure(ui,nodes,local):
 import subprocess
 from connection_menu import card,catalog_rows
 directions={};missing=[]
 for entry in sorted(set(nodes)):
  node=None if entry==local else entry
  try:catalog=ui.read_payload('connections-list',node=node)
  except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):catalog=None
  if not catalog or not isinstance(catalog.get('profiles'),list):
   missing.append(entry.upper());continue
  for row in catalog_rows(catalog['profiles']):
   if row['kind']=='cascade':
    directions.setdefault((entry,row['menu']['direction']),[]).append(row)
 warning='Не удалось проверить · '+', '.join(missing) if missing else ''
 if not directions:
  if warning:ui.print(warning)
  ui.print('На доступных нодах каскадов нет. Создайте один в пункте 1 или выберите набор в пункте 5.');return
 keys=sorted(directions)
 choices=[{'id':str(i),'label':k[1]+' · '+str(len(directions[k]))} for i,k in enumerate(keys)]
 while True:
  pick=ui.select_items('⚙ Какой каскад настроить?',choices,
   intro='Вход → выход · число каскадов. Дальше можно выбрать пользователей, WARP или маршрут YouTube.'+('\n⚠ '+warning if warning else ''))
  if pick is None:return
  key=keys[int(pick)]
  selected=select_profile(ui,directions[key],False)
  if selected is not None:
   return card(ui,selected,None if key[0]==local else key[0])


def view(ui):
 while True:
  ui.title('🔀 Каскады',section='cascades_home')
  ui.menu('1. ➕ Создать один каскад вручную\n2. ⚙️ Выбрать и настроить каскад\n3. 📋 Изменения и удаление каскадов\n4. 🧭 Путь трафика, WARP и резервы\n5. 🔁 Добавить недостающие каскады для ноды\n6. ☁ Создать каскады WARP по схеме 1–7\n0. Назад · M. Главное меню')
  choice=ui.prompt()
  if choice=='0':return
  if choice=='1':create(ui)
  elif choice in ('5','6'):
   import cascade_enrollment
   if choice=='6':cascade_enrollment.menu(ui,warp_only=True)
   else:cascade_enrollment.menu(ui)
  elif choice=='2':
   data=ui.read_payload('chain-list',{'node':None})
   if not data:continue
   # Use the same restricted peer channel even for RU; resolve local identity.
   from pathlib import Path
   import json
   local=json.loads(Path('/etc/dkbox2/management.json').read_text())['node']
   configure(ui,data['nodes'],local)
  elif choice=='3':operations_menu(ui)
  elif choice=='4':stages(ui)

def youtube(ui,identifier,node):
 status=ui.read_payload('youtube-status',node=node)
 rows=[r for r in (status or {}).get('cascades',[]) if r['profile_id']==identifier]
 if not status or not status.get('supported') or len(rows)!=1:
  ui.print('Для этого каскада индивидуальный маршрут YouTube сейчас недоступен. Общие правила не изменены.');return
 if rows[0].get('warp_locked'):
  ui.print('Маршрут пересекается с WARP. Выберите «Настроить WARP и резервы» в этом каскаде.');return
 row=rows[0];labels={'ru':'выход в интернет с '+ui.console.node_label(node),'relay':'передать следующей ноде','inherit':'по общему правилу'}
 ui.print('Сейчас: '+labels[row['override']]+' · по правилам: '+labels[row['effective']])
 mode=ui.select_items('Маршрут YouTube только этого каскада',[{'id':k,'label':v} for k,v in labels.items()])
 if mode is None:return
 params={'cascade':row['id'],'mode':mode}
 plan=ui.rpc('youtube-cascade-plan',params,node=node)
 if plan and plan.get('ok'):
  ui.print('⚠ Изменение требует перезапуска Xray входной ноды.')
  ui.rpc('youtube-cascade-set',params,node=node,mutation=True)


def existing_stages(ui,entry,profile):
 """Edit the actual existing route; no user-selected exit or hidden writes."""
 data=ui.read_payload('warp-existing-resolve',{'entry':entry,'profile':profile})
 if not data:return
 nodes=[entry,data['exit']]
 original={entry:data['choice'],data['exit']:{'traffic':'off','family':'node'}}
 values={n:dict(v) for n,v in original.items()};reserve=False
 while True:
  ui.title('☁ WARP · '+' → '.join(ui.console.node_label(n) for n in nodes))
  ui.print('Только этот каскад. При выборе WARP на входе трафик выйдет через WARP '+ui.console.node_label(entry)+'. Остальные запросы идут дальше по правилам каскада.')
  rows=[{'id':n,'label':stage_label(ui,n,i,len(nodes),values[n])} for i,n in enumerate(nodes)]
  warn_duplicate_youtube(ui,nodes,values,reserve)
  rows.append({'id':'reserve','label':'🛟 Резерв YouTube '+nodes[0].upper()+' WARP → '+nodes[1].upper()+' WARP: '+('включён' if reserve else 'выключен')})
  selected=ui.select_items('Настройки ступеней',rows+[{'id':'apply','label':'💾 Применить изменения'},{'id':'reset','label':'↩ Сбросить изменения'}],intro='Изменения вступят в силу только после применения и подтверждения.')
  if selected is None:return
  if selected=='reset':values={n:dict(v) for n,v in original.items()};reserve=False;continue
  if selected=='reserve':
   reserve=not reserve
   if reserve:
    values[entry]['traffic']='youtube'
    if values[nodes[1]]['traffic']=='off':values[nodes[1]]['traffic']='youtube'
    ui.print('YouTube: основной WARP входа, резерв WARP выхода. При отказе обоих обход напрямую не включается. Действующие соединения могут потребовать переподключения.')
   continue
  if selected in nodes:
   value=stage_choice(ui,selected,values[selected])
   if value is not None:values[selected]=value
   continue
  if reserve and (values[entry]['traffic']!='youtube' or values[nodes[1]]['traffic'] not in ('youtube','all')):
   ui.print('Резерв требует YouTube на входе и WARP для YouTube на выходе. Исправьте выбор или отключите резерв.');continue
  if values==original and not reserve:ui.print('Изменений нет.');continue
  fresh=ui.read_payload('warp-existing-resolve',{'entry':entry,'profile':profile})
  if not fresh:return
  if fresh['expected']!=data['expected'] or fresh['exit']!=data['exit']:
   ui.print('Каскад изменился. Откройте настройки заново.');return
  ui.print('Будут изменены только настройки этого каскада:')
  for i,n in enumerate(nodes):ui.print(stage_label(ui,n,i,len(nodes),values[n]))
  ui.print('⚠ Для первого независимого изменения будет подготовлен отдельный межсерверный доступ и перезапущен Xray обеих нод. Активные соединения могут прерваться. Клиентские UUID и подписки сохраняются. После проверки подтвердите результат за 5 минут; иначе откат.')
  ui.rpc('warp-existing-adopt',{'entry':entry,'profile':profile,'exit':data['exit'],'expected':data['expected'],'choices':values,**({'reserve':True} if reserve else {})},mutation=True)
  return


def warn_duplicate_youtube(ui,nodes,values,reserve=False):
 if reserve:return
 previous=None
 for node in nodes:
  if values.get(node,{}).get('traffic') in ('youtube','all'):
   if previous:
    ui.print('⚠ YouTube уже выходит через WARP на '+previous.upper()+'. Правило на '+node.upper()+' не добавляет резервирование. Для переключения включите «Резерв YouTube».')
   else:previous=node
