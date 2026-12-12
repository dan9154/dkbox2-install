"""Central cascade workspace. Reading and cancelling never applies a change."""
LINK_LABELS={'off':'напрямую','node':'через WARP · режим ноды','ipv4-only':'через WARP IPv4','ipv6-only':'через WARP IPv6','auto':'через WARP AUTO'}


def link_choice(ui,entry,peer):
 ui.print('Этот выбор меняет только путь до следующей ноды. Выход YouTube и остальных сайтов настраивается отдельно по ступеням.')
 return ui.select_items('Как соединить '+entry.upper()+' → '+peer.upper()+'?', [{'id':k,'label':v} for k,v in LINK_LABELS.items()])


def route_summary(ui,entry,hops,policies):
 ui.title('📋 Маршрут перед созданием')
 previous=entry
 for hop in hops:
  ui.print(previous.upper()+' → '+hop['node'].upper()+': '+LINK_LABELS[hop.get('via_warp','off')]+' на '+previous.upper()+', адрес следующей ноды '+{'v4':'IPv4','v6':'IPv6'}[hop['family']])
  previous=hop['node']
 from warp_menu import TRAFFIC
 for node,value in policies.items():ui.print(node.upper()+': '+TRAFFIC[value['traffic']])
 ui.print('Правила Direct/Block сохраняются. При отказе межсерверного WARP прямого обхода нет. Полный маршрут нужно проверить до принятия.')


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
 labels={'off':'WARP выключен','youtube':'YouTube через WARP','all':'весь разрешённый трафик через WARP'}
 while True:
  ui.title('☁ WARP по ступеням · '+' → '.join(n.upper() for n in nodes))
  ui.print('Выход через WARP завершает маршрут этого трафика. Остальное идёт дальше по каскаду. Независимые выходы IPv4/IPv6/AUTO должны быть подготовлены на выбранной ноде.')
  warn_duplicate_youtube(ui,nodes,values)
  picked=ui.select_items('Настройте нужные ступени',[{'id':'stage:'+n,'label':ui.console.node_label(n)+' · '+labels[values[n]['traffic']]} for n in nodes]+[{'id':'done','label':'✅ Продолжить с этими настройками'}])
  if picked is None:return None
  if picked=='done':return values
  node=picked.removeprefix('stage:');selected=stage_choice(ui,node,values[node])
  if selected is not None:values[node]=selected


def stages(ui,operation=None):
 if operation is None:
  data=ui.read_payload('chain-list',{'node':None})
  if not data:return
  removed={r.get('chain_operation') for r in data['operations'] if r['state']=='removed'}
  rows=[r for r in data['operations'] if r['state']=='committed' and r.get('intent') in ('create','adopt') and r['operation'] not in removed]
  operation=ui.select_items('☁ Выберите каскад',[{'id':r['operation'],'label':r['name']+' · '+' → '.join(n.upper() for n in r['nodes'])} for r in rows])
  if operation is None:return
 while True:
  data=ui.read_payload('chain-warp-status',{'operation':operation})
  if not data:return
  ui.title('☁ WARP · '+data['name']);ui.print(data['scope'])
  from warp_menu import TRAFFIC,MODES
  rows=data['stages']
  for row in rows:
   if row.get('next_node'):ui.print(row['node'].upper()+' → '+row['next_node'].upper()+': '+LINK_LABELS[row.get('via_warp','off')])
  active=any(r.get('reserve') for r in rows[:-1])
  for i,r in enumerate(rows[:-1]):
   pair=rows[i:i+2]
   warn_duplicate_youtube(ui,[v['node'] for v in pair],{v['node']:v['choice'] for v in pair if v['choice']},bool(r.get('reserve')))
  selected=ui.select_items('Какую ступень изменить?',[{'id':r['node'],'label':ui.console.node_label(r['node'])+' · '+(TRAFFIC[r['choice']['traffic']]+' · '+('как у ноды' if r['choice']['family']=='node' else MODES[r['choice']['family']]) if r['available'] else r['reason'])} for r in rows]+[{'id':'reserve','label':'🛟 Резерв между ступенями: '+('включён' if active else 'выключен')},{'id':'local-reserve','label':'🛟 Резерв WARP на выходной ноде: '+('включён' if rows[-1].get('reserve') else 'выключен')}])
  if selected is None:return
  if selected=='local-reserve':
   family=ui.select_items('Независимый запасной туннель WARP на '+rows[-1]['node'].upper(),[{'id':'ipv4-only','label':'IPv4'},{'id':'ipv6-only','label':'IPv6'},{'id':'auto','label':'AUTO'}])
   if family is None:continue
   params={'operation':operation,'enabled':not rows[-1].get('reserve',False),'family':family}
   p=ui.read_payload('chain-local-reserve-plan',params)
   if p:
    ui.print('⚠ Перезапустится Xray выходной ноды. Это резерв туннеля, не резерв всей VPS. Прямого обхода YouTube нет.')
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
  value=stage_choice(ui,selected,row['choice'])
  if value is None:continue
  params={'operation':operation,'node':selected,'choice':value}
  p=ui.read_payload('chain-warp-plan',params)
  if not p:continue
  if not p['changed']:ui.print('✅ Уже настроено.');continue
  ui.print('⚠ Перезапустится основной Xray ноды '+selected.upper()+'. Активные соединения этой ноды могут прерваться. При ошибке применяется откат. Другие ступени сохраняются.')
  ui.rpc('chain-warp-set',{**params,'expected':p['expected']},mutation=True)


def create(ui):
 data=ui.read_payload('chain-list',{'node':None})
 if not data:return
 entry=ui.select_items('Входная нода — куда подключится клиент',[{'id':n,'label':ui.console.node_label(n)} for n in data['nodes']])
 if entry is None:return
 info=ui.read_payload('chain-list',{'node':entry})
 if not info:return
 source=ui.select_items('Транспорт клиента до входной ноды',info['node']['sources'])
 if source is None:return
 hops=[];used={entry}
 while len(used)<min(len(data['nodes']),8):
  peer=ui.select_items('Следующая нода',[{'id':n,'label':ui.console.node_label(n)} for n in data['nodes'] if n not in used])
  if peer is None:return
  remote=ui.read_payload('chain-list',{'node':peer})
  if not remote:return
  target=ui.select_items('Транспорт между нодами до '+peer.upper(),remote['relay']['sources'])
  if target is None:return
  families=[{'id':'v4','label':'IPv4'}]
  if remote['relay']['ipv6']:families.append({'id':'v6','label':'IPv6 — требуется работающий маршрут'})
  family=ui.select_items('Семейство соединения до '+peer.upper(),families)
  if family is None:return
  ipv6=None
  if family=='v6':
   ipv6=ui.select_items('IPv6 следующей ноды',[{'id':a,'label':a} for a in remote['relay']['ipv6']])
   if ipv6 is None:return
  previous=hops[-1]['node'] if hops else entry
  via=link_choice(ui,previous,peer)
  if via is None:return
  hops.append({'node':peer,'source':target,'family':family,'ipv6':ipv6,**({'via_warp':via} if via!='off' else {})});used.add(peer)
  ui.print('Маршрут: '+' → '.join(n.upper() for n in [entry]+[h['node'] for h in hops]))
  if len(used)>=min(len(data['nodes']),8) or not ui.yes_no('Добавить ещё одну ноду?',False):break
 if not hops:return
 policies=creation_policies(ui,[entry]+[h['node'] for h in hops])
 if policies is None:return
 route_summary(ui,entry,hops,policies)
 name=ui.named_id('Название каскада',[r['id'] for r in info['node']['managed']])
 users=[]
 if info['node'].get('users'):
  users=ui.select_items('Кому выдать каскад после проверки?',info['node']['users'],multiple=True,selected=(),intro='Можно никому. Прежние назначения и состояние доступа сохранятся.')
  if users is None:return
 ui.print('Профиль создаётся на входной ноде '+entry.upper()+'. Назначения прежних пользователей не меняются.')
 ui.print('⚠ Применение перезапустит службы участвующих нод. После внешнего теста подтвердите результат за 5 минут, иначе откат.')
 ui.rpc('chain-create',{'spec':{'name':name,'entry':entry,'source':source,'hops':hops,'warp':policies,**({'users':users} if users else {})}},mutation=True)

def view(ui):
 while True:
  ui.title('🔀 Каскады · управление с главной')
  ui.menu('1. ➕ Создать каскад с любой входной нодой\n2. ⚙️ Существующие каскады и их настройки\n3. 📋 Подтверждение, восстановление и удаление\n4. ☁ WARP по ступеням каскада\n0. Назад · M. Главное меню')
  choice=ui.prompt()
  if choice=='0':return
  if choice=='1':create(ui)
  elif choice=='2':
   data=ui.read_payload('chain-list',{'node':None})
   if not data:continue
   entry=ui.select_items('Где находится вход каскада?',[{'id':n,'label':ui.console.node_label(n)} for n in data['nodes']])
   if entry is None:continue
   # Use the same restricted peer channel even for RU; resolve local identity.
   from pathlib import Path
   import json
   local=json.loads(Path('/etc/dkbox2/management.json').read_text())['node']
   node=None if entry==local else entry
   catalog=ui.read_payload('connections-list',node=node)
   if not catalog:continue
   rows=[r for r in catalog.get('profiles',[]) if r['kind']=='cascade']
   selected=ui.select_items('Выберите каскад',[{'id':r['id'],'label':r['title']} for r in rows])
   if selected is not None:
    from connection_menu import card
    card(ui,selected,node)
  elif choice=='3':ui.relay_menu()
  elif choice=='4':stages(ui)

def youtube(ui,identifier,node):
 status=ui.read_payload('youtube-status',node=node)
 rows=[r for r in (status or {}).get('cascades',[]) if r['profile_id']==identifier]
 if not status or not status.get('supported') or len(rows)!=1:
  ui.print('Для этого каскада индивидуальный маршрут YouTube сейчас недоступен. Общие правила не изменены.');return
 row=rows[0];labels={'ru':'через входную RU','relay':'через выход каскада','inherit':'по общему правилу'}
 ui.print('Сейчас: '+labels[row['override']]+'; фактически: '+labels[row['effective']])
 mode=ui.select_items('Маршрут YouTube только этого каскада',[{'id':k,'label':v} for k,v in labels.items()])
 if mode is None:return
 params={'cascade':row['id'],'mode':mode}
 plan=ui.rpc('youtube-cascade-plan',params,node=node)
 if plan and plan.get('ok'):
  ui.print('⚠ Изменение требует перезапуска Xray входной ноды.')
  ui.rpc('youtube-cascade-set',params,node=node,mutation=True)


def existing_stages(ui,entry,profile):
 """Edit the actual existing route; no user-selected exit or hidden writes."""
 from warp_menu import TRAFFIC,MODES
 data=ui.read_payload('warp-existing-resolve',{'entry':entry,'profile':profile})
 if not data:return
 nodes=[entry,data['exit']]
 original={entry:data['choice'],data['exit']:{'traffic':'off','family':'node'}}
 values={n:dict(v) for n,v in original.items()};reserve=False
 while True:
  ui.title('☁ WARP · '+' → '.join(ui.console.node_label(n) for n in nodes))
  ui.print('Только этот каскад. Выход через WARP на RU/входе завершает маршрут выбранного трафика; остальные запросы идут на следующую ступень.')
  rows=[{'id':n,'label':ui.console.node_label(n)+' · '+TRAFFIC[values[n]['traffic']]+' · '+('как у ноды' if values[n]['family']=='node' else MODES[values[n]['family']])} for n in nodes]
  warn_duplicate_youtube(ui,nodes,values,reserve)
  rows.append({'id':'reserve','label':'🛟 Резерв YouTube '+nodes[0].upper()+' WARP → '+nodes[1].upper()+' WARP: '+('включён' if reserve else 'выключен')})
  selected=ui.select_items('Настройки ступеней',rows+[{'id':'apply','label':'✅ Применить изменения'},{'id':'reset','label':'↩ Сбросить изменения'}],intro='Изменения вступят в силу только после применения и подтверждения.')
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
  for n in nodes:ui.print(ui.console.node_label(n)+': '+TRAFFIC[values[n]['traffic']]+'; '+('как у ноды' if values[n]['family']=='node' else MODES[values[n]['family']]))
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
