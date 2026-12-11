"""Pure two-node WARP policy with a private exit identity per cascade.

No files, RPC, service changes or automatic migration. Callers must stage both
nodes and durably coordinate activation/rollback before publishing a candidate.
Only an unambiguous single-hop VLESS route is accepted. AUTO balancers keep
their strategy, fallback and observation. Nested chains need another adapter.
"""
import copy
import hashlib
import json
import uuid
import warp_profiles as profiles

FAMILIES=('node','ipv4-only','ipv6-only','auto')
# Each non-node slot must be a separately provisioned/verified WARP identity.
# Merely generating a SOCKS outbound is NOT proof that this slot exists.
PORTS={'node':19492,'ipv4-only':19640,'ipv6-only':19660,'auto':19680}

def digest(value):
 return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def policy(value):
 if not isinstance(value,dict) or set(value)!={'traffic','family'}:raise ValueError('Нужны трафик и семейство WARP')
 if value['traffic'] not in profiles.MODES or value['family'] not in FAMILIES:raise ValueError('Неизвестный режим WARP')
 return dict(value)

def _routes(config,emails):
 rows=[]
 for r in config.get('routing',{}).get('rules',[]):
  if set(r.get('user',[])) & set(emails) and not r.get('domain') and not r.get('ip'):
   if set(r)-{'type','ruleTag','user','network','outboundTag','balancerTag'} or not set(r['user'])<=set(emails) or r.get('network','tcp,udp')!='tcp,udp' or bool(r.get('outboundTag'))==bool(r.get('balancerTag')):
    raise ValueError('Каскаду нужна отдельная однозначная маршрутная запись')
   rows.append(r)
 users=[u for r in rows for u in r['user']]
 if set(users)!=set(emails) or len(users)!=len(set(users)) or len({(r.get('outboundTag'),r.get('balancerTag')) for r in rows})!=1:
  raise ValueError('Нужны однозначные маршруты всех учётных записей выбранного каскада')
 return rows

def _route(config,emails):return _routes(config,emails)[0]

def _selected(config,route):
 balancer=None
 if route.get('outboundTag'):
  tags=[route['outboundTag']];selected=tags
 else:
  rows=[b for b in config.get('routing',{}).get('balancers',[]) if b['tag']==route['balancerTag']]
  if len(rows)!=1:raise ValueError('Неоднозначная AUTO-группа')
  balancer=rows[0]
  selected=[o['tag'] for o in config['outbounds'] if any(o['tag'].startswith(s) for s in balancer.get('selector',[]))]
  tags=list(dict.fromkeys(selected+([balancer['fallbackTag']] if balancer.get('fallbackTag') else [])))
  if config.get('burstObservatory'):raise ValueError('Для burstObservatory нужен отдельный адаптер')
  if not selected:raise ValueError('Пустая AUTO-группа')
 known={o['tag']:o for o in config['outbounds']}
 if len(known)!=len(config['outbounds']):raise ValueError('Повторы меток выходов')
 for tag in list(tags):
  o=known.get(tag,{})
  if o.get('protocol')=='freedom':
   via=o.get('proxySettings',{}).get('tag') or o.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy')
   if not via or known.get(via,{}).get('protocol')!='vless':raise ValueError('Выход не является одношаговым каскадом')
   if via not in tags:tags.append(via)
 rows=[o for o in config['outbounds'] if o['tag'] in tags]
 if not rows or len(rows)!=len(tags) or any(o['protocol'] not in ('vless','freedom') for o in rows):
  raise ValueError('Поддерживается одношаговый VLESS-каскад')
 ids=set()
 for out in rows:
  if out['protocol']=='freedom':continue
  if out.get('proxySettings') or out.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy'):
   raise ValueError('Вложенная цепочка требует отдельной схемы назначения WARP')
  peers=out.get('settings',{}).get('vnext',[])
  if len(peers)!=1 or len(peers[0].get('users',[]))!=1:raise ValueError('Неоднозначный межсерверный доступ')
  ids.add(peers[0]['users'][0]['id'])
 if len(ids)!=1:raise ValueError('Выходы AUTO используют разные доступы: нужна явная миграция')
 return rows,balancer,selected,ids.pop()

def _outbound(family):
 return {'tag':'dkbox-warp-slot-'+family,'protocol':'socks',
         'settings':{'servers':[{'address':'127.0.0.1','port':PORTS[family]}]}}

def _assign(config,catalog,profile,choice,marker):
 """Reuse the existing conservative guard/direct ordering checks."""
 candidate=profiles.candidate(config,catalog,profile,choice['traffic'])
 for r in candidate['routing']['rules']:
  if r.get('ruleTag')==profiles.tag(profile):
   r['ruleTag']=marker
   if choice['family']!='node':
    out=_outbound(choice['family']);known=[o for o in candidate['outbounds'] if o['tag']==out['tag']]
    if known and known!=[out]:raise ValueError('WARP-выход изменён вне управления')
    if not known:candidate['outbounds'].append(out)
    r['outboundTag']=out['tag']
 return candidate

def prepare(entry_config,exit_config,catalog,profile,entry_policy,exit_policy,identity=None):
 """Return private candidate pair + integrity-bound receipt, never live apply.

 The exit config must come from the authenticated inventory of the node that
 owns the selected VLESS peer. This function cannot establish network ownership.
 """
 ep,xp=policy(entry_policy),policy(exit_policy)
 emails=profiles.identities(entry_config,catalog,profile)
 if profiles.owned(entry_config,profile,emails):
  raise ValueError('Сначала требуется явная миграция прежнего назначения WARP')
 route=_route(entry_config,emails)
 originals,balancer,selected,old_id=_selected(entry_config,route)
 matches=[(i,c) for i in exit_config['inbounds'] if i.get('protocol')=='vless'
          for c in i.get('settings',{}).get('clients',[]) if c.get('id')==old_id]
 if len(matches)!=1:raise ValueError('Выходной доступ не найден однозначно')
 old_inbound,old_client=matches[0]
 # An old identity with its own policy cannot silently be cloned as unrestricted.
 old_email=old_client.get('email')
 for r in exit_config.get('routing',{}).get('rules',[]):
  if old_email and old_email in r.get('user',[]):raise ValueError('Выходной доступ имеет собственные правила: нужна явная миграция')
 ident=str(uuid.uuid4()) if identity is None else identity
 if str(uuid.UUID(ident))!=ident:raise ValueError('Некорректный UUID')
 key=hashlib.sha256(profile.encode()).hexdigest()[:24]
 private_tag='dkbox-warp-cascade-'+key
 email=private_tag+'@dkbox'
 for cfg in [entry_config,exit_config]:
  if any(c.get('id')==ident or c.get('email')==email for i in cfg['inbounds'] for c in i.get('settings',{}).get('clients',[])):
   raise ValueError('Выделенный доступ уже существует')
 mapping={o['tag']:private_tag+'-'+hashlib.sha256(o['tag'].encode()).hexdigest()[:12] for o in originals}
 existing={o['tag'] for o in entry_config['outbounds']}
 if existing & set(mapping.values()):raise ValueError('Выделенный выход уже существует')
 selectors=[s for b in entry_config.get('routing',{}).get('balancers',[]) for s in b.get('selector',[])]
 selectors+=entry_config.get('observatory',{}).get('subjectSelector',[])
 if any(t.startswith(s) for t in mapping.values() for s in selectors):raise ValueError('Чужой селектор захватит новый выход')
 entry,exit=copy.deepcopy(entry_config),copy.deepcopy(exit_config)
 for outbound in originals:
  clone=copy.deepcopy(outbound);clone['tag']=mapping[outbound['tag']]
  if clone['protocol']=='vless':clone['settings']['vnext'][0]['users'][0]['id']=ident
  else:
   if clone.get('proxySettings',{}).get('tag'):clone['proxySettings']['tag']=mapping[clone['proxySettings']['tag']]
   if clone.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy'):
    sock=clone['streamSettings']['sockopt'];sock['dialerProxy']=mapping[sock['dialerProxy']]
  entry['outbounds'].append(clone)
 if balancer:
  b=copy.deepcopy(balancer);b['tag']=private_tag+'-auto';b['selector']=[mapping[t] for t in selected]
  if any(item['tag']==b['tag'] for item in entry['routing']['balancers']):raise ValueError('Выделенная AUTO-группа уже существует')
  if b.get('fallbackTag'):b['fallbackTag']=mapping[b['fallbackTag']]
  entry['routing']['balancers'].append(b)
  for selected_route in _routes(entry,emails):selected_route['balancerTag']=b['tag']
  if entry.get('observatory'):
   old_selectors=entry_config['observatory'].get('subjectSelector',[])
   entry['observatory']['subjectSelector'] += [mapping[t] for t in mapping if any(t.startswith(s) for s in old_selectors)]
 else:
  for selected_route in _routes(entry,emails):selected_route['outboundTag']=mapping[route['outboundTag']]
 client=copy.deepcopy(old_client);client.update(id=ident,email=email)
 next(i for i in exit['inbounds'] if i['tag']==old_inbound['tag'])['settings']['clients'].append(client)
 entry=_assign(entry,catalog,profile,ep,private_tag+'-entry')
 exit=_assign(exit,{private_tag:{'uuid':ident}},private_tag,xp,private_tag+'-exit')
 receipt={'version':1,'profile':profile,'entry_policy':ep,'exit_policy':xp,
          'private_tag':private_tag,'private_uuid':ident,'private_email':email,
          'before':{'entry':digest(entry_config),'exit':digest(exit_config)},
          'after':{'entry':digest(entry),'exit':digest(exit)},
          'required_slots':{'entry':[] if ep['traffic']=='off' else [ep['family']],
                            'exit':[] if xp['traffic']=='off' else [xp['family']]}}
 return entry,exit,receipt

def restore(entry,exit,before_entry,before_exit,receipt):
 """Fail closed if anything changed since staging; backups stay node-private."""
 if receipt.get('version')!=1:raise ValueError('Неизвестный формат операции')
 if receipt['before']!={'entry':digest(before_entry),'exit':digest(before_exit)}:raise ValueError('Повреждены резервные копии')
 if receipt['after']!={'entry':digest(entry),'exit':digest(exit)}:raise ValueError('Конфигурация изменилась: автоматический откат запрещён')
 return copy.deepcopy(before_entry),copy.deepcopy(before_exit)
