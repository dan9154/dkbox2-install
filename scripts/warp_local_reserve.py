"""Terminal-stage WARP reserve: independent local tunnel, never direct fallback."""
import copy
import warp_profiles as profiles
import warp_reserve as reserve

def transition(config,operation,client,previous,choice,family):
 """Change the terminal policy and its reserve in one validated candidate."""
 import warp_stage_policy
 clean=config
 if reserve.enabled(config,'stage-'+operation):
  old=selected(config,operation)
  if not old:raise ValueError('Межсерверный резерв требует отдельного изменения')
  clean=build(config,operation,client,False,old)
 candidate=warp_stage_policy.update_choice(clean,operation,previous,choice)
 return build(candidate,operation,client,True,family)

def selected(config, operation):
 m=reserve.marker('stage-'+operation)
 rows=[o for o in config.get('outbounds',[]) if o.get('tag')==m+'-fallback']
 if not rows:return None
 for family in ('ipv4-only','ipv6-only','auto'):
  expected=profiles.outbound(family);expected['tag']=m+'-fallback'
  if rows==[expected]:return family
 raise ValueError('Резервный выход изменён вне управления')

def build(config,operation,client,on,family='ipv4-only',*,guarded=False):
 import relay_model
 relay_model.operation(operation)
 if type(on) is not bool or family not in ('ipv4-only','ipv6-only','auto'):raise ValueError('Выберите отдельный резерв WARP')
 profile='stage-'+operation;stage='dkbox-warp-stage-'+operation;cat={profile:{'uuid':client['id']}}
 result=copy.deepcopy(config);rules=result['routing']['rules'];m=reserve.marker(profile)
 for r in rules:
  if r.get('ruleTag')==stage+'-warp':r['ruleTag']=profiles.tag(profile)
 emails=profiles.identities(result,cat,profile)
 traffic=profiles.owned(result,profile,emails)
 if traffic not in ('youtube','all'):raise ValueError('На этой ступени включите YouTube или весь трафик через WARP')
 primary=profiles.outbound(profiles.family(result,profile));primary['tag']=m+'-primary'
 row={'type':'field','ruleTag':m,'user':emails,'network':'tcp,udp','balancerTag':m}
 if traffic=='youtube':row['domain']=profiles.YOUTUBE.copy()
 bal={'tag':m,'selector':[m+'-primary'],'fallbackTag':m+'-fallback','strategy':{'type':'leastPing'}}
 # For regional groups Xray starts on the verified primary only.
 # The observer promotes a second listener explicitly after real checks.
 gated={'tag':m,'selector':[m+'-primary'],'strategy':{'type':'random'}}
 old=selected(result,operation)
 if reserve.enabled(result,profile):
  if not old:raise ValueError('Уже используется межсерверный резерв')
  backup=profiles.outbound(old);backup['tag']=m+'-fallback'
  import warp_region_pool
  warp_region_pool.normalize(result,m)
  if gated in result['routing'].get('balancers',[]):bal=gated
  if [r for r in rules if r.get('ruleTag')==m]!=[row] or [b for b in result['routing'].get('balancers',[]) if b['tag']==m]!=[bal] or [o for o in result['outbounds'] if o['tag']==primary['tag']]!=[primary]:raise ValueError('Резерв изменён вне управления')
  if any(r.get('ruleTag')!=m and (r.get('balancerTag')==m or r.get('outboundTag') in (primary['tag'],backup['tag'])) for r in rules):raise ValueError('Резерв используется другим правилом')
  import warp_region_pool
  warp_region_pool.detach(result,m)
  rules.remove(row);result['routing']['balancers'].remove(bal);result['outbounds'].remove(primary);result['outbounds'].remove(backup)
  if bal==gated and not result['routing']['balancers']:result['routing'].pop('balancers')
  obs=result.get('observatory',{});obs['subjectSelector']=[s for s in obs.get('subjectSelector',[]) if s!=primary['tag']]
  if not obs.get('subjectSelector'):result.pop('observatory',None)
 if on:
  if guarded:bal=gated
  if family==profiles.family(result,profile):raise ValueError('Основной и резервный WARP должны быть независимыми')
  backup=profiles.outbound(family);backup['tag']=m+'-fallback'
  if any(o['tag'] in (primary['tag'],backup['tag']) for o in result['outbounds']):raise ValueError('Конфликт меток резерва')
  if result.get('burstObservatory'):raise ValueError('burstObservatory требует отдельной интеграции')
  if 'api' not in result:
   if any(i.get('port')==10095 for i in result.get('inbounds',[])):raise ValueError('Порт локального API занят входом')
   result['api']={'tag':'dkbox-warp-reserve-api','listen':'127.0.0.1:10095','services':['StatsService']}
   result.setdefault('stats',{})
  api=result['api']
  if not str(api.get('listen','')).startswith('127.0.0.1:'):raise ValueError('Нужен локальный Xray API')
  if 'RoutingService' not in api.setdefault('services',[]):api['services'].append('RoutingService')
  if any(o['tag'].startswith(s) for b in result['routing'].get('balancers',[]) for s in b.get('selector',[]) for o in (primary,backup)):raise ValueError('Чужая группа захватит резерв')
  result['outbounds'] += [primary,backup];result['routing'].setdefault('balancers',[]).append(bal)
  rules.insert(next(i for i,r in enumerate(rules) if r.get('ruleTag')==profiles.tag(profile)),row)
  from cascade_observation import watch
  if guarded and traffic=='youtube':
   import warp_region_pool
   warp_region_pool.attach(result,m)
   warp_region_pool.seed(result,m,'RU')
  if not guarded:watch(result,primary['tag'],preserve_custom=True)
 for r in rules:
  if r.get('ruleTag')==profiles.tag(profile):r['ruleTag']=stage+'-warp'
 return result
