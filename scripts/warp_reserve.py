"""Profile-scoped YouTube primary WARP / dedicated cascade fallback.

Uses the existing observatory without changing its probe policy. No direct
fallback: the coordinator must verify the dedicated exit's WARP policy first.
"""
import copy
import warp_profiles as profiles
import warp_cascade_policy as cascade

def marker(profile):return profiles.tag(profile)+'-reserve'
def enabled(config,profile):return any(r.get('ruleTag')==marker(profile) for r in config['routing']['rules'])
def build(config,catalog,profile,on):
 if type(on) is not bool:raise ValueError('Выберите включение или отключение резерва')
 m=marker(profile);result=copy.deepcopy(config);routing=result['routing'];emails=profiles.identities(config,catalog,profile)
 if enabled(result,profile):
  rows=[r for r in routing['rules'] if r.get('ruleTag')==m]
  expected={'type':'field','ruleTag':m,'user':emails,'network':'tcp,udp','domain':profiles.YOUTUBE.copy(),'balancerTag':m}
  if len(rows)!=1 or {**rows[0],'user':sorted(rows[0].get('user',[]))}!={**expected,'user':sorted(emails)}:raise ValueError('Правило резерва изменено вне управления')
  balances=[b for b in routing.get('balancers',[]) if b['tag']==m]
  if len(balances)!=1 or balances[0].get('selector')!=[m+'-primary'] or balances[0].get('strategy')!={'type':'leastPing'}:raise ValueError('Группа резерва изменена вне управления')
  clean=copy.deepcopy(result);clean['routing']['rules']=[r for r in clean['routing']['rules'] if r.get('ruleTag') not in (profiles.tag(profile),m)]
  actual_route=cascade._route(clean,emails)
  if actual_route.get('balancerTag'):
   loop={'tag':m+'-fallback','protocol':'loopback','settings':{'inboundTag':m+'-return'}}
   reroute={'type':'field','ruleTag':m+'-return','inboundTag':[m+'-return'],'balancerTag':actual_route['balancerTag']}
   if balances[0].get('fallbackTag')!=loop['tag'] or [o for o in result['outbounds'] if o['tag']==loop['tag']]!=[loop] or [r for r in routing['rules'] if r.get('ruleTag')==m+'-return']!=[reroute]:raise ValueError('AUTO-резерв изменён вне управления')
   result['outbounds'].remove(loop);routing['rules'].remove(reroute)
  elif balances[0].get('fallbackTag')!=actual_route.get('outboundTag'):raise ValueError('Резервный выход изменён вне управления')
  primary=profiles.outbound(profiles.family(result,profile));primary['tag']=m+'-primary'
  if [o for o in result['outbounds'] if o['tag']==primary['tag']]!=[primary]:raise ValueError('Выход резерва изменён вне управления')
  if any(r is not rows[0] and (r.get('balancerTag')==m or r.get('outboundTag')==primary['tag']) for r in routing['rules']):raise ValueError('Резерв используется чужим правилом')
  routing['rules'].remove(rows[0]);routing['balancers'].remove(balances[0]);result['outbounds'].remove(primary)
  obs=result.get('observatory',{});obs['subjectSelector']=[s for s in obs.get('subjectSelector',[]) if s!=primary['tag']]
  if not obs.get('subjectSelector'):result.pop('observatory',None)
 if not on:return result
 if profiles.owned(result,profile,emails)!='youtube':raise ValueError('Для резерва выберите YouTube через WARP на входной ступени')
 clean=copy.deepcopy(result);clean['routing']['rules']=[r for r in clean['routing']['rules'] if r.get('ruleTag')!=profiles.tag(profile)]
 route=cascade._route(clean,emails)
 targets,_,_,_=cascade._selected(clean,route)
 if not all(o['tag'].startswith(('dkbox-warp-cascade-','dkbox-warp-stage-')) for o in targets):
  import chain_model
  meta=catalog[profile].get('managed_route',{}).get('chain',{})
  if meta.get('mode')!='server-forward' or set(meta.get('owned_outbounds',[]))!={o['tag'] for o in targets} or meta.get('outbounds_hash')!=chain_model._digest(targets):
   raise ValueError('Нужен выделенный маршрут этого каскада')
 fallback=route.get('outboundTag')
 if route.get('balancerTag'):
  fallback=m+'-fallback'
  if any(o['tag']==fallback for o in result['outbounds']) or any(r.get('ruleTag')==m+'-return' for r in routing['rules']):raise ValueError('Конфликт меток AUTO-резерва')
  result['outbounds'].append({'tag':fallback,'protocol':'loopback','settings':{'inboundTag':m+'-return'}})
  routing['rules'].insert(0,{'type':'field','ruleTag':m+'-return','inboundTag':[m+'-return'],'balancerTag':route['balancerTag']})
 if result.get('burstObservatory'):raise ValueError('Резерв с burstObservatory требует отдельной интеграции')
 primary=profiles.outbound(profiles.family(result,profile));primary['tag']=m+'-primary'
 if any(o['tag'].startswith(primary['tag']) for o in result['outbounds']) or any(b['tag']==m for b in routing.get('balancers',[])):raise ValueError('Конфликт меток резерва')
 if any(primary['tag'].startswith(prefix) for b in routing.get('balancers',[]) for prefix in b.get('selector',[])):raise ValueError('Чужая группа захватит выход резерва')
 # Reserve application requires a loopback-only API for YouTube overrides.
 api=result.get('api',{})
 if not str(api.get('listen','')).startswith('127.0.0.1:'):raise ValueError('Для проверки YouTube нужен локальный Xray API')
 if 'RoutingService' not in api.setdefault('services',[]):api['services'].append('RoutingService')
 result['outbounds'].append(primary)
 routing.setdefault('balancers',[]).append({'tag':m,'selector':[primary['tag']],'fallbackTag':fallback,'strategy':{'type':'leastPing'}})
 row={'type':'field','ruleTag':m,'user':emails,'network':'tcp,udp','domain':profiles.YOUTUBE.copy(),'balancerTag':m}
 index=next(i for i,r in enumerate(routing['rules']) if r.get('ruleTag')==profiles.tag(profile));routing['rules'].insert(index,row)
 from cascade_observation import watch
 watch(result,primary['tag'],preserve_custom=True)
 return result


def stage_build(config,operation,client,on):
 """Compile an intermediate server-forward stage using its isolated identity."""
 import relay_model
 relay_model.operation(operation)
 profile='stage-'+operation;catalog={profile:{'uuid':client['id']}}
 stage='dkbox-warp-stage-'+operation
 # Temporarily normalize only this stage's WARP tag, then restore its owner tag.
 result=copy.deepcopy(config)
 for r in result['routing']['rules']:
  if r.get('ruleTag')==stage+'-warp':r['ruleTag']=profiles.tag(profile)
 result=build(result,catalog,profile,on)
 for r in result['routing']['rules']:
  if r.get('ruleTag')==profiles.tag(profile):r['ruleTag']=stage+'-warp'
 return result
