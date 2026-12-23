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
 if 'api' not in result:
  if any(i.get('port')==10095 for i in result.get('inbounds',[])):raise ValueError('Порт локального API занят входом')
  result['api']={'tag':'dkbox-warp-reserve-api','listen':'127.0.0.1:10095','services':['StatsService']}
  result.setdefault('stats',{})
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


def entry_family(config,catalog,profile,family):
 """Retarget only this managed YouTube entry. Preserve rule order and fallback."""
 if family not in ('ipv4-only','ipv6-only','auto'):raise ValueError('Выберите IPv4, IPv6 или AUTO')
 if not enabled(config,profile):raise ValueError('Резерв отсутствует')
 # Reuse ownership checks for the primary, fallback, identities and AUTO loop.
 build(config,catalog,profile,False)
 emails=profiles.identities(config,catalog,profile)
 if profiles.owned(config,profile,emails)!='youtube':raise ValueError('Требуется резерв YouTube')
 result=copy.deepcopy(config)
 slot=profiles.outbound(family)
 group=marker(profile)
 existing=[o for o in result['outbounds'] if o['tag']==slot['tag']]
 if existing and existing!=[slot]:raise ValueError('Выход WARP изменён вне управления')
 if not existing:
  if any(slot['tag'].startswith(prefix) for b in result['routing']['balancers'] for prefix in b.get('selector',[])):
   raise ValueError('Выход попадёт в другую группу')
  result['outbounds'].append(slot)
 for rule in result['routing']['rules']:
  if rule.get('ruleTag')==profiles.tag(profile):rule['outboundTag']=slot['tag']
 for i,out in enumerate(result['outbounds']):
  if out['tag']==group+'-primary':result['outbounds'][i]=dict(slot,tag=out['tag'])
 build(result,catalog,profile,False)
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

def selected_tag(endpoint,group):
 """Read the override before the default selection. Ambiguous output is unknown."""
 import subprocess,warp_reserve_health as health
 p=subprocess.run([health.XRAY,'api','bi','--server='+endpoint,group],text=True,
                  capture_output=True,timeout=2)
 if p.returncode:return None
 prefix,sep,selected=p.stdout.partition('- Selects:')
 if not sep or '- Selecting Override:' not in prefix:return None
 override=prefix.split('- Selecting Override:',1)[1]
 for block in (override,selected):
  rows=[line.split() for line in block.splitlines() if line.strip()]
  if not rows or rows==[['1']]:continue
  if len(rows)!=1 or len(rows[0])!=2 or rows[0][0]!='1':return None
  return rows[0][1]
 return None


def same_local_primary(config,rows,group,tag):
 # leastPing can report another managed group's primary. Compare the entire
 # outbound, not just its port. Never use an alias for modifying a route.
 import warp_reserve_health as health
 if not any(r['tag']+'-primary'==tag for r in rows):return False
 balancers=[b for b in config['routing'].get('balancers',[]) if b.get('tag')==group]
 if len(balancers)!=1 or balancers[0].get('strategy')!={'type':'leastPing'}:return False
 primary=group+'-primary'
 actual=[o for o in config['outbounds'] if o.get('tag')==tag]
 expected=[o for o in config['outbounds'] if o.get('tag')==primary]
 return (len(actual)==len(expected)==1 and health.local_port(expected[0]) in (19640,19660)
         and dict(actual[0],tag=primary)==expected[0])


def channel_status(config,profile,choice,via=None):
 """Expose only fixed mode names. Never leak group tags or addresses."""
 import time,json,subprocess,hashlib
 import warp_slot_model as slots,warp_reserve_health as health
 info={}
 errors=(OSError,ValueError,TypeError,KeyError,IndexError,subprocess.SubprocessError)
 if via=='auto' or choice.get('family')=='auto':
  try:
   import warp_auto as auto
   _,port=auto.validate(json.loads((auto.ROOT/'config.json').read_bytes()))
   info['auto_managed']=True
   state=json.loads((auto.ROOT/'selection.json').read_bytes())
   if state.get('applied') and 0<=time.time()-state['checked_at']<45:
    if state['status']=='both_unhealthy':info['auto_current']='failed'
    elif state['status']=='healthy':
     tag=selected_tag('127.0.0.1:'+str(port),auto.GROUP)
     if tag and auto.TAGS.get(state['selected'])==tag and state['selected'] in auto.SOURCES:
      info['auto_current']=state['selected']
  except errors:pass
 if not enabled(config,profile):return info
 try:
  group=marker(profile)
  # A covered rule does not need its own probe. Its validated outbound
  # still exists in Xray and leastPing may report it under that name.
  managed=health.groups(config)
  rows,covered=health.effective_groups(config,managed)
  group=covered.get(group,group)
  row=next((r for r in rows if r['tag']==group),None)
  if not row:return info
  ports={p:f for f,p in slots.PORTS.items()}
  fallback=next(o for o in config['outbounds'] if o['tag']==row['fallback'])
  primary=ports[row['port']]
  reserve=ports.get(health.local_port(fallback))
  if not reserve and fallback.get('protocol')=='socks':return info
  info.update(primary=primary,backup=reserve or 'next')
  raw=health.CONFIG.read_bytes()
  check=json.loads(health.STATE.read_bytes())
  if check['version']!=hashlib.sha256(raw).hexdigest() or json.loads(raw)!=config:return info
  state=check['groups'][group]
  # The cycle starts before remote probes. Both web checks can be much newer.
  stamp=check['checked_at']
  now=time.time()
  if not 0<=now-stamp<60:
   if not (state.get('scope')=='web' and 0<=now-stamp<180):return info
   if not all(stamp<=state.get(k,{}).get('checked_at',0)<=now and now-state[k]['checked_at']<60
              for k in ('web','fallback_web')):
    # Report the live choice separately. A slow probe is no proof of health.
    tag=selected_tag(health.api(config),group)
    if not tag or health.CONFIG.read_bytes()!=raw:return info
    if tag==row['fallback'] and reserve:info['live_family']=reserve
    elif tag==group+'-primary' or same_local_primary(config,managed,group,tag):
     info['live_family']=primary
    return info
  events=[e for e in check.get('transitions',[]) if e.get('group')==group and e.get('applied') is True]
  changes=[]
  previous=None
  for event in events:
   status=event.get('status')
   if status not in ('primary','reserve','recovering_primary','manual_test_primary','manual_test_fallback'):continue
   side='primary' if status in ('primary','manual_test_primary') else 'backup'
   if previous and side!=previous:
    changes.append({k:event.get(k) for k in ('at','status','primary_http','fallback_http')})
   previous=side
  if changes:info['changes']=changes[-3:]
  if not state['applied']:return info
  for key,field in [('local_gl','youtube'),('remote_gl','fallback_youtube')]:
   sample=state.get(field,{})
   gl=sample.get('region')
   if sample.get('ok') and isinstance(gl,str) and len(gl)==2 and gl.isascii() and gl.isalpha() and 0<=time.time()-sample.get('checked_at',0)<300:
    info[key]=gl
  import warp_region_pool as pool
  extras=pool.active_extras(config,group,state)
  if extras:info['extra_count']=len(extras)
  if state['status']=='both_unhealthy':info['current']='failed'
  else:
   tag=selected_tag(health.api(config),group)
   if not tag:return info
   selected=next((p for p,o in extras.items() if o['tag']==tag),None)
   if selected is not None:
    if selected==state.get('selected_port'):info['current']='extra'
   elif tag==group+'-primary':info['current']=primary
   elif tag==row['fallback']:info['current']=info['backup']
   elif (state.get('scope')=='web' and state.get('selected_port')==row['port']
         and same_local_primary(config,managed,group,tag)):
    info['current']=primary
 except errors:pass
 return info
