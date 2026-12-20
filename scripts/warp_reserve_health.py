"""Read-only YouTube probes; bounded override of owned Xray reserve groups only."""
import json,time,subprocess,hashlib,ipaddress,copy,tempfile,os,socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import warp_health
from native_transaction import atomic
CONFIG=Path('/etc/dkbox-xray/server.json')
STATE=Path('/var/lib/dkbox2/warp-reserve-health.json')
XRAY='/usr/local/lib/dkbox-xray/xray'
TEST_HOLD=Path('/run/dkbox2-warp-test-hold.json')

def test_hold(row,version,now):
 """Root-only, one-group diagnostic lease. Expiry never extends itself."""
 try:
  st=TEST_HOLD.lstat()
  import stat
  if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077:return None
  value=json.loads(TEST_HOLD.read_text())
  if set(value)!={'group','version','target','created_at','expires_at'}:return None
  if value['group']!=row['tag'] or value['version']!=version or value['target'] not in ('primary','fallback'):return None
  start,end=value['created_at'],value['expires_at']
  if type(start) not in (int,float) or type(end) not in (int,float) or not start<=now<end or not 0<end-start<=180:return None
  return value
 except (OSError,ValueError,TypeError):return None

RULE_REGION='dkbox-warp-profile-custom-ru-reserve'
WEB_REGION='dkbox-warp-profile-custom-web-ru-reserve'
WEB_AUTO='dkbox-warp-profile-custom-web-auto-reserve'
WEB_GROUPS=(WEB_REGION,WEB_AUTO)


def web_sample(port,checks):
 # A validated HTTPS response with warp=on/plus establishes the tunnel.
 # A country hint is optional and independent of playback and API status.
 import warp_slots,re
 family={19640:'ipv4-only',19660:'ipv6-only',19680:'auto'}[port]
 try:ok=warp_slots.probe(family)
 except (OSError,ValueError,subprocess.SubprocessError):ok=False
 now=time.time()
 sample=dict(ok=ok,checked_at=now,reason='warp_https' if ok else 'warp_unconfirmed')
 observed=checks.get('region:'+str(port),{})
 if (ok and warp_health.fresh_api(observed,now)
     and re.fullmatch('[A-Z]{2}',str(observed.get('region','')))):
  sample.update(region=observed['region'],region_at=observed['checked_at'])
 return sample


def regional_groups(config,rows,root=Path('/var/lib/dkbox2/relay-exit')):
 # Cross-node groups are bound to an exact generated profile and terminal
 # groups to a committed lease. Ordinary YouTube groups retain their policy.
 import re,warp_reserve,warp_region_pool
 by_tag={r['tag']:r for r in rows}
 # Only enrolled entry profiles. Ignore stale mappings after a route change.
 try:entries=json.loads((root.parent/'region-entry.json').read_bytes())
 except (OSError,ValueError):entries={}
 if isinstance(entries,dict):
  for tag,row in by_tag.items():
   if entries.get(tag)==row['fallback'] and row['fallback'].startswith('managed-chain-warp-'):
    row.update(region='entry',country='RU')
 for row in rows:
  custom=re.fullmatch(r'dkbox-warp-profile-[a-f0-9]{24}-geo-(?:youtube|all)-([A-Z]{2})-reserve',row['tag'])
  if row['tag']==WEB_AUTO:
   # Same failover hysteresis, without an application or country requirement.
   row.update(region='transport',country=None)
   continue
  if row['tag'] in (RULE_REGION,WEB_REGION):
   row.update(region='local',country='RU')
   continue
  if custom:
   row.update(region='local',country=custom[1])
   continue
  match=re.fullmatch(r'managed-chain-(warp-[a-f0-9]{20}-t8)-hop-1',row['fallback'])
  if match and row['tag']==warp_reserve.marker('cascade-managed-'+match[1]+'-client'):
   row['region']='remote'
 for rule in config['routing']['rules']:
  match=re.fullmatch(r'dkbox-warp-stage-([0-9a-f]{32})-warp',rule.get('ruleTag',''))
  if not match:continue
  token=match[1];row=by_tag.get(warp_reserve.marker('stage-'+token))
  if not row or row['fallback']!=row['tag']+'-fallback':continue
  try:state=json.loads((root/token/'state.json').read_bytes())
  except (OSError,ValueError):continue
  if (state.get('state') in ('offered','committed') and state.get('youtube_region')=='RU'
      and state.get('forward',{}).get('choice',{}).get('traffic')=='youtube'):
   row['region']='local'
 for row in rows:
  if row.get('region')=='local' and '-geo-all-' not in row['tag']:
   attached=warp_region_pool.attached(config,row['tag'])
   if attached:row['extras']={p:o['tag'] for p,o in attached.items()}


def regional_inventory():
 try:
  now=time.time()
  state=json.loads(STATE.read_bytes())
  pool=state['regional_pool']
  if not 0<=now-pool['checked_at']<300:return {}
  ready=[]
  for key,family in [('19640','ipv4-only'),('19660','ipv6-only')]:
   sample=local_sample(state['api_checks'],key,now)
   if sample.get('ok') and warp_health.fresh_api(sample,now):ready.append(family)
  import warp_region_pool
  return {'regional_ready':ready,'regional_preferred':pool.get('selected'),
          'regional_extra_ready':bool(warp_region_pool.confirmed(state['api_checks'],now))}
 except (KeyError,ValueError,OSError,TypeError):return {}


def preferred_family():
 try:
  pool=json.loads(STATE.read_bytes())['regional_pool']
  if not 0<=time.time()-pool['checked_at']<300:return None
  return pool.get('selected')
 except (KeyError,ValueError,OSError,TypeError):return None


def local_sample(samples,key,now):
 probe=samples.get('region:'+key,{})
 api=samples.get(key,{})
 # Do not advertise a good watch page when the API rejects the same exit.
 if warp_health.fresh_api(api,now) and api.get('http_code') in (403,429):
  return dict(probe,ok=False,http_code=api['http_code'],reason='rejected',checked_at=api['checked_at'])
 return probe


def pool_choice(samples,prior,now):
 pair=[local_sample(samples,k,now) or dict(checked_at=now,ok=False) for k in ('19640','19660')]
 decision=region_choice(prior,*pair,False,now)
 i=int(decision['forced'])
 ok=pair[i].get('ok') and warp_health.fresh_api(pair[i],now)
 return dict(decision,selected=('ipv4-only','ipv6-only')[i] if ok else None,checked_at=now)


def region_choice(previous,primary,fallback,remote,now,country='RU'):
 # forced=True selects the downstream relay (or second local slot).
 active=bool(previous.get('forced'))
 pair=(primary,fallback)
 stamps=[x.get('checked_at',0) for x in pair]
 result=dict(forced=active,status='reserve' if active else 'primary',
             samples=stamps,count=0)
 if any(x.get('http_code')==429 or not 0<=now-t<=300 or x.get('reason')=='deferred'
        for x,t in zip(pair,stamps)):
  result['status']='rate_limit' if any(x.get('http_code')==429 for x in pair) else 'waiting'
  return result
 good=[i for i,x in enumerate(pair) if x.get('ok')]
 if not good:
  result['status']='both_unhealthy'
  return result
 want=bool(max(good,key=lambda i:(bool(country) and pair[i].get('region')==country,i==int(remote))))
 if want==active:return result
 if active not in good:
  result.update(forced=want,status='reserve' if want else 'primary')
  return result
 idx=int(want)
 old=previous.get('samples') or [None,None]
 count=previous.get('count',0)+int(stamps[idx]!=old[idx])
 if count>=(3 if want==remote else 2):
  result.update(forced=want,status='reserve' if want else 'primary')
 else:result['count']=count
 return result


def selection(previous,primary,fallback,row,version,now):
 prior=previous.get('automatic',previous)
 if row.get('region'):
  # For local groups the original verified listener may be IPv6.
  prefer_second=row['region']=='remote' or row['port']==19660 and row.get('fallback_key')=='19640'
  automatic=region_choice(prior,primary,fallback,prefer_second,now,row.get('country','RU'))
 else:automatic=choose(prior,primary,fallback)
 value=dict(automatic);hold=test_hold(row,version,now)
 target=row['fallback'] if automatic['forced'] else None
 if hold:
  target=row['tag']+'-primary' if hold['target']=='primary' else row['fallback']
  value.update(automatic=automatic,forced=hold['target']=='fallback',status='manual_test_'+hold['target'],test_expires_at=hold['expires_at'])
 return value,target

def choose(previous,primary,fallback):
 """Never promote a failed reserve; count distinct real probes on return."""
 forced=previous.get('forced',False)
 fresh=primary.get('checked_at')!=previous.get('primary_sample')
 successes=previous.get('recovery_successes',0)
 if fresh:successes=successes+1 if primary.get('ok') else 0
 if primary.get('ok'):
  if not fallback.get('ok') or successes>=3:forced=False
  status='recovering_primary' if forced else 'primary'
 elif fallback.get('ok'):
  forced=True;status='reserve'
 else:status='both_unhealthy'
 return {'forced':forced,'status':status,'recovery_successes':successes,'primary_sample':primary.get('checked_at')}

def route_probe_config(config,tag,port):
 """Keep a simple forwarded path small; retain routing for loopback/AUTO.

 Copying every unrelated cascade and geosite into each short-lived check can
 exhaust its startup allowance on a busy node. Follow only transport proxies
 for a terminal outbound. No live configuration is edited.
 """
 c=copy.deepcopy(config)
 c['inbounds']=[{'tag':'comments-probe','listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'auth':'noauth'}}]
 rule={'type':'field','inboundTag':['comments-probe'],'outboundTag':tag}
 out={o['tag']:o for o in c['outbounds']};needed=[];pending=[tag];loopback=False
 while pending:
  name=pending.pop()
  if name in needed:continue
  if name not in out:raise ValueError('Missing probe transport dependency')
  o=out[name];needed.append(name);loopback |= o.get('protocol')=='loopback'
  for dep in (o.get('proxySettings',{}).get('tag'),o.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy')):
   if dep:pending.append(dep)
 if not loopback:
  c['outbounds']=[out[name] for name in needed]
  c['routing']={'rules':[rule]};c.pop('observatory',None);c.pop('burstObservatory',None)
 else:c['routing']['rules'].insert(0,rule)
 c.pop('api',None)
 c.pop('metrics',None)
 # Retain observatory dependency for copied AUTO/leastPing routing.
 if c.get('observatory'):c['observatory']['probeInterval']='3600s'
 c['log']={'loglevel':'none'}
 return c

def route_probe(config,tag,*,regional=False):
 """Probe a remote reserve through an isolated copy, never the main core."""
 with socket.socket() as sock:
  sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 c=route_probe_config(config,tag,port)
 with tempfile.TemporaryDirectory(prefix='dkbox-api-reserve-') as name:
  path=Path(name)/'config.json';path.write_text(json.dumps(c));path.chmod(0o600)
  process=subprocess.Popen([XRAY,'run','-config',str(path)],env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  try:
   for _ in range(100):
    if process.poll() is not None:break
    try:
     with socket.create_connection(('127.0.0.1',port),timeout=.1):
      if regional:return warp_health.regional_probe(port,ephemeral=True,remote=True)
      return warp_health.youtube_api(port,ephemeral=True)
    except OSError:time.sleep(.1)
   return {'ok':False,'reason':'probe_core_unavailable','checked_at':time.time()}
  finally:
   if process.poll() is None:
    process.terminate()
    try:process.wait(timeout=2)
    except subprocess.TimeoutExpired:process.kill();process.wait(timeout=2)

def local_port(outbound):
 servers=outbound.get('settings',{}).get('servers',[])
 if outbound.get('protocol')=='socks' and len(servers)==1 and servers[0].get('address')=='127.0.0.1' and servers[0].get('port') in warp_health.PORTS:return servers[0]['port']

PAIR_RUNTIME=Path('/run/dkbox-xray-pairs/config.json')

def selected_pairs(endpoint,groups):
 """One read-only Xray call. Match explicit tags only; never rely on output order."""
 p=subprocess.run([XRAY,'api','bi','--server='+endpoint,*groups],text=True,
                  capture_output=True,timeout=5)
 if p.returncode:return {}
 valid={g+suffix:g for g in groups for suffix in ('-main','-spare')}
 result={}
 for part in p.stdout.split('- Selecting Override:')[1:]:
  override,sep,selected=part.partition('- Selects:')
  if not sep:continue
  rows=[line.split() for line in override.splitlines() if line.strip()]
  if not rows or rows==[['1']]:rows=[line.split() for line in selected.splitlines() if line.strip()]
  if len(rows)!=1 or len(rows[0])!=2 or rows[0][0]!='1':continue
  tag=rows[0][1]
  if tag in valid:
   group=valid[tag]
   result[group]=tag if group not in result else None
 return result

def probe_routes(config,rows):
 """Use trusted source data for probes. Only the active tag comes from Xray."""
 routes={r['fallback'] for r in rows if r['fallback_key'].startswith('route:')}
 if not routes or not PAIR_RUNTIME.is_file():return config,{}
 import dual_links,warp_reserve
 rendered,_=dual_links.compile_links(config)
 out={o['tag']:o for o in rendered['outbounds']}
 pairs={}
 for tag in sorted(routes):
  group=dual_links.PREFIX+hashlib.sha256(tag.encode()).hexdigest()[:20]
  if out[tag].get('settings',{}).get('inboundTag')!=group+'-return':continue
  pairs[tag]=group
 if not pairs:return config,{}
 try:
  if len(pairs)==1:
   group=next(iter(pairs.values()))
   result={group:warp_reserve.selected_tag(api(config),group)}
  else:result=selected_pairs(api(config),list(pairs.values()))
 except (OSError,ValueError,subprocess.SubprocessError):result={}
 return rendered,{tag:result[g] if result.get(g) in (g+'-main',g+'-spare') else None for tag,g in pairs.items()}

def probe_delay(sample,active,recovering):
 """Back off explicit API refusals without delaying the first failover."""
 if sample.get('http_code') in (403,429):
  count=sample.get('refusals',1)
  if sample.get('rejection')=='automated_queries' or sample.get('http_code')==429:
   return min(180,60*count)
  return min(90,30*count)
 # A login challenge is application-level. Keep the failed slot out of
 # rotation and reduce retries while keeping its sample under the 300s TTL.
 if sample.get('reason')=='redirect':return 240
 if sample.get('reason')=='login_required':return 180 if active else 240
 if sample.get('reason') in ('probe_core_unavailable','probe_failed'):return 15
 if sample.get('reason') in ('rejected','unavailable_or_schema_changed'):return 30
 return (45 if recovering else 90) if active else 240

def youtube_only(config,tag):
 # An all-traffic or mixed group must never inherit a YouTube-only policy.
 rules=[r for r in config.get('routing',{}).get('rules',[]) if r.get('balancerTag')==tag]
 return bool(tag and rules) and all('geosite:youtube' in (r.get('domain') or []) for r in rules)

def observations(config,rows,old,now):
 targets={}
 # Observe installed local slots even when no profile has been assigned yet.
 import warp_auto
 shared=warp_auto.shared()
 for port in sorted(warp_health.PORTS-{19491}):
  if shared and port==19492:continue
  try:
   with socket.create_connection(('127.0.0.1',port),timeout=.1):targets[str(port)]=('local',port)
  except OSError:pass
 out={o['tag']:o for o in config.get('outbounds',[])}
 for row in rows:
  targets[str(row['port'])]=('local',row['port'])
  port=local_port(out[row['fallback']])
  row['fallback_key']=str(port) if port else 'route:'+row['fallback']
  targets[row['fallback_key']]=('local',port) if port else ('route',row['fallback'])
 probe_config,selected=probe_routes(config,rows)
 active={str(r['port']) for r in rows}
 recovering={str(r['port']) for r in rows if r.get('recovering')}
 active.update(r['fallback_key'] for r in rows if r.get('recovering'))
 # Keep regional results separate from standard service health.
 regional=set()
 try:
  node=json.loads(Path('/opt/dkbox2/config/node.json').read_bytes())
  if node.get('routing_region','ru' if node.get('node')=='ru' else 'foreign')=='foreign':
   for key in ('19640','19660'):
    if key in targets:
     regional.add('region:'+key)
     targets['region:'+key]=targets[key]
 except (OSError,ValueError):pass
 for r in rows:
  if r.get('tag')==WEB_AUTO:continue
  if not r.get('region') and youtube_only(config,r.get('tag')):
   r['check_player']=True
  if not (r.get('region') or r.get('check_player')):continue
  for key in (str(r['port']),r['fallback_key']):
   regional.add('region:'+key)
   targets['region:'+key]=targets[key]
   if key.startswith('route:') and not any(
       x['fallback_key']==key and not x.get('region') and not youtube_only(config,x.get('tag')) for x in rows):
    targets.pop(key,None)
 extra_ports={p for row in rows for p in row.get('extras',{})}
 if extra_ports or regional.intersection({'region:19640','region:19660'}):
  import warp_region_pool
  for port in warp_region_pool.discover():
   key='region:'+str(port)
   regional.add(key)
   targets[key]=('extra',port)
 # Bound helper processes even for large transport matrices. Oldest first.
 def due(k):
  sample=old.get(k,{})
  target=targets[k][1]
  if 'checked_at' not in sample or target in selected and sample.get('path')!=selected[target]:return True
  age=now-sample['checked_at']
  return not 0<=age<probe_delay(sample,k in active or k in regional,k in recovering)
 routes=sorted((k for k,v in targets.items() if v[0]=='route' and due(k)),
               key=lambda k:old.get(k,{}).get('checked_at',0))
 budget=set(routes[:6])
 def check(item,force=False):
  key,(kind,target)=item;cached=old.get(key,{})
  if kind=='extra' and not warp_region_pool.current_sample(target,cached):cached={}
  path=selected.get(target,target)
  if path is None:return key,{'ok':False,'reason':'route_unknown','checked_at':now}
  if target in selected and cached.get('path')!=path:cached={}
  ttl=probe_delay(cached,key in active or key in regional,key in recovering)
  if regional and kind=='route' and key not in budget and not force and due(key):
   if 0<=now-cached.get('checked_at',0)<=300:return key,cached
   return key,{'ok':False,'reason':'deferred','checked_at':0}
  if not force and 'checked_at' in cached and 0<=now-cached['checked_at']<ttl:return key,cached
  try:
   if key in regional:
    if kind=='extra':
     sample=warp_region_pool.probe(target)
     if sample.get('ok'):
      repeat=(cached.get('ok') and cached.get('region')==sample.get('region')
              and 0<sample['checked_at']-cached.get('checked_at',0)<300)
      sample['successes']=min(2,1+cached.get('successes',1)) if repeat else 1
    elif kind=='local':sample=warp_health.regional_probe(target)
    else:sample=dict(route_probe(probe_config if target in selected else config,path,regional=True),path=path)
   elif kind=='local':sample=warp_health.youtube_api(target)
   elif target not in selected:sample=route_probe(config,target)
   else:sample=dict(route_probe(probe_config,path),path=path)
   if sample.get('http_code') in (403,429):
    sample=dict(sample,refusals=min(3,cached.get('refusals',0)+1))
   return key,sample
  except (OSError,ValueError,subprocess.SubprocessError):return key,{'ok':False,'reason':'probe_failed','checked_at':time.time()}
 with ThreadPoolExecutor(max_workers=2) as pool:
  samples=dict(pool.map(check,targets.items()))
  # Never promote a successful but old sample after an active exit fails.
  # Refresh once per target, even when several groups share the same slot.
  refresh=set()
  for row in rows:
   if row.get('tag') in WEB_GROUPS:continue
   detailed=row.get('region') or row.get('check_player')
   current,other=str(row['port']),row['fallback_key']
   if row.get('recovering'):current,other=other,current
   if detailed:
    first,second=(local_sample(samples,k,now) for k in (current,other))
    if (not second.get('ok') or first.get('http_code')==429
        or not warp_health.fresh_api(second,now)):continue
    promote=not first.get('ok')
    if row.get('region'):
     # Also confirm a change of preferred country on healthy paths.
     country=row.get('country','RU')
     promote |= second.get('region')==country and first.get('region')!=country
    elif row.get('recovering'):
     promote |= row.get('successes',0)>=2
    if promote and now-second['checked_at']>=15:
     refresh.add('region:'+other)
    continue
   if not samples[current].get('ok') and samples[other].get('ok') and now-samples[other].get('checked_at',0)>=15:
    refresh.add(other)
  # A forced remote check consumes the same budget as a scheduled probe.
  remote=sorted((k for k in refresh if targets[k][0]=='route'),key=lambda k:samples[k]['checked_at'])
  excess=remote[max(0,6-len(budget)):]
  for k in excess:
   samples[k]=dict(ok=False,reason='deferred',checked_at=0)
  samples.update(pool.map(lambda key:check((key,targets[key]),True),refresh-set(excess)))
  if any(r.get('tag') in WEB_GROUPS for r in rows):
   for port in (19640,19660):
    k='web:'+str(port)
    prior=old.get(k,{})
    samples[k]=prior if 0<=now-prior.get('checked_at',0)<30 else web_sample(port,samples)
  return samples

def decision(previous,ok):
 failed=0 if ok else previous.get('failures',0)+1
 passed=previous.get('successes',0)+1 if ok else 0
 forced=previous.get('forced',False)
 return {'failures':failed,'successes':passed,'forced':True if failed>=2 else False if passed>=3 else forced}

def groups(config):
 out={o['tag']:o for o in config.get('outbounds',[])};result=[]
 for b in config.get('routing',{}).get('balancers',[]):
  tag=b.get('tag','')
  if not tag.startswith('dkbox-warp-profile-') or not tag.endswith('-reserve'):continue
  import warp_region_pool
  initial=warp_region_pool.starting_port(config,b)
  guarded=bool(initial) or b=={'tag':tag,'selector':[tag+'-primary'],'strategy':{'type':'random'}}
  if not guarded and (b.get('selector')!=[tag+'-primary'] or b.get('strategy')!={'type':'leastPing'}):raise ValueError('Unexpected reserve group')
  primary=out.get(tag+'-primary',{});fallback=out.get(tag+'-fallback' if guarded else b.get('fallbackTag'),{})
  if guarded and {local_port(primary),local_port(fallback)}!={19640,19660}:raise ValueError('Unexpected regional WARP listeners')
  servers=primary.get('settings',{}).get('servers',[])
  if primary.get('protocol')!='socks' or len(servers)!=1 or servers[0].get('address')!='127.0.0.1' or servers[0].get('port') not in warp_health.PORTS:raise ValueError('Unexpected WARP listener')
  if not fallback.get('tag','').startswith(('dkbox-warp-cascade-','dkbox-warp-stage-','managed-chain-',tag+'-fallback')):raise ValueError('Unexpected fallback')
  result.append({'tag':tag,'fallback':fallback['tag'],'port':servers[0]['port'],**({'initial':initial} if initial else {})})
 return result

def api(config):
 value=config.get('api',{});address=value.get('listen','')
 if not address.startswith('127.0.0.1:') or not address[10:].isdigit() or 'RoutingService' not in value.get('services',[]):raise ValueError('Local RoutingService is required')
 return address

def effective_groups(config,rows):
 """Only collapse an adjacent, identical, same-owner YouTube rule pair."""
 import collections,re
 rules=config.get('routing',{}).get('rules',[])
 counts=collections.Counter(r.get('balancerTag') for r in rules)
 known={r['tag'] for r in rows}
 aliases={}
 def conditions(rule):
  return {k:v for k,v in rule.items() if k not in ('ruleTag','balancerTag')}
 for first,second in zip(rules,rules[1:]):
  base=second.get('balancerTag')
  winner=first.get('balancerTag')
  if base not in known or winner not in known:continue
  if counts[base]!=1 or counts[winner]!=1:continue
  if not re.fullmatch(r'dkbox-warp-profile-[a-f0-9]{24}-reserve',base):continue
  if not re.fullmatch(re.escape(base[:-8])+r'-geo-youtube-[A-Z]{2}-reserve',winner):continue
  if first.get('ruleTag')!=winner or second.get('ruleTag')!=base:continue
  if first.get('type')!='field' or not first.get('user') or 'geosite:youtube' not in first.get('domain',[]):continue
  if conditions(first)==conditions(second):aliases[base]=winner
 return [r for r in rows if r['tag'] not in aliases],aliases


def tick():
 raw=CONFIG.read_bytes();config=json.loads(raw);rows,aliases=effective_groups(config,groups(config))
 endpoint=api(config) if rows else None;version=hashlib.sha256(raw).hexdigest()
 old=json.loads(STATE.read_bytes()) if STATE.exists() else {}
 previous=old.get('groups',{}) if old.get('version')==version else {}
 now=time.time();cached=old.get('api_checks',{}) if old.get('version')==version else {}
 for r in rows:
  prior=previous.get(r['tag'],{})
  r['recovering']=prior.get('automatic',prior).get('forced',False)
  r['successes']=prior.get('automatic',prior).get('recovery_successes',0)
 regional_groups(config,rows)
 if not cached:
  # Configuration changes do not change the independent WARP services.
  cached={k:v for k,v in old.get('api_checks',{}).items() if k.startswith('region:') and k[7:].isdigit()}
 api_checks=observations(config,rows,cached,now)
 state={'version':version,'checked_at':now,'groups':{},'api_checks':api_checks,'covered':aliases}
 if 'region:19640' in api_checks or 'region:19660' in api_checks:
  state['regional_pool']=pool_choice(api_checks,old.get('regional_pool',{}),time.time())
 state['transitions']=old.get('transitions',[])[-96:] if previous else []
 for r in rows:
  prefix='region:' if r.get('region') or r.get('check_player') else ''
  if r['tag'] in WEB_GROUPS:
   primary=api_checks['web:'+str(r['port'])]
   fallback=api_checks['web:'+r['fallback_key']]
  elif prefix:
   primary=local_sample(api_checks,str(r['port']),time.time())
   fallback=local_sample(api_checks,r['fallback_key'],time.time())
  else:
   primary=api_checks[str(r['port'])]
   fallback=api_checks[r['fallback_key']]
  if r.get('check_player') and any(x.get('http_code')==429 or not warp_health.fresh_api(x,time.time()) for x in (primary,fallback)):
   state['groups'][r['tag']]=dict(previous.get(r['tag'],{}),status='waiting',applied=False)
   continue
  if fallback.get('reason')=='deferred' and not prefix:
   state['groups'][r['tag']]=previous.get(r['tag'],dict(forced=False,status='waiting',applied=False))
   continue
  if r.get('extras') and not test_hold(r,version,time.time()):
   import warp_region_pool
   last=previous.get(r['tag'],{})
   value,target=warp_region_pool.checked_choice(last.get('automatic',last),r,primary,fallback,api_checks,time.time())
  else:
   value,target=selection(previous.get(r['tag'],{}),primary,fallback,r,version,time.time())
  if r['tag'] in WEB_GROUPS:
   value.update(web=primary,fallback_web=fallback)
   if 'selected_port' not in value:
    chosen=fallback if value['forced'] else primary
    value['selected_region']=chosen.get('region') if chosen.get('ok') else None
  else:
   value['youtube']=primary;value['fallback_youtube']=fallback
  # Reissue the exact owned override each cycle: API resets after a core restart.
  if CONFIG.read_bytes()!=raw:raise ValueError('Configuration changed during probe')
  args=[XRAY,'api','bo','--server='+endpoint,'-b',r['tag']]
  args += [target] if target else ['-r']
  p=subprocess.run(args,capture_output=True,timeout=5)
  value['applied']=p.returncode==0
  prior=previous.get(r['tag'],{})
  if (prior.get('status'),prior.get('applied'))!=(value['status'],value['applied']):
   state['transitions'].append({'at':time.time(),'group':r['tag'],'status':value['status'],
    'primary_reason':primary.get('rejection') or primary.get('reason'),
    'fallback_reason':fallback.get('rejection') or fallback.get('reason'),
    'primary_http':primary.get('http_code'),'fallback_http':fallback.get('http_code'),'applied':value['applied']})
   state['transitions']=state['transitions'][-96:]
  state['groups'][r['tag']]=value
 STATE.parent.mkdir(parents=True,exist_ok=True,mode=0o700);atomic(STATE,json.dumps(state).encode())
 return {'groups':len(rows),'forced':sum(v['forced'] for v in state['groups'].values()),'errors':sum(not v['applied'] for v in state['groups'].values())}

if __name__=='__main__':print(json.dumps(tick()))
