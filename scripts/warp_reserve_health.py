"""Service and transport probes; bounded override of owned Xray reserve groups only."""
import json,time,subprocess,hashlib,ipaddress,copy,tempfile,os,socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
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


def video_group_only(routing,tag):
 from server_routing import YOUTUBE
 rules=[r for r in routing['rules'] if r.get('balancerTag')==tag]
 return bool(rules) and all(r.get('domain') and set(r['domain'])<=set(YOUTUBE) for r in rules)


def entry_ipv6(config):
 # Never borrow an arbitrary subscription channel. Only the canonical local
 # video-only listener from the verified default pair can serve as IPv6.
 import server_routing
 if not hasattr(server_routing,'regional_parts'):return None
 group,pair=server_routing.regional_parts()
 if group not in config.get('routing',{}).get('balancers',[]):return None
 expected=dict(tag=group['tag']+'-fallback',protocol='socks',
               settings=dict(servers=[dict(address='127.0.0.1',port=19660)]))
 if expected not in pair:return None
 if [o for o in config.get('outbounds',[]) if o.get('tag')==expected['tag']]==[expected]:
  return expected['tag']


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
    # Only the exact enrolled, owner-bound YouTube group may reuse local
    # search slots. Never promote the whole cascade or a web group.
    hop=row['fallback']
    if (hop.endswith('-hop-1') and
        tag==warp_reserve.marker('cascade-managed-'+hop[len('managed-chain-'):-len('-hop-1')]+'-client')
        and video_group_only(config['routing'],tag)):
     row['entry_search']=True
     v6=entry_ipv6(config)
     if v6 and row.get('port')!=19660:
      row.setdefault('extras',{})[19660]=v6
 for row in rows:
  if row['tag'].startswith('dkbox-warp-profile-list-'):
   import warp_priority
   warp_priority.register(config,row)
   continue
  custom=re.fullmatch(r'dkbox-warp-profile-[a-f0-9]{24}-geo-(?:youtube|all)-([A-Z]{2})-reserve',row['tag'])
  if row['tag']==WEB_AUTO:
   # Same failover hysteresis, without an application or country requirement.
   row.update(region='transport',country=None)
   continue
  if row['tag'] in (RULE_REGION,WEB_REGION,'dkbox-warp-profile-ru-youtube-reserve'):
   row.update(region='local',country='RU')
   continue
  if custom:
   row.update(region='local',country=custom[1])
   continue
  # Legacy entry-first templates have readable or hashed names. Only
  # AUTO, the exact owner and a video-only binding may borrow search slots.
  legacy=re.fullmatch(r'managed-chain-(warp-(?:[a-z0-9]+(?:-[a-z0-9]+)+|[a-f0-9]{20}|[a-f0-9]{26})-t[13])-hop-1',row['fallback'])
  if (legacy and row.get('port')==19680 and not row.get('region')
      and row['tag']==warp_reserve.marker('cascade-managed-'+legacy[1]+'-client')
      and video_group_only(config['routing'],row['tag'])):
   row.update(region='entry',country='RU',entry_search=True,template_spare=True)
   v6=entry_ipv6(config)
   if v6:row.setdefault('extras',{})[19660]=v6
  match=re.fullmatch(r'managed-chain-(warp-[a-f0-9]{20}-t8)-hop-1',row['fallback'])
  if match and row['tag']==warp_reserve.marker('cascade-managed-'+match[1]+'-client'):
   row['region']='remote'
   if video_group_only(config['routing'],row['tag']):
    row['entry_search']=True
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
  if row.get('region')=='local' and ('-geo-all-' not in row['tag'] or row.get('country')=='RU'):
   attached=warp_region_pool.attached(config,row['tag'])
   if '-geo-all-' in row['tag']:
    attached={p:o for p,o in attached.items() if p in warp_region_pool.SLOTS}
   if attached:row['extras']={p:o['tag'] for p,o in attached.items()}
 # The disposable YouTube default has no permanent extra outbounds. Reuse
 # validated WARP listeners, including video-only ones for this group alone.
 default=by_tag.get('dkbox-warp-profile-ru-youtube-reserve')
 if default:
  video_only=video_group_only(config['routing'],default['tag']) or config.get('_runtime_video_only') is True
  for row in rows:
   if row is default or row.get('region')!='local' or row.get('country','RU')!='RU':continue
   for port,out in warp_region_pool.attached(config,row['tag']).items():
    if port in warp_region_pool.SLOTS or (video_only and warp_region_pool.UNITS[port][2]=='t8-trace'):
     default.setdefault('extras',{}).setdefault(port,out['tag'])


def split_web_groups(config,rows):
 # A catch-all rule may ignore YouTube health ONLY when a separate, earlier
 # group handles the entire generated YouTube set for the exact same user.
 import collections,re
 from server_routing import YOUTUBE
 rules=config.get('routing',{}).get('rules',[])
 counts=collections.Counter(r.get('balancerTag') for r in rules)
 by_tag={r['tag']:r for r in rows}
 out={o.get('tag'):o for o in config.get('outbounds',[])}
 for video,other in zip(rules,rules[1:]):
  base=other.get('balancerTag')
  dedicated=video.get('balancerTag')
  if base not in by_tag or dedicated not in by_tag:continue
  if counts[base]!=1 or counts[dedicated]!=1:continue
  if not re.fullmatch(r'dkbox-warp-profile-[a-f0-9]{24}-reserve',base):continue
  if not re.fullmatch(re.escape(base[:-8])+r'-geo-youtube-[A-Z]{2}-reserve',dedicated):continue
  row=by_tag[base]
  if row.get('initial') or row.get('region') or row.get('priority') or row.get('extras'):continue
  if row['fallback']!=base+'-fallback' or {row['port'],local_port(out.get(row['fallback'],{}))}!={19640,19660}:continue
  if set(other)!={'type','ruleTag','balancerTag','user','network'}:continue
  if other['ruleTag']!=base or other['type']!='field' or other['network']!='tcp,udp':continue
  if not isinstance(other['user'],list) or not other['user']:continue
  if set(video.get('domain') or [])!=set(YOUTUBE):continue
  if video==dict(other,ruleTag=dedicated,balancerTag=dedicated,domain=video['domain']):
   row['split_web']=True


def uses_web(row):
 return row.get('tag') in WEB_GROUPS or row.get('split_web',False)


def video_rows(config,rows):
 split_web_groups(config,rows)
 # A shared group serving other services must not change its route after
 # a YouTube-specific address failure. Only approved balancers are eligible.
 for r in rows:
  tag=r['tag']
  if r.get('priority') or tag in WEB_GROUPS or '-geo-all-' in tag:continue
  if (video_group_only(config['routing'],tag) or
      tag=='dkbox-warp-profile-ru-youtube-reserve' and config.get('_runtime_video_only') is True):
   r['video_check']=True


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
 if (warp_health.fresh_api(api,now) and api.get('http_code') in (403,429)
     and not (probe.get('comments_api') and probe.get('ok')
              and probe.get('checked_at',0)>api['checked_at'])):
  return dict(probe,ok=False,http_code=api['http_code'],reason='rejected',checked_at=api['checked_at'])
 return probe


def pool_choice(samples,prior,now):
 pair=[local_sample(samples,k,now) or dict(checked_at=now,ok=False) for k in ('19640','19660')]
 decision=region_choice(prior,*pair,False,now,sticky=True)
 i=int(decision['forced'])
 ok=pair[i].get('ok') and warp_health.fresh_api(pair[i],now)
 return dict(decision,selected=('ipv4-only','ipv6-only')[i] if ok else None,checked_at=now)


def region_choice(previous,primary,fallback,remote,now,country='RU',sticky=False):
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
 if sticky and country=='RU' and active in good and pair[active].get('region')=='RU':
  return result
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
 if row.get('split_web'):
  # Keep a healthy current path, including a reserve already in use at upgrade.
  forced=bool(prior.get('forced'))
  good=[s.get('ok') and warp_health.fresh_api(s,now) for s in (primary,fallback)]
  if not good[forced] and good[not forced]:forced=not forced
  automatic=dict(forced=forced,status=('reserve' if forced else 'primary') if any(good) else 'both_unhealthy')
 elif row.get('region'):
  # For local groups the original verified listener may be IPv6.
  prefer_second=row['region']=='remote' or row['port']==19660 and row.get('fallback_key')=='19640'
  automatic=region_choice(prior,primary,fallback,prefer_second,now,row.get('country','RU'),
                          sticky=row['region']=='local')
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

def route_probe(config,tag,*,regional=False,probe=None):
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
     with socket.create_connection(('127.0.0.1',port),timeout=.1):pass
    except OSError:
     time.sleep(.1)
     continue
    if probe is not None:return probe(port)
    if regional:return warp_health.regional_probe(port,ephemeral=True,remote=True)
    return warp_health.youtube_api(port,ephemeral=True)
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
 routes={r['fallback'] for r in rows if r.get('fallback_key','').startswith('route:')}
 if not PAIR_RUNTIME.is_file():return config,{}
 from warp_priority import channel
 present={o['tag'] for o in config['outbounds']}
 routes.update(channel(n) for r in rows for n in r.get('priority',[]) if n!='.' and channel(n) in present)
 if not routes:return config,{}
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
 if sample.get('reason')=='egress_changed':return 20
 if sample.get('http_code') in (403,429):
  count=sample.get('refusals',1)
  if sample.get('http_code')==403 and count>=2:return min(180,60*count)
  if sample.get('rejection')=='automated_queries' or sample.get('http_code')==429:
   return min(180,60*count)
  return min(90,30*count)
 # A login challenge is application-level. Keep the failed slot out of
 # rotation and reduce retries while keeping its sample under the 300s TTL.
 if sample.get('reason')=='redirect':return 240
 if sample.get('reason')=='login_required':return 180 if active else 240
 if sample.get('reason') in ('probe_core_unavailable','probe_failed','warp_unconfirmed','page_transfer_failed'):return 15
 if sample.get('reason') in ('rejected','unavailable_or_schema_changed'):return 30
 return (45 if recovering else 90) if active else 240

def youtube_only(config,tag):
 # An all-traffic or mixed group must never inherit a YouTube-only policy.
 rules=[r for r in config.get('routing',{}).get('rules',[]) if r.get('balancerTag')==tag]
 return bool(tag and rules) and all('geosite:youtube' in (r.get('domain') or []) for r in rules)

def shared_api(probe,old):
 # Reuse a completed comments POST only for the exact same local listener.
 # A cache hit must not count as another success or another rejection.
 if not probe.get('comments_api') or probe.get('checked_at',0)<=old.get('checked_at',0):
  return None
 code=probe.get('http_code')
 if code not in (403,429) and not (code==200 and probe.get('ok')):return None
 result=dict(name='YouTube API',ok=code==200,http_code=code,checked_at=probe['checked_at'],
             reason='ok' if code==200 else 'rejected',source='comments')
 if code!=200:
  result.update(refusals=min(3,old.get('refusals',0)+1),rejection=probe.get('rejection'))
 return result


def peer_rechecks(config,rows,selected,old,now):
 """A failed TCP hint only expires a positive probe. Confirm through Xray."""
 if not any(r.get('entry_search') for r in rows):return set()
 out={o.get('tag'):o for o in config['outbounds']}
 endpoints={}
 for row in rows:
  if not row.get('entry_search') or not row.get('recovering') or row.get('active_extra'):continue
  tag=row['fallback']
  key='region:route:'+tag
  sample=old.get(key,{})
  if not sample.get('ok') or sample.get('http_code')!=200:continue
  if not 0<=now-sample.get('checked_at',0)<probe_delay(sample,True,False):continue
  proxy=out.get(selected.get(tag,tag),{})
  stream=proxy.get('streamSettings',{})
  if (proxy.get('protocol')!='vless' or proxy.get('proxySettings')
      or stream.get('sockopt',{}).get('dialerProxy')
      or stream.get('network','tcp') not in ('raw','tcp','xhttp','ws','grpc','splithttp')
      or stream.get('tlsSettings',{}).get('alpn')==['h3']):continue
  peers=proxy.get('settings',{}).get('vnext',[])
  if len(peers)!=1:continue
  host,port=peers[0].get('address'),peers[0].get('port')
  if not isinstance(host,str) or type(port)!=int or not 1<=port<=65535:continue
  try:ip=ipaddress.ip_address(host)
  except ValueError:continue
  if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:continue
  endpoints.setdefault((str(ip),port),set()).add(key)
 # Bound added work even when many profiles share a server. Rotate batches.
 targets=sorted(endpoints)
 if not targets:return set()
 start=(int(now)//10*4)%len(targets)
 result=set()
 for address in (targets[start:]+targets[:start])[:4]:
  try:
   with socket.create_connection(address,timeout=.45):pass
  except OSError:result.update(endpoints[address])
 return result


def video_ping(port):
 # Transport hint only. A 204 must never validate comments or renew a cached result.
 p=subprocess.run(['curl','-q','--noproxy','','--socks5-hostname','127.0.0.1:'+str(port),
                   '--max-time','3','--max-filesize','4096','-sS','-o','/dev/null',
                   '-w','%{http_code}','https://www.youtube.com/generate_204'],
                  timeout=5,capture_output=True)
 return not p.returncode and p.stdout==b'204'


def active_peer_hint(rows,old,now,targets,selected,due):
 # At most one lightweight HTTPS check per cycle. Rotate active peers.
 candidates=set()
 for r in rows:
  if not (r.get('entry_search') and r.get('recovering')) or r.get('active_extra'):continue
  key='region:route:'+r['fallback']
  sample=old.get(key,{})
  if (key in targets and not due(key) and sample.get('ok') and sample.get('comments_api')
      and sample.get('http_code')==200 and now-sample.get('checked_at',now)>=3
      and sample.get('path')==selected.get(r['fallback'],r['fallback'])):
   candidates.add(key)
 if candidates:return sorted(candidates)[int(now//10)%len(candidates)]


def unavailable_local(shared,listening,root,now):
 # A closed selector is stronger evidence than a cached successful response.
 # The two native families are optional. Never retry a missing one as a
 # failed YouTube request. Destination AAAA checks over IPv4 remain valid.
 if not shared:return {}
 result={}
 for port,family in ((19640,'ipv4-only'),(19660,'ipv6-only'),(19680,'auto')):
  if str(port) in listening:continue
  reason='listener_down' if (root/family/'config.json').is_file() else 'not_installed'
  result[port]=dict(ok=False,reason=reason,checked_at=now)
 return result


def observations(config,rows,old,now):
 targets={}
 # An unserved closed route may also confirm an attached non-preferred exit.
 # Sharing still limits checks to one per port per cycle.
 confirming={r['confirm_extra'] for r in rows if r.get('confirm_extra') in r.get('extras',{})}
 for r in rows:
  if r.get('closed_start') and r.get('awaiting_video'):
   confirming.update(r.get('extras',{}))
 # Observe installed local slots even when no profile has been assigned yet.
 import warp_auto
 shared=warp_auto.shared()
 for port in sorted(warp_health.PORTS-{19491}):
  if shared and port==19492:continue
  try:
   with socket.create_connection(('127.0.0.1',port),timeout=.1):targets[str(port)]=('local',port)
  except OSError:pass
 unavailable=unavailable_local(shared,targets,warp_auto.ROOT.parent,now)
 out={o['tag']:o for o in config.get('outbounds',[])}
 for row in rows:
  targets[str(row['port'])]=('local',row['port'])
  port=local_port(out[row['fallback']])
  row['fallback_key']=str(port) if port else 'route:'+row['fallback']
  targets[row['fallback_key']]=('local',port) if port else ('route',row['fallback'])
 probe_config,selected=probe_routes(config,rows)
 active={str(r['port']) for r in rows}
 recovering={str(r['port']) for r in rows if r.get('recovering')}
 # Only speed up positive confirmations of the preferred hop. Listener
 # health, player and comments have separate cache keys and refusal budgets.
 for r in rows:
  if r.get('confirm_priority'):recovering.add('region:'+r['confirm_priority'])
  if r.get('confirm_return'):
   preferred=r['fallback_key'] if r['region']=='remote' else str(r['port'])
   recovering.add('region:'+preferred)
 active.update(r['fallback_key'] for r in rows if r.get('recovering'))
 # Keep regional results separate from standard service health.
 regional=set()
 try:
  node=json.loads(Path('/opt/dkbox2/config/node.json').read_bytes())
  if node.get('node'):
   for key in ('19640','19660'):
    if key in targets:
     regional.add('region:'+key)
     targets['region:'+key]=targets[key]
 except (OSError,ValueError):pass
 for r in rows:
  if r.get('tag')==WEB_AUTO or r.get('split_web'):continue
  for node in r.get('priority',[]):
   if node=='.':continue
   from warp_priority import channel
   tag=channel(node)
   if out.get(tag,{}).get('protocol')!='vless':continue
   key='region:route:'+tag
   regional.add(key)
   targets[key]=('route',tag)
  if not r.get('region') and (r.get('video_check') or youtube_only(config,r.get('tag'))):
   r['check_player']=True
  if not (r.get('region') or r.get('check_player')):continue
  for key in (str(r['port']),r['fallback_key']):
   regional.add('region:'+key)
   targets['region:'+key]=targets[key]
   if key.startswith('route:') and not any(
       x['fallback_key']==key and not x.get('region') and not youtube_only(config,x.get('tag')) for x in rows):
    targets.pop(key,None)
 if config.get('_video6_ports'):
  for port in (19660,19640):
   regional.add('region:'+str(port))
   targets['region:'+str(port)]=('local',port)
 extra_ports={p for row in rows for p in row.get('extras',{})}
 import warp_region_pool
 if extra_ports or regional.intersection({'region:19640','region:19660'}):
  for port in (config['_video6_slots'] if '_video6_slots' in config else warp_region_pool.discover()):
   key='region:'+str(port)
   regional.add(key)
   targets[key]=('extra',port)
   if shared and port in extra_ports:
    try:
     with socket.create_connection(('127.0.0.1',port),timeout=.15):pass
    except OSError:
     unavailable[port]=dict(ok=False,reason='listener_down',checked_at=now)
 retry=peer_rechecks(probe_config,rows,selected,old,now)
 for r in rows:
  if not r.get('entry_search'):continue
  key='region:'+r['fallback_key']
  sample=old.get(key,{})
  if (sample.get('reason')=='page_transfer_failed' and sample.get('http_code') not in (403,429)
      and now-sample.get('checked_at',0)>=15):
   retry.add(key)
 # Bound helper processes even for large transport matrices. Oldest first.
 def due(k):
  if k in retry:return True
  sample=old.get(k,{})
  target=targets[k][1]
  if 'checked_at' not in sample or target in selected and sample.get('path')!=selected[target]:return True
  age=now-sample['checked_at']
  return not 0<=age<probe_delay(sample,k in active or k in regional,k in recovering)
 routes=sorted((k for k,v in targets.items() if v[0]=='route' and due(k)),
               key=lambda k:old.get(k,{}).get('checked_at',0))
 budget=set(routes[:6])
 hint=active_peer_hint(rows,old,now,targets,selected,due) if len(budget)<6 else None
 if hint:budget.add(hint)
 def check(item,force=False):
  key,(kind,target)=item;cached=old.get(key,{})
  if kind in ('local','extra') and target in unavailable:return key,unavailable[target].copy()
  if cached.get('reason') in ('listener_down','not_installed'):cached={}
  if kind=='extra' and not warp_region_pool.current_sample(target,cached):cached={}
  path=selected.get(target,target)
  if path is None:return key,{'ok':False,'reason':'route_unknown','checked_at':now}
  if target in selected and cached.get('path')!=path:cached={}
  ttl=probe_delay(cached,key in active or key in regional,key in recovering)
  if (kind=='extra' and target in confirming and cached.get('successes')==1
      and cached.get('ok') and cached.get('http_code')==200):
   ttl=min(ttl,15)
  if regional and kind=='route' and key not in budget and not force and due(key):
   if 0<=now-cached.get('checked_at',0)<=300:return key,cached
   return key,{'ok':False,'reason':'deferred','checked_at':0}
  if not force and key not in retry and 'checked_at' in cached and 0<=now-cached['checked_at']<ttl:
   if key!=hint:return key,cached
   try:
    if route_probe(probe_config if target in selected else config,path,probe=video_ping) is True:
     return key,cached
   except (OSError,ValueError,subprocess.SubprocessError):pass
   # Only the normal full probe below is allowed to change the decision.
  try:
   if key in regional:
    if kind=='extra':
     sample=warp_region_pool.probe(target)
     if sample.get('ok'):
      repeat=(cached.get('ok') and cached.get('region')==sample.get('region') and not warp_region_pool.moved(cached,sample)
              and 0<sample['checked_at']-cached.get('checked_at',0)<300)
      sample['successes']=min(2,1+cached.get('successes',1)) if repeat else 1
    elif kind=='local':sample=warp_region_pool.measured(target)
    else:sample=dict(route_probe(probe_config if target in selected else config,path,regional=True),path=path)
   elif kind=='local':sample=warp_health.youtube_api(target)
   elif target not in selected:sample=route_probe(config,target)
   else:sample=dict(route_probe(probe_config,path),path=path)
   if sample.get('http_code') in (403,429):
    sample=dict(sample,refusals=min(3,cached.get('refusals',0)+1))
   return key,sample
  except (OSError,ValueError,subprocess.SubprocessError):return key,{'ok':False,'reason':'probe_failed','checked_at':time.time()}
 paired={k for k,(kind,_) in targets.items() if kind=='local' and 'region:'+k in regional}
 def batch(item):
  key,(kind,target)=item
  if kind=='local' and target in unavailable:
   keys=(key,'region:'+key) if key in paired else (key,)
   return [(k,unavailable[target].copy()) for k in keys]
  if key not in paired:return [check(item)]
  region='region:'+key
  cached=old.get(key,{})
  if cached.get('http_code') in (403,429) and not due(key):
   # No second POST during the explicit refusal cooldown.
   return [(key,cached),(region,old.get(region) or cached)]
  _,probe=check((region,targets[region]))
  api=shared_api(probe,cached)
  return [(region,probe),(key,api) if api else check(item)]
 with ThreadPoolExecutor(max_workers=2) as pool:
  work=[i for i in targets.items() if not (i[0].startswith('region:') and i[0][7:] in paired)]
  samples=dict(pair for results in pool.map(batch,work) for pair in results)
  # Never promote a successful but old sample after an active exit fails.
  # Refresh once per target, even when several groups share the same slot.
  refresh=set()
  for row in rows:
   if uses_web(row):continue
   detailed=row.get('region') or row.get('check_player')
   if row.get('entry_search') and row.get('recovering'):
    peer=local_sample(samples,row['fallback_key'],now)
    if not peer.get('ok') and peer.get('http_code')!=429:
     for port in row.get('extras',{}):
      key='region:'+str(port)
      candidate=samples.get(key,{})
      if (key in targets and candidate.get('ok') and candidate.get('region')=='RU'
          and now-candidate['checked_at']>=15):
       refresh.add(key)
   current,other=str(row['port']),row['fallback_key']
   if row.get('active_extra') in row.get('extras',{}):
    current=str(row['active_extra'])
   elif row.get('recovering'):current,other=other,current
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
  # A mixed group and a video group can promote the same local listener
  # together. Let the full probe finish before scheduling another /next.
  deferred_api={k for k in paired & refresh if 'region:'+k in refresh}
  def confirm(key):
   return check((key,targets[key]),True)
  samples.update(pool.map(confirm,refresh-set(excess)-deferred_api))
  for k in paired:
   shared=shared_api(samples['region:'+k],samples[k])
   if shared:
    samples[k]=shared
    deferred_api.discard(k)
  samples.update(pool.map(confirm,deferred_api))
  if any(uses_web(r) for r in rows):
   for port in (19640,19660):
    k='web:'+str(port)
    prior=old.get(k,{})
    if port in unavailable:samples[k]=unavailable[port].copy()
    else:samples[k]=prior if prior.get('reason') not in ('listener_down','not_installed') and 0<=now-prior.get('checked_at',0)<30 else web_sample(port,samples)
   for port in {p for r in rows if r.get('tag')==WEB_REGION for p in r.get('extras',{})}:
    key='web:'+str(port)
    hint=samples.get('region:'+str(port),{})
    prior=old.get(key,{})
    if not hint or not warp_region_pool.current_sample(port,hint):continue
    if warp_region_pool.current_sample(port,prior) and 0<=now-prior.get('checked_at',0)<30:
     samples[key]=prior
     continue
    try:probe=warp_region_pool.probe(port,web=True,hint=hint)
    except (OSError,ValueError,subprocess.SubprocessError):continue
    if probe.get('ok'):
     probe['successes']=2 if (prior.get('ok') and prior.get('region')==probe.get('region')
       and warp_region_pool.current_sample(port,prior) and warp_health.fresh_api(prior,now)) else 1
    samples[key]=probe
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
  closed_start=(tag.endswith('-geo-youtube-RU-reserve') and
                b==dict(tag=tag,selector=[tag+'-closed'],strategy=dict(type='random')))
  if closed_start:
   if [o for o in config['outbounds'] if o['tag'].startswith(tag+'-closed')]!=[{'tag':tag+'-closed','protocol':'blackhole'}]:
    raise ValueError('Missing regional video guard')
   guarded=True
  if tag.startswith('dkbox-warp-profile-list-'):
   if out.get(tag+'-closed')!={'tag':tag+'-closed','protocol':'blackhole'}:raise ValueError('Missing video guard')
   guarded=guarded or b==dict(tag=tag,selector=[tag+'-closed'],strategy=dict(type='random'))
  if not guarded and (b.get('selector')!=[tag+'-primary'] or b.get('strategy')!={'type':'leastPing'}):raise ValueError('Unexpected reserve group')
  primary=out.get(tag+'-primary',{});fallback=out.get(tag+'-fallback' if guarded else b.get('fallbackTag'),{})
  if guarded and {local_port(primary),local_port(fallback)}!={19640,19660}:raise ValueError('Unexpected regional WARP listeners')
  servers=primary.get('settings',{}).get('servers',[])
  if primary.get('protocol')!='socks' or len(servers)!=1 or servers[0].get('address')!='127.0.0.1' or servers[0].get('port') not in warp_health.PORTS:raise ValueError('Unexpected WARP listener')
  if not fallback.get('tag','').startswith(('dkbox-warp-cascade-','dkbox-warp-stage-','managed-chain-',tag+'-fallback')):raise ValueError('Unexpected fallback')
  result.append({'tag':tag,'fallback':fallback['tag'],'port':servers[0]['port'],**({'initial':initial} if initial else {}),**({'closed_start':True} if closed_start else {})})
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


def stability(previous,checks,now):
 """Five minute buckets, one observation per probe, independent of user count."""
 import warp_region_pool
 stats={}
 for key in checks:
  kind,_,port=key.partition(':')
  if kind not in ('web','region') or not port.isdigit():continue
  sample=local_sample(checks,port,now) if kind=='region' else checks[key]
  ident=port if kind=='region' else key
  before=previous.get(ident,{})
  if (not warp_region_pool.current_sample(int(port),{'checked_at':before.get('last',0)})
      or warp_region_pool.moved(before,sample)):
   before={}
  bins=[b[:] for b in before.get('bins',[]) if now-86400 < b[0] <= now]
  last=before.get('last',0)
  t=sample.get('checked_at',0)
  if (t>last and warp_health.fresh_api(sample,now) and 'ok' in sample
      and sample.get('reason')!='deferred' and warp_region_pool.current_sample(int(port),sample)):
   start=int(t//300)*300
   if not bins or bins[-1][0]!=start:bins.append([start,0,0,0])
   ok=bool(sample['ok']) and sample.get('http_code') not in (403,429)
   bins[-1][1]+=1
   bins[-1][2]+=int(ok)
   bins[-1][3]+=int(ok and sample.get('region')=='RU')
   last=t
  if bins:
   total,ok,ru=map(sum,zip(*(b[1:] for b in bins)))
   stats[ident]=dict(last=last,bins=bins,total=total,ok=ok,ru=ru)
   if sample.get('egress'):stats[ident]['egress']=sample['egress']
 return stats


def describe_choice(row,value,primary,fallback,checks,now):
 if not row.get('region') or row.get('country','RU')!='RU':return
 pair=[row['port'],int(row['fallback_key']) if row['fallback_key'].isdigit() else 'peer']
 value['scope']=('web' if row['tag'] in WEB_GROUPS else 'all' if '-geo-all-' in row['tag']
                 else 'chain' if 'peer' in pair else 'youtube')
 import warp_region_pool
 if 'selected_port' in value:
  if row.get('priority'):
   active=local_sample(checks,str(value['selected_port']),now)
   value['distinct_ru']=any(
       other.get('ok') and other.get('region')=='RU' and warp_health.fresh_api(other,now)
       and (p in pair or other.get('successes',0)>=2)
       and warp_region_pool.distinct(active,other)
       for p in [*pair,*row.get('extras',{})] for other in [local_sample(checks,str(p),now)])
  return
 value['distinct_ru']=warp_region_pool.distinct(primary,fallback)
 i=int(value['forced'])
 samples=[primary,fallback]
 ready=[s.get('ok') and warp_health.fresh_api(s,now) and s.get('http_code') not in (403,429) for s in samples]
 value.update(selected_port=pair[i],selected_region=samples[i].get('region') if ready[i] else None,
              ready_ru=sum(bool(r and s.get('region')=='RU') for r,s in zip(ready,samples)))


def regional_history(old,state,now):
 """Record the selected listener and probe, never user requests or addresses."""
 history=list(old.get('regional_history',[]))[-256:]
 last={row['group']:row for row in history}
 for group,current in state['groups'].items():
  port=current.get('selected_port')
  if port is None:continue
  # A failed override is not proof of the route used by Xray.
  def sample(p):
   if p=='peer':return current.get('fallback_youtube',{})
   if current.get('scope')=='web':
    return state['api_checks'].get('web:'+str(p),{})
   return local_sample(state['api_checks'],str(p),now)
  probe=sample(port)
  event={'group':group,'port':port,'region':current.get('selected_region'),
         'status':current['status'],'applied':current['applied'],
         'probe_ok':probe.get('ok'),'reason':probe.get('reason'),'http':probe.get('http_code')}
  if current.get('modes'):event['modes']=current['modes']
  if current.get('active_node'):event['node']=current['active_node']
  prior=last.get(group,{})
  if any(prior.get(k)!=v for k,v in event.items()):
   prev=prior.get('port')
   earlier=sample(prev)
   why=('error' if not current['applied'] else 'initial' if not prior else
        'retry' if not prior.get('applied') else 'same' if port==prev else
        'manual' if current['status'].startswith('manual_test') else
        current['changed_by'] if current.get('changed_by') in ('v4','v6') else
        '403' if earlier.get('http_code')==403 else
        'login' if earlier.get('reason')=='login_required' else
        'address' if earlier.get('reason')=='egress_changed' else 'failed' if not earlier.get('ok') else
        'return' if event['region']=='RU' and prior.get('region')!='RU' else
        'region' if earlier.get('region')!='RU' else 'priority')
   history.append(dict(event,at=now,probe_at=probe.get('checked_at'),why=why,
                       scope=current.get('scope'),previous_port=prev,previous_node=prior.get('node')))
 return history[-256:]


def with_video_default(config, runtime=Path('/run/dkbox-xray-routing/server.json')):
 # The disposable IPOnDemand config is written by the unprivileged core.
 # Never import endpoints, API addresses or commands from that file.
 if 'RoutingService' not in config.get('api',{}).get('services',[]):return config
 # The observer can be updated independently of the routing compiler.
 if not runtime.is_file():return config
 import server_routing
 if not hasattr(server_routing,'regional_parts'):return config
 group,pair=server_routing.regional_parts()
 if any(o.get('tag','').startswith(group['tag']) for o in
        config.get('outbounds',[])+config['routing'].get('balancers',[])):
  return config
 try:
  if runtime.is_symlink() or not runtime.is_file() or runtime.stat().st_size>16*1024*1024:return config
  active=json.loads(runtime.read_bytes())
  if group not in active['routing']['balancers'] or any(o not in active['outbounds'] for o in pair):return config
 except (OSError,ValueError,TypeError,KeyError):return config
 result=copy.deepcopy(config)
 result['routing'].setdefault('balancers',[]).append(group)
 result['_runtime_video_only']=video_group_only(active['routing'],group['tag'])
 result['outbounds'].extend(pair)
 return result

VIDEO6_RUNTIME=Path('/run/dkbox-xray-routing/server.json')


def with_local_video6(config):
 # Import only the authenticated loopback hop from the running renderer.
 # Never fall back to another listener or expose a generic outbound.
 import server_routing as rt,uuid
 if not hasattr(rt,'local_video6_requested') or not rt.local_video6_requested(config):return config
 try:
  if VIDEO6_RUNTIME.is_symlink() or VIDEO6_RUNTIME.stat().st_size>16*1024*1024:return config
  runtime=json.loads(VIDEO6_RUNTIME.read_bytes())
  hop,=[o for o in runtime['outbounds'] if o.get('tag')==rt.VIDEO6_TAG]
  ident=hop['settings']['vnext'][0]['users'][0]['id']
  if str(uuid.UUID(ident))!=ident or hop!=rt.video6_hop(ident):return config
  if any(o.get('tag')==rt.VIDEO6_TAG for o in config['outbounds']):return config
  return dict(config,outbounds=[*config['outbounds'],rt.video6_hop(ident)])
 except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError):return config


def video6_candidates(config):
 import server_routing as rt,warp_region_pool as pool
 if (not hasattr(rt,'video6_enabled') or not rt.video6_enabled(config) or
     'RoutingService' not in config.get('api',{}).get('services',[])):return (),()
 verified=tuple(pool.discover())
 return tuple(p for p in rt.VIDEO6_PORTS if p in (19660,19640) or p in verified),verified


def video6_select(ports,checks,paths,previous,now,quality=None):
 import warp_priority as video,warp_region_pool as pool
 ready=[]
 for port in ports:
  s=local_sample(checks,str(port),now)
  dest=paths.get(str(port),{}).get('v6',{})
  if not all(warp_health.fresh_api(x,now) and video.playable(x) and x.get('region')=='RU'
             and pool.current_sample(port,x) for x in (s,dest)):continue
  if port not in (19660,19640) and s.get('successes',0)<2:continue
  ready.append(port)
 current=previous.get('port') if previous.get('applied') else None
 # A fully verified RU exit remains active even after 19660 recovers.
 best=current if current in ready else min(ready,default=19660,
        key=lambda p:video.quality_rank({'quality':quality or {}},p))
 result={'port':best,'verified_ru':best in ready}
 fingerprint=checks.get('region:'+str(result['port']),{}).get('egress')
 if fingerprint:result['egress']=fingerprint
 return result


def apply_video6(endpoint,raw,ports,state,old):
 import server_routing as rt
 value=video6_select(ports,state['api_checks'],state.get('video_paths',{}),old,time.time(),state.get('video_quality'))
 if CONFIG.read_bytes()!=raw:raise ValueError('Configuration changed during IPv6 probe')
 target=rt.video6_outbound(value['port'])['tag']
 try:
  p=subprocess.run([XRAY,'api','bo','--server='+endpoint,'-b',rt.VIDEO6_POOL,target],
                   capture_output=True,timeout=5)
  value['applied']=p.returncode==0
 except (OSError,subprocess.SubprocessError):value['applied']=False
 state['video6']=value
 import warp_region_pool
 if (not value['verified_ru'] or not value['applied'] or old.get('port',19660)!=value['port']
     or not old.get('applied',True) or warp_region_pool.moved(old,value)):
  # A local observation taken on the old slot cannot qualify the new one.
  state['api_checks'].pop('region:route:'+rt.VIDEO6_TAG,None)
  state.get('video_paths',{}).pop('route:'+rt.VIDEO6_TAG,None)
  state.get('video_quality',{}).pop('route:'+rt.VIDEO6_TAG,None)


def guard_start(row,value,target,checks,now):
 """A live search slot may disappear between boot and the first override."""
 if not row.get('closed_start'):return target
 port=value.get('selected_port')
 sample=local_sample(checks,str(port),now)
 import warp_region_pool as pool
 if (value.get('status')=='both_unhealthy' or not sample.get('ok')
     or not warp_health.fresh_api(sample,now) or sample.get('http_code') in (403,429)
     or (port in row.get('extras',{}) and
         (sample.get('successes',0)<2 or not pool.current_sample(port,sample)))):
  value.update(selected_port=None,selected_region=None,status='unavailable')
  return row['tag']+'-closed'
 return target or row['tag']+'-primary'


def reserve_read_lock(lock):
 # The slots checker also takes the writer lock. Its timer can coincide
 # with several successive health ticks. Wait briefly instead of dropping
 # an entire interval. Never read or promote a slot during a write.
 import fcntl
 for attempt in range(25):
  try:
   fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
   return True
  except BlockingIOError:
   if attempt==24:return False
   time.sleep(.25)


def tick():
 import warp_region_pool
 port=warp_region_pool.live_port()
 if not port:return monitor()
 import warp_search
 # Never promote a listener while the search timer is replacing its endpoint.
 with (warp_search.slots.ROOT/'.lock').open('a') as lock:
  if not reserve_read_lock(lock):return {'status':'busy'}
  return monitor(warp_region_pool.live_port())


@contextmanager
def publish_lock():
 # Serialise the final Xray writes, not the slow network observations.
 import fcntl
 STATE.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 with STATE.with_suffix('.apply.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX)
  yield


def monitor(search_port=None):
 raw=CONFIG.read_bytes();config=with_local_video6(with_video_default(json.loads(raw)));rows,aliases=effective_groups(config,groups(config))
 ports6,slots=video6_candidates(config)
 if ports6:config=dict(config,_video6_ports=ports6,_video6_slots=slots)
 endpoint=api(config) if rows or ports6 else None;version=hashlib.sha256(raw).hexdigest()
 old=json.loads(STATE.read_bytes()) if STATE.exists() else {}
 previous=old.get('groups',{}) if old.get('version')==version else {}
 now=time.time();cached=old.get('api_checks',{}) if old.get('version')==version else {}
 for r in rows:
  prior=previous.get(r['tag'],{})
  r['recovering']=prior.get('automatic',prior).get('forced',False)
  if r.get('closed_start') and (not prior.get('applied') or prior.get('selected_port') is None):
   r['awaiting_video']=True
  r['successes']=prior.get('automatic',prior).get('recovery_successes',0)
 regional_groups(config,rows)
 video_rows(config,rows)
 search_status=None
 connected=[]
 if search_port:
  import warp_search,warp_region_pool
  ports=warp_region_pool.live_ports() or (search_port,)
  for listener in ports:
   try:
    warp_search.include_live(config,rows,listener)
    connected.append(listener)
   except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
    continue
  search_status='ready' if len(connected)==len(ports) else ('partial' if connected else 'unavailable')
 for r in rows:
  prior=previous.get(r['tag'],{})
  if r.get('priority') or r.get('video_check'):r['confirm_priority']=prior.get('pending_key')
  if r.get('priority') and prior.get('applied'):r['active_video_key']=prior.get('selected_port')
  if r.get('entry_search') and prior.get('applied') and prior.get('selected_port') in r.get('extras',{}):
   r['active_extra']=prior['selected_port']
  if r.get('region') in ('entry','remote') and prior.get('count',0)>0:
   r['confirm_return']=True
  port=prior.get('candidate')
  if prior.get('status')!='checking' or port not in r.get('extras',{}):continue
  sample=cached.get('region:'+str(port),{})
  country=r.get('country','RU')
  if (country and sample.get('region')==country and prior.get('selected_region')!=country
      and prior.get('candidate_at')==sample.get('checked_at')):
   r['confirm_extra']=port
 if not cached:
  # Configuration changes do not change the independent WARP services.
  cached={k:v for k,v in old.get('api_checks',{}).items() if k.startswith('region:') and k[7:].isdigit()}
 api_checks=observations(config,rows,cached,now)
 state={'version':version,'checked_at':now,'groups':{},'api_checks':api_checks,'covered':aliases}
 if ports6 or any(r.get('priority') or r.get('video_check') for r in rows):
  import warp_priority
  # Reserve time for applying overrides and the independent site health loop.
  prior_paths=old.get('video_paths',{}) if old.get('version')==version else {}
  if not prior_paths and old.get('version')!=version:
   # The runtime can change without changing local SOCKS listeners. Never
   # transfer remote evidence or a confirmation across a config change.
   prior_paths={k:v for k,v in old.get('video_paths',{}).items() if k.isdigit()
                and v.get('egress',{}).keys()>={'v4','v6'}
                and v['egress']==api_checks.get('region:'+k,{}).get('egress')}
  video_rows_all=rows+[dict(video_check=True,video6_exits=ports6)] if ports6 else rows
  elapsed=time.time()-now
  multi=any(p.endswith('@6') for row in rows for p in row.get('priority',()))
  budget=4 if multi and elapsed<35 else 2 if elapsed<55 else 0
  state['video_paths']=warp_priority.address_checks(
      config,video_rows_all,api_checks,prior_paths,time.time(),budget=budget)
  # Quality is advisory. Missing or corrupt telemetry must not stop routing.
  try:
   prior_quality=old.get('video_quality',{}) if old.get('version')==version else {}
   state['video_quality']=warp_priority.video_quality(prior_quality,api_checks,time.time(),state['video_paths'])
  except (TypeError,KeyError,AttributeError,IndexError,ValueError,OverflowError,OSError):
   state['video_quality']={}
  for row in rows:
   if row.get('priority') or row.get('video_check'):
    row['quality']=state['video_quality']
  if ports6:
   apply_video6(endpoint,raw,ports6,state,old.get('video6',{}) if old.get('version')==version else {})
 if search_status:state['search_listener']=search_status
 with publish_lock():
  latest=json.loads(STATE.read_bytes()) if STATE.exists() else {}
  if latest.get('quick_revision')!=old.get('quick_revision'):
   return {'status':'superseded'}
  if 'quick_revision' in old:state['quick_revision']=old['quick_revision']
  return publish(raw,config,rows,endpoint,version,old,previous,state,api_checks,search_port,connected)


def publish(raw,config,rows,endpoint,version,old,previous,state,api_checks,search_port,connected):
 import warp_priority
 if 'region:19640' in api_checks or 'region:19660' in api_checks:
  state['regional_pool']=pool_choice(api_checks,old.get('regional_pool',{}),time.time())
 state['transitions']=old.get('transitions',[])[-96:] if previous else []
 for r in rows:
  prefix='region:' if r.get('region') or r.get('check_player') else ''
  if uses_web(r):
   primary=api_checks['web:'+str(r['port'])]
   fallback=api_checks['web:'+r['fallback_key']]
  elif prefix:
   primary=local_sample(api_checks,str(r['port']),time.time())
   fallback=local_sample(api_checks,r['fallback_key'],time.time())
  else:
   primary=api_checks[str(r['port'])]
   fallback=api_checks[r['fallback_key']]
  if r.get('check_player') and any(x.get('http_code')==429 or not warp_health.fresh_api(x,time.time()) for x in (primary,fallback)):
   # A fresh configuration has no previous decision until both probes arrive.
   waiting=dict(previous.get(r['tag'],{}),status='waiting',applied=False)
   waiting.setdefault('forced',False)
   state['groups'][r['tag']]=waiting
   continue
  if fallback.get('reason')=='deferred' and not prefix:
   state['groups'][r['tag']]=previous.get(r['tag'],dict(forced=False,status='waiting',applied=False))
   continue
  if r.get('priority'):
   value,target=warp_priority.choose(r,previous.get(r['tag'],{}),api_checks,time.time(),state['video_paths'])
  # The local pool assumes two numeric listeners. A scheme 7 peer
  # must keep its own route probe and may only use extras for video.
  elif r.get('extras') and not r.get('entry_search') and not test_hold(r,version,time.time()):
   import warp_region_pool
   if r.get('country','RU')=='RU':
    web=r['tag']==WEB_REGION
    if web:r['probe_prefix']='web:'
    r['scores']={p.removeprefix('web:'):((s['ru']+1)/(s['total']+2),(s['ok']+1)/(s['total']+2))
                 for p,s in old.get('stability',{}).items() if p.startswith('web:')==web
                 and s.get('last',0)>time.time()-86400
                 and warp_region_pool.current_sample(int(p.removeprefix('web:')),{'checked_at':s['last']})}
   last=previous.get(r['tag'],{})
   value,target=warp_region_pool.checked_choice(last.get('automatic',last),r,primary,fallback,api_checks,time.time())
  else:
   value,target=selection(previous.get(r['tag'],{}),primary,fallback,r,version,time.time())
  if uses_web(r):
   value.update(web=primary,fallback_web=fallback)
   if r.get('split_web'):
    value.update(scope='web',selected_port=int(r['fallback_key']) if value['forced'] else r['port'])
   if 'selected_port' not in value:
    chosen=fallback if value['forced'] else primary
    value['selected_region']=chosen.get('region') if chosen.get('ok') else None
  else:
   value['youtube']=primary;value['fallback_youtube']=fallback
  describe_choice(r,value,primary,fallback,api_checks,time.time())
  if r.get('video_check'):
   value,target=warp_priority.video_choice(r,previous.get(r['tag'],{}),value,target,
                                           api_checks,state['video_paths'],time.time())
  if (r.get('priority') or r.get('video_check')) and not uses_web(r):
   try:
    import warp_client_feedback
    value,target=warp_client_feedback.refine(r,previous.get(r['tag'],{}),value,target,api_checks,
                                             state.get('video_paths',{}),version,time.time())
   except (ImportError,OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,subprocess.SubprocessError):
    value=dict(value,client_result='unavailable')
  target=guard_start(r,value,target,api_checks,time.time())
  if search_port and search_port in r.get('extras',{}):value['live_port']=search_port
  if connected:value['live_ports']=[p for p in connected if p in r.get('extras',{})]
  # Reissue the exact owned override each cycle: API resets after a core restart.
  if CONFIG.read_bytes()!=raw:raise ValueError('Configuration changed during probe')
  args=[XRAY,'api','bo','--server='+endpoint,'-b',r['tag']]
  args += [target] if target else ['-r']
  p=subprocess.run(args,capture_output=True,timeout=5)
  value['applied']=p.returncode==0
  if value.get('scope')=='chain' and r.get('video_check'):
   value['client_target']=target
  prior=previous.get(r['tag'],{})
  if (prior.get('status'),prior.get('applied'))!=(value['status'],value['applied']):
   state['transitions'].append({'at':time.time(),'group':r['tag'],'status':value['status'],
    'primary_reason':primary.get('rejection') or primary.get('reason'),
    'fallback_reason':fallback.get('rejection') or fallback.get('reason'),
    'primary_http':primary.get('http_code'),'fallback_http':fallback.get('http_code'),'applied':value['applied']})
   state['transitions']=state['transitions'][-96:]
  state['groups'][r['tag']]=value
 if any(r.get('balancerTag','').startswith('dkbox-fail-') for r in config['routing']['rules']):
  import reserve_routes
  reserve_routes.monitor(config,raw,state,old if previous else {})
 # Observability must never prevent publishing the existing health results.
 try:state['stability']=stability(old.get('stability',{}),api_checks,time.time())
 except (TypeError,KeyError,AttributeError,ValueError,OSError):state['stability']={}
 try:state['regional_history']=regional_history(old,state,time.time())
 except (TypeError,KeyError,AttributeError):state['regional_history']=[]
 STATE.parent.mkdir(parents=True,exist_ok=True,mode=0o700);atomic(STATE,json.dumps(state).encode())
 return {'groups':len(rows),'forced':sum(v['forced'] for v in state['groups'].values()),'errors':sum(not v['applied'] for v in state['groups'].values())+int(not state.get('video6',{}).get('applied',True))}

if __name__=='__main__':print(json.dumps(tick()))
