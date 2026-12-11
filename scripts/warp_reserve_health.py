"""Read-only YouTube probes; bounded override of owned Xray reserve groups only."""
import json,time,subprocess,hashlib,ipaddress,copy,tempfile,os,socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import warp_health
from native_transaction import atomic
CONFIG=Path('/etc/dkbox-xray/server.json')
STATE=Path('/var/lib/dkbox2/warp-reserve-health.json')
XRAY='/usr/local/lib/dkbox-xray/xray'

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

def route_probe(config,tag):
 """Probe a remote reserve through an isolated copy, never the main core."""
 c=copy.deepcopy(config)
 with socket.socket() as sock:
  sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 c['inbounds']=[{'tag':'comments-probe','listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'auth':'noauth'}}]
 c['routing']['rules'].insert(0,{'type':'field','inboundTag':['comments-probe'],'outboundTag':tag})
 c.pop('api',None)
 # Retain observatory dependency for copied AUTO/leastPing routing.
 if c.get('observatory'):c['observatory']['probeInterval']='3600s'
 c['log']={'loglevel':'none'}
 with tempfile.TemporaryDirectory(prefix='dkbox-api-reserve-') as name:
  path=Path(name)/'config.json';path.write_text(json.dumps(c));path.chmod(0o600)
  process=subprocess.Popen([XRAY,'run','-config',str(path)],env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  try:
   for _ in range(30):
    if process.poll() is not None:break
    try:
     with socket.create_connection(('127.0.0.1',port),timeout=.1):return warp_health.youtube_api(port,ephemeral=True)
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

def observations(config,rows,old,now):
 targets={}
 # Observe installed local slots even when no profile has been assigned yet.
 for port in sorted(warp_health.PORTS-{19491}):
  try:
   with socket.create_connection(('127.0.0.1',port),timeout=.1):targets[str(port)]=('local',port)
  except OSError:pass
 out={o['tag']:o for o in config.get('outbounds',[])}
 for row in rows:
  targets[str(row['port'])]=('local',row['port'])
  port=local_port(out[row['fallback']])
  row['fallback_key']=str(port) if port else 'route:'+row['fallback']
  targets[row['fallback_key']]=('local',port) if port else ('route',row['fallback'])
 def check(item):
  key,(kind,target)=item;cached=old.get(key,{})
  if 0<=now-cached.get('checked_at',0)<300:return key,cached
  try:return key,warp_health.youtube_api(target) if kind=='local' else route_probe(config,target)
  except (OSError,ValueError,subprocess.SubprocessError):return key,{'ok':False,'reason':'probe_failed','checked_at':time.time()}
 with ThreadPoolExecutor(max_workers=2) as pool:return dict(pool.map(check,targets.items()))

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
  if b.get('selector')!=[tag+'-primary'] or b.get('strategy')!={'type':'leastPing'}:raise ValueError('Unexpected reserve group')
  primary=out.get(tag+'-primary',{});fallback=out.get(b.get('fallbackTag'),{})
  servers=primary.get('settings',{}).get('servers',[])
  if primary.get('protocol')!='socks' or len(servers)!=1 or servers[0].get('address')!='127.0.0.1' or servers[0].get('port') not in warp_health.PORTS:raise ValueError('Unexpected WARP listener')
  if not fallback.get('tag','').startswith(('dkbox-warp-cascade-','dkbox-warp-stage-','managed-chain-',tag+'-fallback')):raise ValueError('Unexpected fallback')
  result.append({'tag':tag,'fallback':fallback['tag'],'port':servers[0]['port']})
 return result

def api(config):
 value=config.get('api',{});address=value.get('listen','')
 if not address.startswith('127.0.0.1:') or not address[10:].isdigit() or 'RoutingService' not in value.get('services',[]):raise ValueError('Local RoutingService is required')
 return address

def tick():
 raw=CONFIG.read_bytes();config=json.loads(raw);rows=groups(config)
 endpoint=api(config) if rows else None;version=hashlib.sha256(raw).hexdigest()
 old=json.loads(STATE.read_bytes()) if STATE.exists() else {}
 previous=old.get('groups',{}) if old.get('version')==version else {}
 now=time.time();cached=old.get('api_checks',{}) if old.get('version')==version else {}
 api_checks=observations(config,rows,cached,now)
 state={'version':version,'checked_at':now,'groups':{},'api_checks':api_checks}
 for r in rows:
  primary=api_checks[str(r['port'])];fallback=api_checks[r['fallback_key']]
  value=choose(previous.get(r['tag'],{}),primary,fallback)
  value['youtube']=primary;value['fallback_youtube']=fallback
  # Reissue the exact owned override each cycle: API resets after a core restart.
  if CONFIG.read_bytes()!=raw:raise ValueError('Configuration changed during probe')
  args=[XRAY,'api','bo','--server='+endpoint,'-b',r['tag']]
  args += [r['fallback']] if value['forced'] else ['-r']
  p=subprocess.run(args,capture_output=True,timeout=5)
  value['applied']=p.returncode==0
  state['groups'][r['tag']]=value
 STATE.parent.mkdir(parents=True,exist_ok=True,mode=0o700);atomic(STATE,json.dumps(state).encode())
 return {'groups':len(rows),'forced':sum(v['forced'] for v in state['groups'].values()),'errors':sum(not v['applied'] for v in state['groups'].values())}

if __name__=='__main__':print(json.dumps(tick()))
