#!/usr/bin/env python3
"""Bounded recovery of isolated owner WARP tests only; never touches production Xray."""
import copy, fcntl, hashlib, ipaddress, json, os, subprocess, time, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import warp_settings
import warp_health
ROOT=Path('/var/lib/dkbox-warp-tests')
SPLIT=(ROOT/'warp-egress.json').exists()
CONFIG=ROOT/('warp-egress.json' if SPLIT else 'config.json')
UNIT='dkbox-warp-egress.service' if SPLIT else 'dkbox-warp-tests.service'
HEALTH_PORT=19492 if SPLIT else 19491
XRAY='/usr/local/lib/dkbox-xray/xray'
ENDPOINTS=('162.159.192.1:500','162.159.192.1:2408','162.159.193.1:500','162.159.193.1:4500','[2606:4700:d0::a29f:c001]:2408')
URLS=('https://1.1.1.1/cdn-cgi/trace','https://www.cloudflare.com/cdn-cgi/trace')

def run(args,timeout=12):
 return subprocess.run(args,capture_output=True,text=True,timeout=timeout)

def atomic(path,obj):
 tmp=path.with_name(path.name+'.new');tmp.write_text(json.dumps(obj));tmp.chmod(0o600);tmp.replace(path)

def peer(c):
 out=[o for o in c['outbounds'] if o['tag']=='warp'];assert len(out)==1 and out[0]['protocol']=='wireguard'
 peers=out[0]['settings']['peers'];assert len(peers)==1
 return peers[0]

def policy_hash(c):
 c=copy.deepcopy(c);peer(c)['endpoint']='<endpoint>'
 return hashlib.sha256(json.dumps(c,sort_keys=True).encode()).hexdigest()

def valid_trace(text):
 f=dict(line.split('=',1) for line in text.splitlines() if '=' in line)
 try:ipaddress.ip_address(f.get('ip',''))
 except ValueError:return None
 return {'ip':f['ip'],'warp':f['warp']} if f.get('warp') in ('on','plus') else None

def probe():
 errors=[]
 for url in URLS:
  try:
   p=run(['curl','--noproxy','','-4','-fsS','--connect-timeout','2','--max-time','4','--proxy','socks5h://127.0.0.1:'+str(HEALTH_PORT),url],timeout=6)
   result=valid_trace(p.stdout) if p.returncode==0 else None
   if result:return result
   errors.append(p.returncode)
  except subprocess.TimeoutExpired:errors.append(124)
 return {'failed':True,'codes':errors}

def ipv6_available():
 try:return run(['ip','-6','route','get','2606:4700:d0::a29f:c001']).returncode==0
 except (OSError,subprocess.TimeoutExpired):return False

def decision(state,now,healthy,age,endpoint,settings=None,has_ipv6=False):
 s=copy.deepcopy(state)
 if healthy:
  s['recovery_wait']=None
  s.update(failures=0,status='healthy',last_ok=now,last_good_endpoint=endpoint)
  # Short successful bursts do not reset the restart budget.
  if now-s.get('window_started',now)>=600:s.update(attempts=0,window_started=now)
  return s,None
 s['failures']=s.get('failures',0)+1;s['status']='unhealthy'
 if age is None or age<0:s['recovery_wait']='unknown_start_time';return s,None
 if age<180:s['recovery_wait']='starting';return s,None
 if s['failures']<2:return s,None
 if now-s.get('last_action',0)<60:return s,None
 if s.get('attempts',0)>=4:
  if now-s.get('last_action',0)<600:s['status']='cooldown';return s,None
  s.update(attempts=0,window_started=now)
 n=s.get('attempts',0)
 # An unavailable IPv6 path must not incur three minute-spaced restarts
 # before trying IPv4. Existing failure/grace/cooldown gates still apply.
 # Never automatically enable IPv6 on an unvalidated node.
 if settings is not None:
  target=warp_settings.next_endpoint(settings,endpoint,n,has_ipv6)
  if target is None:
   s['status']='waiting_ipv6';return s,None
 elif endpoint.startswith('[') and endpoint in ENDPOINTS:
  # 2408 was validated with this IPv6 pilot's account; retain the peer port.
  target=ENDPOINTS[1]
 else:
  target=(endpoint if endpoint in ENDPOINTS else s.get('last_good_endpoint',ENDPOINTS[0])) if n<3 else next(ep for ep in ENDPOINTS[:2] if ep!=endpoint)
 budget,allowed=warp_health.transport_restart_budget(s,now,age)
 s.update(budget)
 if not allowed:return s,None
 s.update(last_action=now,attempts=n+1,status='recovering')
 s.setdefault('window_started',now)
 return s,target

def audit(event):
 path=ROOT/'recovery-audit.jsonl'
 if path.exists() and path.stat().st_size>1048576:path.replace(ROOT/'recovery-audit.previous.jsonl')
 with path.open('a') as f:f.write(json.dumps({'time':time.time(),**event})+'\n')
 path.chmod(0o600)

def recover(target,expected):
 settings_path=ROOT/'warp-settings.json'
 allowed=warp_settings.endpoints(warp_settings.load(settings_path),ipv6_available()) if settings_path.exists() else ENDPOINTS
 assert target in allowed
 old=CONFIG.read_bytes();c=json.loads(old);assert policy_hash(c)==expected
 atomic(ROOT/'recovery-backup.json',c);peer(c)['endpoint']=target
 candidate=ROOT/'recovery-candidate.json';atomic(candidate,c)
 env=os.environ.copy();env['XRAY_LOCATION_ASSET']='/var/lib/dkbox2/geo/current'
 checked=subprocess.run([XRAY,'run','-test','-config',str(candidate)],env=env,capture_output=True,timeout=15)
 if checked.returncode:raise RuntimeError('candidate rejected')
 assert CONFIG.read_bytes()==old,'concurrent config edit'
 try:
  candidate.replace(CONFIG)
  if run(['systemctl','restart',UNIT],timeout=20).returncode:raise RuntimeError('test restart failed')
  if run(['systemctl','is-active','--quiet',UNIT]).returncode:raise RuntimeError('test inactive after restart')
 except Exception:
  atomic(CONFIG,json.loads(old));run(['systemctl','restart',UNIT],timeout=20);raise

def main():
 assert os.geteuid()==0
 with (ROOT/'recovery.lock').open('a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:return
  tick()

def tick():
 from warp_transaction import recover_pending
 if not recover_pending(ROOT):
  audit({'event':'transaction_recovery_needed'});return
 state_path=ROOT/'recovery-state.json';s=json.loads(state_path.read_text()) if state_path.exists() else {}
 if (ROOT/'recovery-disabled').exists():
  s.update(status='paused',time=time.time());atomic(state_path,s);return
 # A deliberate stop must not be undone by this watchdog.
 if run(['systemctl','is-active','--quiet',UNIT]).returncode:
  s.update(status='stopped',time=time.time());atomic(state_path,s);return
 c=json.loads(CONFIG.read_text());ep=peer(c)['endpoint'];expected=policy_hash(c)
 if s.get('policy_hash',expected)!=expected:
  s.update(status='config_changed',time=time.time());atomic(state_path,s);audit({'event':'config_changed_no_action'});return
 previous_status=s.get('status')
 s['policy_hash']=expected
 start=int(run(['systemctl','show',UNIT,'-p','ActiveEnterTimestampMonotonic','--value']).stdout.strip())/1e6
 age=float(Path('/proc/uptime').read_text().split()[0])-start
 settings_path=ROOT/'warp-settings.json';settings=None
 if settings_path.exists():
  try:settings=warp_settings.load(settings_path)
  except (ValueError,OSError):
   s.update(status='settings_error',time=time.time());atomic(state_path,s);audit({'event':'invalid_settings_no_action'});return
 result=probe();now=time.time();s,target=decision(s,now,not result.get('failed'),age,ep,settings,ipv6_available() if settings else False)
 s.update(time=now,endpoint=ep,probe=result)
 if target:
  # Persist budget before any mutation, including crash/error paths.
  atomic(state_path,s)
  try:
   recover(target,expected);audit({'event':'restarted_test_only','unit':UNIT,'from':ep,'to':target})
   time.sleep(2);checked=probe();s['post_probe']=checked
   if not checked.get('failed'):s.update(status='healthy',failures=0,last_ok=time.time(),last_good_endpoint=target)
   s['endpoint']=target
  except Exception as e:s['status']='recovery_error';audit({'event':'recovery_error','type':type(e).__name__})
 transport = s.get('post_probe',result) if target else result
 warp_health.annotate(s,transport,HEALTH_PORT)
 application,restart_application=warp_health.application_recovery(s,s['youtube'],time.time(),eligible=not target and age>=180 and not transport.get('failed'))
 s.update(application)
 if restart_application and not target and age>=180 and not transport.get('failed'):
  atomic(state_path,s)
  audit({'event':'application_recovery_test_only','unit':UNIT})
  if run(['systemctl','restart',UNIT],timeout=20).returncode==0:
   warp_health.annotate(s,{},HEALTH_PORT)
   if s['youtube']['ok']:s['status']='healthy'
  else:s['status']='recovery_error'

 if s.get('status')!=previous_status:audit({'event':'health_transition','status':s.get('status'),'endpoint':s.get('endpoint')})
 atomic(state_path,s)
 print(json.dumps({k:s.get(k) for k in ('status','failures','attempts','endpoint','time')}))
if __name__=='__main__':main()
