"""Secret-free WARP inspection, drafts and guarded split-test policy application."""
import argparse,datetime,hashlib,json,os,subprocess,tempfile
from pathlib import Path
import warp_settings
ROOT=Path('/var/lib/dkbox-warp-tests')
DRAFT=Path('/var/lib/dkbox2/warp/draft.json')

def run(args):return subprocess.run(args,capture_output=True,text=True,timeout=8)
def revision():return hashlib.sha256(DRAFT.read_bytes() if DRAFT.exists() else b'').hexdigest()

def history():
 import re
 folder=ROOT/'operations';rows=[]
 if not folder.exists():return {'operations':[]}
 files=[p/'result.json' for p in folder.iterdir() if not p.is_symlink() and p.is_dir() and re.fullmatch('[a-f0-9]{32}',p.name)]
 files=[p for p in files if p.is_file() and not p.is_symlink()]
 for p in sorted(files,key=lambda p:p.stat().st_mtime,reverse=True)[:10]:
  row={'operation':p.parent.name,'updated_at':datetime.datetime.fromtimestamp(p.stat().st_mtime,datetime.timezone.utc).isoformat(),'state':'unknown'}
  try:
   if p.stat().st_size>65536:raise ValueError('oversized receipt')
   d=json.loads(p.read_text())
   if d.get('applied') is True:row['state']='applied'
   elif d.get('rollback_verified') is True:row['state']='restored'
   elif d.get('rolled_back') is True:row['state']='restore_unverified'
  except (OSError,ValueError,AttributeError):pass
  rows.append(row)
 return {'operations':rows}
def status():
 now=datetime.datetime.now(datetime.timezone.utc).isoformat()
 result={'checked_at':now,'installed':False,'draft_revision':revision(),'draft':warp_settings.load(DRAFT)}
 import warp_auto
 if warp_auto.shared():
  import warp_slots,warp_dns_chain
  mode=warp_auto.node_mode()
  auto=warp_slots.status('auto')
  selected=auto.get('selection',{}).get('node_selected')
  states=warp_dns_chain.states()
  item=warp_slots.status(selected) if selected in warp_auto.SOURCES else {}
  result.update(installed=True,shared=True,unit='dkbox2-warp-slot-auto',outer_mode=mode,
      service='active' if auto.get('active') else 'inactive',outer_family={'ipv4-only':4,'ipv6-only':6}.get(selected),
      slot_dns=states,dns_provider=states.get(selected),endpoint=item.get('endpoint','—'),
      mtu=item.get('mtu'),stale=auto.get('stale') or item.get('stale',True),recovery={'youtube':item.get('youtube')})
  return result
 cfg=ROOT/'warp-egress.json'
 if not cfg.exists():cfg=ROOT/'config.json'
 if not cfg.exists():return result
 c=json.loads(cfg.read_text());out=next((o for o in c.get('outbounds',[]) if o.get('tag')=='warp' and o.get('protocol')=='wireguard'),None)
 if not out:return result
 s=out['settings'];result.update(installed=True,endpoint=s['peers'][0]['endpoint'],mtu=s.get('mtu'),unit='dkbox-warp-egress' if cfg.name=='warp-egress.json' else 'dkbox-warp-tests')
 dns=c.get('dns',{})
 result['dns_provider']='cloudflare' if dns.get('servers')==['1.1.1.1'] else 'oxidns' if dns.get('servers')==['tcp+local://127.0.0.1:5354'] and out.get('targetStrategy')=='ForceIPv4' else 'custom' if dns.get('servers') else 'system'
 result['dns_strategy']=dns.get('queryStrategy') if dns.get('queryStrategy') in ('UseIPv4','UseIPv6','UseIP') else None
 result['payload_families']=[family for family,present in [(4,any(':' not in a for a in s.get('address',[]))),(6,any(':' in a for a in s.get('address',[])))] if present]
 result['service']=run(['systemctl','is-active',result['unit']]).stdout.strip()
 state=ROOT/'recovery-state.json'
 if state.exists():
  data=json.loads(state.read_text());result['recovery']={k:data.get(k) for k in ('status','time','last_ok','failures','attempts','youtube')}
  result['stale']=not isinstance(data.get('time'),(int,float)) or datetime.datetime.now().timestamp()-data['time']>90
 else:result['stale']=True
 result['policy']=warp_settings.load(ROOT/'warp-settings.json') if (ROOT/'warp-settings.json').exists() else None
 result['outer_family']=warp_settings.endpoint_family(result['endpoint'])
 result['outer_mode']=result['policy']['outer_mode'] if result['policy'] else None
 import warp_dns_chain
 result['slot_dns']=warp_dns_chain.states()
 if not DRAFT.exists() and result['policy']:result['draft']=result['policy'].copy()
 return result

def health():
 s=status()
 if not s['installed'] or s['service']!='active':return {'ok':False,'reason':'WARP не запущен','checked_at':s['checked_at']}
 port='19492' if s.get('shared') or s['unit']=='dkbox-warp-egress' else '19491'
 p=run(['curl','--noproxy','','-4','-fsS','--connect-timeout','2','--max-time','4','--proxy','socks5h://127.0.0.1:'+port,'https://1.1.1.1/cdn-cgi/trace'])
 fields=dict(line.split('=',1) for line in p.stdout.splitlines() if '=' in line)
 import ipaddress
 try:ip= str(ipaddress.ip_address(fields.get('ip','')))
 except ValueError:ip=None
 warp_ok=p.returncode==0 and fields.get('warp') in ('on','plus') and ip is not None
 probes=[]
 if warp_ok:
  from concurrent.futures import ThreadPoolExecutor
  with ThreadPoolExecutor(max_workers=2) as pool:
   probes=list(pool.map(lambda target:external_probe(port,*target),[
    ('YouTube','https://www.youtube.com/generate_204'),('GitHub','https://github.com/robots.txt')]))
 return {'ok':warp_ok and all(row['ok'] for row in probes),'warp_ok':warp_ok,'ip':ip,'probes':probes,'checked_at':s['checked_at'],
  'scope':'Разовая проверка выхода и двух внешних сервисов; не гарантия длительной работы.'}

def external_probe(port,name,url):
 try:
  p=run(['curl','--noproxy','','-4','-sS','--connect-timeout','3','--max-time','4','--max-filesize','1048576','--proxy','socks5h://127.0.0.1:'+port,'-o','/dev/null','-w','%{http_code} %{time_total}',url])
  code,seconds=p.stdout.split();seconds=float(seconds)
  error=('Запрос не выполнен' if p.returncode else 'Сайт вернул HTTP '+code if code not in ('200','204') else 'Ответ дольше 1 секунды' if seconds>1 else None)
  return {'name':name,'ok':error is None,'http_code':code,'seconds':seconds,'error':error}
 except (OSError,ValueError,subprocess.SubprocessError):return {'name':name,'ok':False,'seconds':None,'error':'Нет результата проверки'}

def save_draft(settings,expected):
 import fcntl
 c=warp_settings.validate(settings);DRAFT.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 with (DRAFT.parent/'draft.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX)
  if expected!=revision():raise ValueError('Черновик изменился: откройте настройки заново')
  if DRAFT.exists():
   backup=DRAFT.parent/('draft.'+expected+'.backup');backup.write_bytes(DRAFT.read_bytes());backup.chmod(0o600)
  fd,name=tempfile.mkstemp(dir=DRAFT.parent,prefix='.draft-')
  try:
   with os.fdopen(fd,'w') as f:json.dump(c,f);f.flush();os.fsync(f.fileno())
   os.replace(name,DRAFT)
  finally:Path(name).unlink(missing_ok=True)
 return {'saved':True,'applied':False,'revision':revision()}

def main():
 p=argparse.ArgumentParser();p.add_argument('action',choices=['status','health','history','draft','plan','apply','mode-plan','mode-set','dns-plan','dns-set']);p.add_argument('--provider',choices=['cloudflare','oxidns','fleet','slots-cloudflare']);p.add_argument('--settings');p.add_argument('--expected');p.add_argument('--revision');p.add_argument('--mode',choices=['ipv4-only','ipv6-only','auto']);a=p.parse_args()
 if a.action in ('dns-plan','dns-set'):
  import warp_dns
  result=warp_dns.plan(a.provider) if a.action=='dns-plan' else warp_dns.apply(a.provider,a.expected,a.revision)
 elif a.action in ('mode-plan','mode-set'):
  import warp_apply
  if not a.mode:raise ValueError('Выберите режим WARP')
  import warp_auto
  if warp_auto.shared():
   result=warp_auto.node_plan(a.mode) if a.action=='mode-plan' else warp_auto.set_node_mode(a.mode,a.expected,a.revision)
  else:result=warp_apply.mode_plan(a.mode) if a.action=='mode-plan' else warp_apply.set_mode(a.mode,a.expected,a.revision)
 elif a.action in ('plan','apply'):
  import warp_apply
  result=warp_apply.plan() if a.action=='plan' else warp_apply.apply(a.expected,a.revision)
 else:result=status() if a.action=='status' else health() if a.action=='health' else history() if a.action=='history' else save_draft(json.loads(a.settings),a.expected)
 print(json.dumps(result,ensure_ascii=False))
 if a.action in ('apply','mode-set','dns-set') and not result['applied']:raise SystemExit(1)
if __name__=='__main__':main()
