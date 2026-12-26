#!/usr/bin/env python3
"""Fresh or later optional WARP installation. Existing accounts are preserved."""
import argparse,hashlib,json,os,platform,pwd,subprocess,urllib.request,fcntl
from pathlib import Path
from native_transaction import atomic
ROOT=Path('/var/lib/dkbox-warp-lab')
STATE=Path('/var/lib/dkbox2/warp-install.json')
VERSION='2.3.1'

def run(args,timeout=90,**kw):
 p=subprocess.run(args,capture_output=True,timeout=timeout,**kw)
 if p.returncode:
  # Details stay in a private local log; do not expose credentials in the menu.
  folder=Path('/var/lib/dkbox2/install/logs');folder.mkdir(parents=True,exist_ok=True,mode=0o700)
  import tempfile
  fd,name=tempfile.mkstemp(prefix='warp-child-',suffix='.log',dir=folder)
  with os.fdopen(fd,'wb') as log:
   for value in (p.stdout,p.stderr):log.write(value.encode() if isinstance(value,str) else value or b'')
  raise RuntimeError('Этап установки WARP не завершён: '+Path(args[0]).name+'; подробности: '+name)
 return p

def plan(with_slots=True):
 import warp_management,warp_slots
 state=warp_management.status()
 return {'installed':state['installed'],'active':state.get('service')=='active',
         'slots':{f:warp_slots.status(f)['installed'] for f in ('ipv4-only','ipv6-only','auto')},
         'with_slots':with_slots,'vpn_restart':False,'system_routes_changed':False,'registration_terms':'Регистрация нового устройства Cloudflare WARP',
         'stages':['Проверенные файлы wgcf','Служебная учётная запись','Регистрация выходов WARP','OxiDNS → другие ноды → Cloudflare → Google','Проверка YouTube','IPv4/IPv6/AUTO и режим ноды без третьего туннеля']+(['Межнодовый резерв WARP · IPv4 → IPv6','Зарубежная нода · одно дополнительное устройство WARP для поиска RU'] if with_slots else [])}

def prerequisites():
 architecture={'x86_64':'amd64','aarch64':'arm64'}.get(platform.machine())
 if not architecture:raise ValueError('Архитектура WARP не поддержана')
 try:owner=pwd.getpwnam('dkbox-warp-lab')
 except KeyError:
  run(['useradd','--system','--no-create-home','--shell','/usr/sbin/nologin','dkbox-warp-lab']);owner=pwd.getpwnam('dkbox-warp-lab')
 ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
 if ROOT.is_symlink():raise ValueError('Каталог регистрации не должен быть ссылкой')
 os.chown(ROOT,owner.pw_uid,owner.pw_gid)
 binary=ROOT/'wgcf'
 if not binary.exists():
  base='https://github.com/ViRb3/wgcf/releases/download/v'+VERSION+'/'
  name='wgcf_'+VERSION+'_linux_'+architecture
  with urllib.request.urlopen(base+name,timeout=40) as response:data=response.read(32*1024*1024)
  with urllib.request.urlopen(base+'checksums.txt',timeout=20) as response:checks=response.read(128*1024).decode()
  digest=hashlib.sha256(data).hexdigest()
  if not any(len(line.split())==2 and line.split()[0]==digest and line.split()[1].lstrip('*')==name for line in checks.splitlines()):raise ValueError('Контрольная сумма wgcf не совпала')
  atomic(binary,data);binary.chmod(0o755)
 elif binary.is_symlink() or not os.access(binary,os.X_OK):raise ValueError('Проверьте существующий wgcf; замена запрещена')
 return binary

def install(with_slots=True):
 lock=Path('/run/lock/dkbox2-warp-install.lock')
 with lock.open('w') as stream:
  fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
  return _install(with_slots)

COMMON_ROOT=Path('/var/lib/dkbox-warp-tests')

def _install(with_slots=True):
 import warp_management,warp_slots,warp_health
 if os.geteuid()!=0:raise PermissionError('root required')
 state={'state':'preparing','slots':[]};STATE.parent.mkdir(parents=True,exist_ok=True)
 atomic(STATE,json.dumps(state).encode())
 try:
  existing=warp_management.status()['installed']
  fresh_slots=with_slots and not existing
  if fresh_slots:
   prerequisites()
   COMMON_ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
  elif not existing:
   binary=prerequisites()
   if not (ROOT/'wgcf-account.toml').exists():__import__('warp_registration').execute(ROOT,binary,'register')
   if not (ROOT/'wgcf-profile.conf').exists():__import__('warp_registration').execute(ROOT,binary,'generate')
   if not (ROOT/'wgcf-profile.conf').is_file():raise ValueError('Профиль регистрации отсутствует')
   run(['python3',str(Path(__file__).with_name('install-warp-egress.py')),'--mode','auto','--apply'],timeout=300)
  state['common_healthy']=False if fresh_slots else bool(warp_management.health().get('warp_ok') and warp_health.youtube(19492,api=True)['ok'])
  if not state['common_healthy'] and not with_slots:raise ValueError('Общий WARP или YouTube не прошёл проверку')
  if with_slots:
   for family in ('ipv4-only','ipv6-only','auto'):
    status=warp_slots.status(family)
    if status['installed']:state['slots'].append({'family':family,'state':'preserved' if status.get('healthy') and not status.get('stale') else 'requires_repair','active':status.get('active')});continue
    if family=='ipv6-only' and not warp_slots.ipv6_available():state['slots'].append({'family':family,'state':'no_ipv6_route'});continue
    try:
     with warp_slots.locked():status=warp_slots.install(family)
     state['slots'].append({'family':family,'state':'installed' if status.get('healthy') and not status.get('stale') else 'requires_repair','active':status.get('active')})
    except Exception:state['slots'].append({'family':family,'state':'requires_repair'})
   ready={s['family'] for s in state['slots'] if s['state'] in ('preserved','installed')}
   if fresh_slots:
    state['common_healthy']='auto' in ready and warp_slots.probe('node')
    if 'auto' in ready and not state['common_healthy']:
     import install_progress
     if install_progress.fresh_retry('auto-retry',2,5):
      state['common_healthy']=warp_slots.probe('node')
   if ready=={'ipv4-only','ipv6-only','auto'}:
    from warp_link_bridge import install as install_links
    state['interhop']=install_links()
   else:
    state['interhop']={'state':'no_ipv6_route' if any(r['state']=='no_ipv6_route' for r in state['slots']) else 'requires_repair'}
   if 'ipv4-only' in ready:
    import warp_search
    if warp_search.enabled_node():
     try:
      state['regional_search']=warp_search.install(provision=True)
      warp_search.add_second()
     except Exception:
      state['regional_search']='requires_repair'
  state.update(state='ready' if state.get('regional_search')!='requires_repair' and state['common_healthy'] and all(r['state'] in ('preserved','installed','no_ipv6_route') for r in state['slots']) else 'incomplete',existing_preserved=existing,vpn_changed=False)
 except BaseException:
  state['state']='failed_keys_preserved';atomic(STATE,json.dumps(state).encode());raise
 atomic(STATE,json.dumps(state).encode());return state

def main():
 p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');p.add_argument('--common-only',action='store_true');a=p.parse_args()
 result=install(not a.common_only) if a.apply else plan(not a.common_only)
 print(json.dumps(result,ensure_ascii=False))
 if a.apply and result['state']!='ready':raise SystemExit(1)

if __name__=='__main__':main()
