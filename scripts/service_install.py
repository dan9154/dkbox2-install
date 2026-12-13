"""Optional services on an existing native node: explicit plans, jobs and receipts."""
import argparse,fcntl,hashlib,importlib.util,json,os,re,shutil,subprocess,time,uuid
from pathlib import Path
from native_transaction import atomic,digest
from node_config import load_node,validate_node
ROOT=Path('/opt/dkbox2');BASE=Path('/var/lib/dkbox2/service-install');NODE=ROOT/'config/node.json'
SERVICES={'warp':'☁️ WARP','dns':'🌐 OxiDNS · DoH/DoT','lampac':'🎬 Lampac','embedded-ts':'🎞 Встроенный TorrServer','torrserver':'📺 Отдельный TorrServer','mtproto':'✈️ Telegram MTProto','guard':'🛡 Guard'}
MARKERS={'warp':'/var/lib/dkbox-warp-tests/warp-egress.json','dns':'/etc/dkbox2-dns/config.json','lampac':'/opt/lampac/init.conf','torrserver':'/etc/dkbox2-torrserver/registry.json','mtproto':'/etc/dkbox2-mtproto/registry.json','guard':'/etc/dkbox-guard/policy.json'}
def token(value):
 if not isinstance(value,str) or not re.fullmatch('[a-f0-9]{32}',value):raise ValueError('Некорректная операция')
 return value
def folder(value):return BASE/token(value)
def installed(service):
 if service=='embedded-ts':
  p=Path('/opt/lampac/init.conf')
  if not p.exists():return False
  c=json.loads(p.read_bytes())
  return isinstance(c.get('TorrServer'),dict) and 'TorrServer' not in c.get('BaseModule',{}).get('SkipModules',[])
 return Path(MARKERS[service]).exists()
def options(service,value,node):
 if service not in SERVICES or not isinstance(value,dict):raise ValueError('Выберите сервис')
 allowed={'dns':{'dns_host'},'torrserver':{'torrserver_site'},'mtproto':{'telegram_site','telegram_address'},'lampac':{'access'}}.get(service,set())
 if set(value)-allowed:raise ValueError('Неизвестный параметр сервиса')
 result=dict(node)
 for key,v in value.items():
  if key=='access':
   if v not in ('open','closed'):raise ValueError('Выберите режим Lampac')
  else:result[key]=v
 validate_node(result)
 for key in allowed-{'access'}:
  if not result.get(key):raise ValueError('Укажите имя: '+key)
 return result

def snapshot():
 paths=[NODE,Path('/etc/dkbox-xray/server.json'),Path('/var/lib/dkbox2/users/registry.json')]
 return {str(p):digest(p.read_bytes()) if p.exists() else None for p in paths}
def observed_job(value):
 # Read-only reconciliation: never turn an interrupted install into success or
 # overwrite a receipt while its worker might still be writing it.
 value=dict(value)
 if value.get('state')=='awaiting_acceptance':
  import mtproto_ingress_tx as ingress
  path=ingress.folder(token(value['publication']))/'state.json'
  if path.exists():
   publication=json.loads(path.read_bytes())
   if publication['state']=='rolled_back':value.update(state='rolled_back',error='Публикация Telegram откачена; прежний вход восстановлен')
   elif publication['state']=='committed':value.update(state='ready')
 elif value.get('state') in ('queued','running') and time.time()-value.get('started',time.time())>60:
  try:
   result=subprocess.run(['systemctl','show','dkbox2-service-install-'+token(value['id'])+'.service','--property=ActiveState','--value'],capture_output=True,timeout=5)
   if result.returncode==0 and result.stdout.decode().strip() in ('inactive','failed'):
    value.update(state='interrupted',error='Процесс установки завершился без подтверждённого результата. Сохранены журнал и ключи; проверьте частично установленный сервис перед повтором')
  except (OSError,subprocess.TimeoutExpired):pass
 return value
def jobs():
 result=[]
 for p in sorted(BASE.glob('*/state.json'),key=lambda p:p.stat().st_mtime,reverse=True):
  v=observed_job(json.loads(p.read_bytes()));result.append({k:v.get(k) for k in ('id','service','state','stage','started','finished','error','external_acceptance','publication')})
 return result[:30]
def inventory():
 return {'services':[{'id':k,'label':v,'installed':installed(k)} for k,v in SERVICES.items()],'operations':jobs()}
def plan(service,opts):
 node=options(service,opts,load_node(required=True))
 if installed(service):raise ValueError('Сервис уже установлен. Откройте управление им; переустановка запрещена')
 if service=='lampac' and (Path('/opt/lampac').exists() or Path('/var/lib/dkbox2/install/fresh-lampac.json').exists()):raise ValueError('Найдены файлы или запись Lampac: нужна проверка прежней установки')
 if service=='embedded-ts':
  if not installed('lampac'):raise ValueError('Сначала установите Lampac')
  data=json.loads(Path(MARKERS['lampac']).read_bytes())
  if not data.get('accsdb',{}).get('enable'):raise ValueError('Встроенный TorrServer требует закрытого Lampac; измените режим доступа в его меню')
 if any(j['state'] in ('queued','running','awaiting_acceptance') for j in jobs()):raise ValueError('Сначала завершите предыдущую установку')
 snap=snapshot();stamp=digest(json.dumps({'service':service,'options':opts,'snapshot':snap},sort_keys=True).encode())
 return {'service':service,'label':SERVICES[service],'options':opts,'node':node,'expected':stamp,'snapshot':snap,'vpn_restart':False,'warning':'Установка новой службы. Для DNS/ТС/Telegram имена должны уже указывать на эту ноду. Nginx может быть плавно перечитан; конфигурация Xray и VPN-пользователи не меняются.','stages':['Проверка отсутствия сервиса','Сохранение исходного состояния','Установка и проверка','Журнал результата; при ошибке закрывается только новая служба']}
def save(state):atomic(folder(state['id'])/'state.json',json.dumps(state,ensure_ascii=False).encode())
def start(service,opts,expected):
 BASE.mkdir(parents=True,mode=0o700,exist_ok=True)
 with (BASE/'install.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  p=plan(service,opts)
  if p['expected']!=expected:raise ValueError('Повторите предпросмотр')
  ident=uuid.uuid4().hex;f=folder(ident);f.mkdir(mode=0o700)
  atomic(f/'node.json',json.dumps(p['node']).encode());shutil.copy2(NODE,f/'node.before.json')
  state={**p,'id':ident,'state':'queued','stage':'подготовка','started':time.time()};save(state)
  try:subprocess.run(['systemd-run','--unit=dkbox2-service-install-'+ident,'--collect','--property=CPUQuota=25%','--property=CPUWeight=10','--property=RuntimeMaxSec=45m','python3',str(Path(__file__)),'run','--operation',ident],capture_output=True,check=True,timeout=15)
  except BaseException:state['state']='launch_failed';save(state);raise
  return {'ok':True,'operation':ident,'state':'queued'}
def require_running(service):
 ident=os.environ.get('DKBOX_SERVICE_OPERATION','');state=json.loads((folder(ident)/'state.json').read_bytes())
 if state['service']!=service or state['state']!='running':raise ValueError('Нет подтверждённой операции установки')
 if Path(os.environ.get('DKBOX_NODE_CONFIG','')).resolve()!=folder(ident)/'node.json':raise ValueError('Несовпадение параметров установки')
 return state

def run_job(ident):
 f=folder(ident);state=json.loads((f/'state.json').read_bytes())
 if state['state']!='queued':raise ValueError('Установка уже запускалась')
 if snapshot()!=state['snapshot']:
  state.update(state='failed',error='Исходное состояние изменилось; повторите предпросмотр');save(state);raise ValueError('Исходное состояние изменилось')
 service=state['service']
 if installed(service) or service=='lampac' and (Path('/opt/lampac').exists() or Path('/var/lib/dkbox2/install/fresh-lampac.json').exists()):
  state.update(state='failed',error='Сервис появился после предпросмотра; его данные сохранены');save(state);raise ValueError('Сервис уже существует')
 state.update(state='running');save(state)
 env=dict(os.environ,DKBOX_SERVICE_OPERATION=ident,DKBOX_NODE_CONFIG=str(f/'node.json'),NEEDRESTART_MODE='l')
 def run(script,*args):
  state['stage']=script;save(state)
  argv=['bash' if script.endswith('.sh') else 'python3',str(ROOT/'scripts'/script),*args]
  with (f/'private.log').open('ab') as log:
   os.chmod(f/'private.log',0o600);subprocess.run(argv,env=env,stdout=log,stderr=log,check=True,timeout=1200)
 try:
  if service=='warp':run('install-warp-native.py','--apply')
  elif service=='dns':run('install-dns-local.py','--apply');run('install-guard-dns-local.py','--apply')
  elif service in ('torrserver','mtproto'):
   if service=='mtproto' and not list(Path('/etc/nginx/modules-enabled').glob('*stream*.conf')):
    state['stage']='Подготовка модуля Nginx для Telegram';save(state)
    version=subprocess.run(['dpkg-query','-W','-f=${Version}','nginx'],capture_output=True,check=True,timeout=10).stdout.decode().strip()
    if not re.fullmatch('[a-zA-Z0-9.+:~_-]+',version):raise ValueError('Не удалось определить версию Nginx')
    with (f/'private.log').open('ab') as log:
     os.chmod(f/'private.log',0o600);subprocess.run(['apt-get','install','-y','--no-upgrade','libnginx-mod-stream='+version],env=env,stdout=log,stderr=log,check=True,timeout=300)
   run('configure-fresh-'+service+'.py','--existing-node')
  elif service=='lampac':
   run('install-lampac-official.sh','--apply');run('configure-lampac-cover.py')
   marker=Path('/var/lib/dkbox2/install/fresh-lampac.json');marker.parent.mkdir(parents=True,exist_ok=True)
   if marker.exists():raise ValueError('Прежняя запись установки Lampac защищена')
   atomic(marker,json.dumps({'state':'pending','sha256':digest(Path('/opt/lampac/init.conf').read_bytes())}).encode())
   access=state['options'].get('access','closed')
   run('configure-fresh-lampac.py','--access',access,'--modules','online' if access=='closed' else 'metadata','--apply')
   run('configure-lampac-posters.py','--ipv4','--apply')
  elif service=='embedded-ts':
   run('install-lampac-ts-protection.py','--apply');run('manage-lampac-torrserver.py','prepare')
   spec=importlib.util.spec_from_file_location('modules',ROOT/'scripts/manage-lampac-modules.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
   c=m.load(m.CONFIG);enabled={key for key in m.MODULES if m.is_enabled(c,key)}|{'torrserver'}
   run('manage-lampac-modules.py','apply','--enabled',','.join(sorted(enabled)))
  elif service=='guard':run('install-management.py','--apply')
  if service in ('lampac','embedded-ts','torrserver'):run('install-media-auth-guard.py','--apply')
  current=snapshot()
  if current!=state['snapshot']:raise ValueError('Параллельное изменение базовой конфигурации; требуется проверка')
  # Persist only approved public optional service names after successful checks.
  atomic(NODE,(f/'node.json').read_bytes(),NODE.stat())
  state.update(state='ready',finished=time.time(),stage='проверки завершены')
  if service=='mtproto':
   receipt=json.loads(Path('/var/lib/dkbox2/install/mtproto.json').read_bytes());state.update(state='awaiting_acceptance',publication=receipt['operation'],external_acceptance='Проверьте VPN и Telegram через публичный 443 и подтвердите в течение 5 минут; иначе публикация автоматически откатится')
  save(state)
 except BaseException as error:
  state.update(state='failed',finished=time.time(),error='Установка не подтверждена. Подробности сохранены в закрытом журнале операции; ключи не удалены.');
  if isinstance(error,ValueError):state['error']=str(error)
  save(state)
  # Existing services were rejected before launch. Never stop shared Xray/NG/DNS.
  units={'lampac':['lampac'],'torrserver':['dkbox2-torrserver','dkbox2-torrserver-guard'],'mtproto':['dkbox2-mtproto']}.get(service,[])
  if units:subprocess.run(['systemctl','stop',*units],capture_output=True,timeout=30)
  raise

def accept(ident):
 state=json.loads((folder(ident)/'state.json').read_bytes())
 if state['state']!='awaiting_acceptance' or state['service']!='mtproto':raise ValueError('Нет установки, ожидающей подтверждения')
 import mtproto_ingress_tx as ingress
 result=ingress.accept(state['publication'],True);state.update(state='ready',finished=time.time());save(state);return result

def main():
 p=argparse.ArgumentParser();p.add_argument('action',choices=['list','plan','start','run','accept']);p.add_argument('--service',choices=SERVICES);p.add_argument('--options',default='{}');p.add_argument('--expected');p.add_argument('--operation');a=p.parse_args()
 if a.action=='run':run_job(a.operation);return
 r=inventory() if a.action=='list' else plan(a.service,json.loads(a.options)) if a.action=='plan' else start(a.service,json.loads(a.options),a.expected) if a.action=='start' else accept(a.operation)
 print(json.dumps(r,ensure_ascii=False))
if __name__=='__main__':main()
