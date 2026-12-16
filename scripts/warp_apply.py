"""Transactional endpoint policy for split TEST WARP only. Never production Xray."""
import hashlib,json,os,re,subprocess,time,uuid
from pathlib import Path
import warp_management as management
import warp_settings
import warp_transaction as transaction
from native_transaction import atomic
ROOT=Path('/var/lib/dkbox-warp-tests')
UNIT='dkbox-warp-egress.service'
XRAY='/usr/local/lib/dkbox-xray/xray'
def run(args):return subprocess.run(args,capture_output=True,text=True,timeout=25)
def digest(b):return hashlib.sha256(b).hexdigest()
def plan(settings_override=None):
 import warp_auto
 if warp_auto.shared():return {'allowed':False,'reasons':['Используйте выбор режима ноды и DNS выходов.']}
 cpath=ROOT/'warp-egress.json';reasons=[]
 if not cpath.exists():return {'allowed':False,'reasons':['Нужна отдельная служба тестового выхода WARP.']}
 c=json.loads(cpath.read_text());out=next(o for o in c['outbounds'] if o.get('tag')=='warp' and o.get('protocol')=='wireguard')
 settings=warp_settings.validate(settings_override) if settings_override is not None else warp_settings.load(management.DRAFT)
 if settings_override is None and not management.DRAFT.exists():reasons.append('Сначала сохраните черновик настроек.')
 # Refuse writing a policy that the installed watchdog would silently ignore.
 helper=ROOT/'recovery.py';source=Path(__file__).with_name('warp-test-recovery.py')
 installed_module=ROOT/'warp_settings.py';module_source=Path(__file__).with_name('warp_settings.py')
 if not helper.exists() or not source.exists() or helper.read_bytes()!=source.read_bytes() or not installed_module.exists() or installed_module.read_bytes()!=module_source.read_bytes():
  reasons.append('Сначала требуется согласованное обновление тестового recovery и его модуля настроек.')
 recovery_tx=ROOT/'warp_transaction.py'
 if not recovery_tx.exists() or recovery_tx.read_bytes()!=Path(__file__).with_name('warp_transaction.py').read_bytes():
  reasons.append('Требуется обновить механизм восстановления операций WARP.')
 quota=run(['systemctl','show','dkbox-warp-test.slice','-p','CPUQuotaPerSecUSec','--value']).stdout.strip()
 match=re.fullmatch(r'(\d+(?:\.\d+)?)(us|ms|s)',quota)
 micros=float(match[1])*{'us':1,'ms':1000,'s':1000000}[match[2]] if match else None
 if micros!=settings['cpu_quota_percent']*10000:reasons.append('Этот этап не меняет лимит CPU: черновик должен совпадать с действующим лимитом slice.')
 ipv6=run(['ip','-6','route','get','2606:4700:d0::a29f:c001']).returncode==0
 choices=warp_settings.endpoints(settings,ipv6)
 current=out['settings']['peers'][0]['endpoint']
 target=current if settings['outer_mode']=='auto' and current in choices else (choices[0] if choices else current)
 if not choices:reasons.append('На ноде нет маршрута IPv6. Выберите IPv4 или AUTO.')
 if run(['systemctl','is-active','--quiet',UNIT]).returncode:reasons.append('Тестовый WARP остановлен: автоматический запуск запрещён.')
 return {'allowed':not reasons,'reasons':reasons,'from':out['settings']['peers'][0]['endpoint'],'to':target,
 'expected':digest(cpath.read_bytes()),'draft_revision':management.revision(),'settings':settings,
 'scope':'Все подключения, направленные через WARP этой ноды. Основной Xray не перезапускается.',
 'interruption':'При смене адреса будет перерыв WARP. При ошибке выполняется проверяемый откат.'}

def healthy():
 for attempt in range(3):
  try:
   if management.health().get('warp_ok'):return True
  except (OSError,ValueError,subprocess.SubprocessError):pass
  if attempt<2:time.sleep(2)
 return False

def apply(expected,draft_revision,settings_override=None,expected_policy=None,dns_provider=None):
 import fcntl
 management.DRAFT.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 with (management.DRAFT.parent/'draft.lock').open('a') as draft_lock,(ROOT/'recovery.lock').open('a') as lock:
  fcntl.flock(draft_lock,fcntl.LOCK_EX);fcntl.flock(lock,fcntl.LOCK_EX)
  if not transaction.recover_pending(ROOT):raise ValueError('Предыдущая операция WARP требует восстановления')
  policy_path=ROOT/'warp-settings.json'
  if expected_policy is not None and digest(policy_path.read_bytes() if policy_path.exists() else b'')!=expected_policy:
   raise ValueError('Настройки WARP изменились; повторите предпросмотр')
  p=plan() if settings_override is None else plan(settings_override)
  if not p['allowed']:raise ValueError('; '.join(p['reasons']))
  if p['expected']!=expected or p['draft_revision']!=draft_revision:raise ValueError('Конфигурация или черновик изменились. Откройте план заново.')
  cfg=ROOT/'warp-egress.json';policy=ROOT/'warp-settings.json'
  before=cfg.read_bytes();old_policy=policy.read_bytes() if policy.exists() else None
  candidate=json.loads(before);out=next(o for o in candidate['outbounds'] if o.get('tag')=='warp');out['settings']['peers'][0]['endpoint']=p['to']
  state_change=None
  if dns_provider is not None:
   import warp_dns
   if dns_provider=='oxidns' and not warp_dns.probe_local():raise ValueError('Наш OxiDNS не отвечает; изменение отменено')
   candidate=warp_dns.candidate(json.loads(before),dns_provider)
   state_path=ROOT/'recovery-state.json'
   old_state=state_path.read_bytes() if state_path.exists() else None
   state_change=(old_state,warp_dns.recovery_state(json.loads(before),candidate,old_state))
  folder=ROOT/'operations'/uuid.uuid4().hex;folder.mkdir(parents=True,mode=0o700)
  atomic(folder/'config.before',before)
  if old_policy is not None:atomic(folder/'policy.before',old_policy)
  proposed=folder/'candidate.json';atomic(proposed,json.dumps(candidate).encode())
  checked=subprocess.run([XRAY,'run','-test','-config',str(proposed)],capture_output=True,timeout=20,
   env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))
  if checked.returncode:raise ValueError('Xray отклонил тестовую конфигурацию; настройки не менялись.')
  if cfg.read_bytes()!=before or management.revision()!=draft_revision:raise ValueError('Состояние изменилось во время проверки.')
  new_policy=json.dumps(p['settings']).encode()
  receipt=transaction.begin(folder,before,old_policy,proposed.read_bytes(),new_policy,state_change)
  try:
   atomic(cfg,proposed.read_bytes());atomic(policy,new_policy)
   if state_change is not None:atomic(state_path,state_change[1])
   changed=json.loads(before)!=candidate
   if (changed and run(['systemctl','restart',UNIT]).returncode) or not healthy():raise RuntimeError('Выход через WARP не подтверждён')
   if dns_provider is not None:
    from warp_health import youtube
    if not youtube(19492).get('ok'):raise RuntimeError('YouTube через выбранный DNS не подтверждён')
   receipt.update(applied=True,pending=False)
  except BaseException:
   try:
    # Same durable implementation is used by the watchdog after process death.
    transaction.restore(ROOT,folder,receipt)
   except (OSError,ValueError,subprocess.SubprocessError):receipt.update(pending=True,rollback_verified=False)
  atomic(folder/'result.json',json.dumps(receipt).encode())
  return receipt

def mode_plan(mode):
 settings=warp_settings.load(ROOT/'warp-settings.json');settings['outer_mode']=mode
 result=plan(settings)
 # Bind mode selection to the applied policy as well as the egress config.
 policy=ROOT/'warp-settings.json'
 result['policy_revision']=digest(policy.read_bytes() if policy.exists() else b'')
 return result

def set_mode(mode,expected,policy_revision):
 p=mode_plan(mode);policy=ROOT/'warp-settings.json'
 if p['expected']!=expected or p['policy_revision']!=policy_revision:raise ValueError('Состояние WARP изменилось; повторите предпросмотр')
 # apply rechecks the config and locks the shared watchdog; policy revision is
 # checked again inside the same lock via the expected_policy argument below.
 return apply(expected,management.revision(),p['settings'],policy_revision)
