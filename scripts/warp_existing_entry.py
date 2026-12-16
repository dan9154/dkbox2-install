"""Bounded in-place adoption entry; fixed config path, timed rollback, no JSON RPC."""
import json,time,tempfile,importlib.util
from pathlib import Path
import native_transaction as tx
import native_core_update as core
import relay_model
import warp_profiles
import warp_reserve
import warp_chain_model
import warp_existing_policy as policy
from warp_stage_store import StageStore
from node_config import load_node
ROOT=Path('/var/lib/dkbox2/warp-existing-entry')
CONFIG=Path('/etc/dkbox-xray/server.json')

def metadata(token):return ROOT/(relay_model.operation(token)+'.json')
def catalog():return warp_profiles.load_catalog(CONFIG.parent)
def revision(raw,cat):return tx.digest(raw+b'\0'+json.dumps(cat,sort_keys=True,separators=(',',':')).encode())
def store():
 def activate():tx.run(['systemctl','restart','dkbox-xray'])
 def healthy():
  try:tx.run(['systemctl','is-active','--quiet','dkbox-xray']);return True
  except Exception:return False
 return StageStore(ROOT/'transactions',CONFIG,load_node(required=True)['node'],lambda p:tx.validate('xray',p),activate,healthy)

def handle(request):
 action=request['action'].removeprefix('existing-')
 if action=='plan':
  raw=CONFIG.read_bytes();cat=catalog()
  return {'ok':True,'expected':revision(raw,cat),**policy.describe(json.loads(raw),cat,request['profile'])}
 token=relay_model.operation(request['operation']);s=store()
 if action=='status':
  if not (s.folder(token)/'state.json').exists():return {'ok':True,'state':'absent'}
  state=s.read(token);return {'ok':True,'state':'committed' if state['state']=='accepted' else 'rolled_back' if state['state']=='restored' else 'awaiting_acceptance','deadline':state['deadline']}
 with core.config_lock():
  if action=='prepare':
   core.ensure_idle();raw=CONFIG.read_bytes();cat=catalog()
   if revision(raw,cat)!=request['expected']:raise ValueError('Каскад изменился; повторите предпросмотр')
   candidate,receipt=policy.bind(json.loads(raw),cat,request['profile'],request['offer'])
   if 'choice' in request:
    selected=warp_chain_model.choice(request['choice']);warp_chain_model.require_healthy(selected)
    candidate=warp_profiles.candidate(candidate,cat,request['profile'],selected['traffic'],selected['family'])
   if request.get('reserve',False):
    tx.run(['systemctl','is-active','--quiet','dkbox2-warp-reserve-health.timer'])
    candidate=warp_reserve.build(candidate,cat,request['profile'],True)
   ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
   if metadata(token).exists():raise ValueError('Операция уже существует; проверьте её состояние')
   tx.atomic(metadata(token),json.dumps(receipt).encode())
   result=s.prepare(token,tx.digest(raw),lambda _:candidate)
   unit='dkbox2-existing-warp-'+token
   tx.run(['systemd-run','--unit='+unit,'--on-active=5m','--timer-property=AccuracySec=1s','/usr/bin/python3',str(Path(__file__).resolve()),'recover',token])
   tx.run(['systemctl','is-active','--quiet',unit+'.timer'])
   return result
  if action=='activate':return s.apply(token)
  if action=='accept':
   if s.read(token)['state']!='accepted' and s.read(token)['deadline']<=time.time():raise ValueError('Срок подтверждения истёк')
   return s.accept(token)
  if action=='recover':
   state=s.read(token)
   if state['state']=='accepted':return {'ok':True,'state':'committed'}
   return s.restore(token,{k:state[k] for k in ('before','after')})
  if action.startswith('warp-'):
   state=s.read(token)
   if state['state']!='accepted':raise ValueError('Сначала подтвердите работу каскада')
   meta=json.loads(metadata(token).read_bytes());cat=catalog();profile=meta['profile'];config=json.loads(CONFIG.read_bytes())
   if cat.get(profile,{}).get('uuid')!=meta['uuid']:raise ValueError('Профиль удалён или создан заново')
   if policy.describe(config,cat,profile)['relay_uuid']!=meta['relay_uuid']:raise ValueError('Маршрут каскада изменён вне управления')
   if action=='warp-status':return {'ok':True,'youtube_path':warp_chain_model.entry_youtube_status(config,cat,profile),'reserve':warp_reserve.enabled(config,profile),'choice':{'traffic':warp_profiles.owned(config,profile,warp_profiles.identities(config,cat,profile)) or 'off','family':warp_profiles.family(config,profile)}}
   selected=warp_chain_model.choice(request['choice']);warp_chain_model.require_healthy(selected)
   module_path=Path(__file__).with_name('manage-warp-profiles.py');spec=importlib.util.spec_from_file_location('existing_profile_manager',module_path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
   raw,before,candidate,cat=module.prepare(profile,selected['traffic'],request.get('expected'),selected['family'])
   candidate=warp_chain_model.entry_youtube(candidate,cat,profile,managed_only=False)
   if action=='warp-plan':return {'ok':True,'expected':module.revision(raw,cat),'changed':before!=candidate,'choice':selected}
   # tx.apply takes the same core lock itself; release before applying, guarded
   # by the content hash below. This branch is handled outside this lock.
   raise ValueError('Use the separate guarded apply path')
 raise ValueError('Unsupported adoption action')

def apply_choice(request):
 # Re-run all read-only receipt/revision checks, then let tx.apply own its lock.
 plan=handle({**request,'action':'existing-warp-plan'})
 if plan['expected']!=request['expected']:raise ValueError('Повторите предпросмотр')
 token=relay_model.operation(request['operation']);meta=json.loads(metadata(token).read_bytes())
 raw=CONFIG.read_bytes();cat=catalog()
 if revision(raw,cat)!=request['expected']:raise ValueError('Конфигурация изменилась')
 selected=warp_chain_model.choice(request['choice']);before=json.loads(raw)
 candidate=warp_profiles.candidate(before,cat,meta['profile'],selected['traffic'],selected['family'])
 candidate=warp_chain_model.entry_youtube(candidate,cat,meta['profile'],managed_only=False)
 if candidate==before:return {'ok':True,'applied':True,'changed':False}
 result=tx.apply('xray',candidate,tx.digest(raw))
 try:warp_chain_model.require_healthy(selected)
 except BaseException:
  now=CONFIG.read_bytes()
  if json.loads(now)!=candidate:raise ValueError('Конфигурация изменилась; автоматический откат остановлен')
  tx.apply('xray',before,tx.digest(now));raise
 return {'ok':True,'applied':True,'transaction':result}

if __name__=='__main__':
 import sys
 if len(sys.argv)!=3 or sys.argv[1]!='recover':raise ValueError('Only timed recovery is supported')
 print(json.dumps(handle({'action':'existing-recover','operation':sys.argv[2]})))


def reserve_request(request,apply=False):
 token=relay_model.operation(request['operation']);s=store()
 if s.read(token)['state']!='accepted':raise ValueError('Сначала подтвердите каскад')
 meta=json.loads(metadata(token).read_bytes());raw=CONFIG.read_bytes();cat=catalog();config=json.loads(raw)
 if cat.get(meta['profile'],{}).get('uuid')!=meta['uuid']:raise ValueError('Профиль изменён')
 if policy.describe(config,cat,meta['profile'])['relay_uuid']!=meta['relay_uuid']:raise ValueError('Маршрут изменён')
 if request['enabled']:tx.run(['systemctl','is-active','--quiet','dkbox2-warp-reserve-health.timer'])
 candidate=warp_reserve.build(config,cat,meta['profile'],request['enabled'])
 expected=revision(raw,cat)
 if not apply:return {'ok':True,'expected':expected,'changed':candidate!=config}
 if request['expected']!=expected:raise ValueError('Повторите предпросмотр резерва')
 if candidate==config:return {'ok':True,'changed':False}
 return {'ok':True,'transaction':tx.apply('xray',candidate,tx.digest(raw))}


def youtube_request(request):
 # Reuse the accepted receipt, UUID and relay ownership checks. tx.apply owns
 # the core lock; the revision includes both config and profile catalogue.
 handle({'action':'existing-warp-status','operation':request['operation']})
 meta=json.loads(metadata(request['operation']).read_bytes())
 return warp_chain_model.youtube_request(request,CONFIG.read_bytes(),catalog(),meta['profile'])
