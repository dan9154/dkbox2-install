"""Durable recovery for the fixed, separate WARP egress only.

Called under recovery.lock by both the writer and the persistent watchdog.
No caller-selected service or file can be restored.
"""
import hashlib,json,os,re,subprocess,tempfile,time
from pathlib import Path
UNIT='dkbox-warp-egress.service'

def digest(b):return hashlib.sha256(b).hexdigest()
def atomic(path,data):
 fd,name=tempfile.mkstemp(dir=path.parent,prefix='.warp-')
 try:
  with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
  os.chmod(name,0o600);os.replace(name,path)
 finally:Path(name).unlink(missing_ok=True)

def write(folder,receipt):atomic(folder/'result.json',json.dumps(receipt).encode())

def begin(folder,before,old_policy,after,new_policy,state_change=None):
 atomic(folder/'config.before',before)
 if old_policy is not None:atomic(folder/'policy.before',old_policy)
 receipt={'operation':folder.name,'applied':False,'rolled_back':False,'rollback_verified':False,
          'pending':True,'before':digest(before),'after':digest(after),
          'policy_before':digest(old_policy) if old_policy is not None else None,'policy_after':digest(new_policy)}
 if state_change is not None:
  old_state,new_state=state_change
  if old_state is not None:atomic(folder/'state.before',old_state)
  receipt.update(state_before=digest(old_state) if old_state is not None else None,state_after=digest(new_state))
 write(folder,receipt);return receipt

def restart():
 return subprocess.run(['systemctl','restart',UNIT],capture_output=True,timeout=25).returncode==0

def healthy():
 import time
 for attempt in range(3):
  p=subprocess.run(['curl','--noproxy','','-fsS','--connect-timeout','2','--max-time','4',
                    '--proxy','socks5h://127.0.0.1:19492','https://1.1.1.1/cdn-cgi/trace'],capture_output=True,text=True,timeout=6)
  if p.returncode==0 and any(line in ('warp=on','warp=plus') for line in p.stdout.splitlines()):return True
  if attempt<2:time.sleep(1)
 return False

def restore(root,folder,receipt):
 cfg=root/'warp-egress.json';policy=root/'warp-settings.json'
 if digest(cfg.read_bytes()) not in (receipt['before'],receipt['after']):raise ValueError('Конфигурация изменена вне операции WARP')
 current=digest(policy.read_bytes()) if policy.exists() else None
 if current not in (receipt['policy_before'],receipt['policy_after']):raise ValueError('Настройки изменены вне операции WARP')
 before=(folder/'config.before').read_bytes()
 if digest(before)!=receipt['before']:raise ValueError('Повреждена резервная копия WARP')
 old=(folder/'policy.before').read_bytes() if receipt['policy_before'] is not None else None
 if old is not None and digest(old)!=receipt['policy_before']:raise ValueError('Повреждена копия настроек WARP')
 state=root/'recovery-state.json';old_state=None
 if 'state_after' in receipt:
  current_state=digest(state.read_bytes()) if state.exists() else None
  if current_state not in (receipt['state_before'],receipt['state_after']):raise ValueError('Состояние восстановления изменено вне операции WARP')
  if receipt['state_before'] is not None:
   old_state=(folder/'state.before').read_bytes()
   if digest(old_state)!=receipt['state_before']:raise ValueError('Повреждена копия состояния восстановления')
 changed=cfg.read_bytes()!=before
 receipt['needs_restart']=changed or receipt.get('needs_restart',False)
 write(folder,receipt)
 atomic(cfg,before)
 if old is None:policy.unlink(missing_ok=True)
 else:atomic(policy,old)
 if 'state_after' in receipt:
  if old_state is None:state.unlink(missing_ok=True)
  else:atomic(state,old_state)
 receipt['rolled_back']=True
 # Retry recovery after a failed health check, including a previous restart
 # that crashed midway. A clean prepared-only operation needs no restart.
 started=restart() if receipt.get('needs_restart') else True
 # A successful restart followed by a slow handshake needs observation, not
 # another restart on every recovery tick. Persist this before the probe.
 receipt['needs_restart']=not started
 write(folder,receipt)
 ok=started and healthy()
 receipt.update(rollback_verified=ok,pending=not ok)
 write(folder,receipt);return ok

def recover_pending(root):
 folder=root/'operations'
 if not folder.exists():return True
 for entry in sorted(folder.iterdir()):
  if entry.is_symlink() or not entry.is_dir() or not re.fullmatch('[a-f0-9]{32}',entry.name):continue
  path=entry/'result.json'
  if not path.exists():continue
  receipt=json.loads(path.read_text())
  if receipt.get('pending'):
   now=time.time()
   if now<receipt.get('retry_after',0):return False
   try:
    if not restore(root,entry,receipt):
     attempts=receipt.get('recovery_attempts',0)+1
     receipt.update(recovery_attempts=attempts,retry_after=now+(600 if attempts%4==0 else 60))
     write(entry,receipt);return False
   except (ValueError,OSError,subprocess.SubprocessError):return False
 return True
