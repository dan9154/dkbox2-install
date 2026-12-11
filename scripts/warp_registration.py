"""Register a node-local WARP device over IPv4 without changing host DNS/routes."""
import ipaddress
import os
from pathlib import Path
import socket
import signal
import subprocess
import tempfile
HOST='api.cloudflareclient.com'
RUNNER="""import subprocess,sys,os
subprocess.run(['mount','--bind',sys.argv[1],'/etc/hosts'],check=True,capture_output=True)
os.chdir(sys.argv[2])
os.execvp('runuser',['runuser','-u','dkbox-warp-lab','--',sys.argv[3],sys.argv[4]]+(['--accept-tos'] if sys.argv[4]=='register' else []))
"""
def hosts_text(original,address):
 ip=ipaddress.ip_address(address)
 if ip.version!=4:raise ValueError('Registration requires IPv4')
 lines=[]
 for line in original.splitlines():
  fields=line.split('#',1)[0].split()
  if len(fields)>1 and HOST in fields[1:]:
   names=[n for n in fields[1:] if n!=HOST]
   if names:lines.append(fields[0]+' '+ ' '.join(names))
  else:lines.append(line)
 return '\n'.join(lines)+'\n'+str(ip)+' '+HOST+'\n'
def execute(folder,binary,action):
 if action not in ('register','generate'):raise ValueError('Unsupported registration action')
 folder=Path(folder);binary=Path(binary)
 if not folder.is_dir() or folder.is_symlink() or binary.is_symlink():raise ValueError('Unsafe registration path')
 addresses=sorted({r[4][0] for r in socket.getaddrinfo(HOST,443,socket.AF_INET,socket.SOCK_STREAM)})
 if not addresses:raise ValueError('Cloudflare API has no IPv4 address')
 original=Path('/etc/hosts').read_text()
 # Each subprocess has a private mount namespace; global /etc/hosts stays intact.
 for address in addresses[:3]:
  with tempfile.NamedTemporaryFile(mode='w',prefix='dkbox-warp-api-') as f:
   f.write(hosts_text(original,address));f.flush();os.chmod(f.name,0o644)
   p=subprocess.Popen(['unshare','--mount','--propagation','private','python3','-c',RUNNER,f.name,str(folder),str(binary),action],stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
   try:p.communicate(timeout=60)
   except subprocess.TimeoutExpired:
    # Kill the complete registration process group before trying another IP.
    try:os.killpg(p.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    p.communicate()
   if p.returncode==0:return
   # Never repeat registration after it wrote an account, even on an error.
   if action=='register' and (folder/'wgcf-account.toml').exists():
    raise RuntimeError('Регистрация сохранила ключи, но не завершилась; повторная регистрация запрещена')
 raise RuntimeError('Cloudflare WARP: регистрация через IPv4 не завершена; ключи сохранены')
