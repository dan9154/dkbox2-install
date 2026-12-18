from subscription_zone_agent import *
import sys,ssl,socket,http.client,ipaddress
cfg=json.loads(Path(sys.argv[1]).read_text())
for e in cfg['endpoints']:
 e['health_key_file']=str(Path(os.environ['CREDENTIALS_DIRECTORY'])/e['node'])
def verify(e,f):
 addr=e['addresses'][f]
 with socket.create_connection((addr,8449),timeout=4) as sock:
  with ssl.create_default_context().wrap_socket(sock,server_hostname=cfg['zone']) as tls:
   tls.sendall(('GET /r/fixture HTTP/1.1\r\nHost: '+cfg['zone']+'\r\nConnection: close\r\n\r\n').encode())
   response=http.client.HTTPResponse(tls)
   response.begin()
   return response.status==200 and response.read(1024).decode()==cfg['fixtures'][e['node']]
def check(readings,age):
 base=Path(__file__).parent
 if not (base/'ready').exists():return
 def inspect(key):
  n,f=key
  e=next(x for x in cfg['endpoints'] if x['node']==n)
  try:
   if not verify(e,f):return 'body'
  except Exception:return 'https'
  return 'ok'
 with ThreadPoolExecutor(4) as pool:
  for key,status in zip(readings,pool.map(inspect,readings)):
   if status!='ok':readings[key]['reason']=status
run(cfg,Path(sys.argv[2]),Path(sys.argv[3]),Path(sys.argv[4]),check)
