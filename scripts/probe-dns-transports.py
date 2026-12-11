"""Fault-inject private OxiDNS instances, never the live service."""
import copy,json,pathlib,subprocess,sys,tempfile,time,urllib.request,socket,threading
Q=bytes.fromhex('abcd01000001000000000000076578616d706c6503636f6d0000010001')

def main():
 base=json.load(sys.stdin);results=[]
 for mode in ['normal','doh-down','encrypted-down','servfail','refused','nxdomain','restored']:
  c=copy.deepcopy(base);c['api']['http']['listen']='127.0.0.1:19198'
  c['plugins']=[p for p in c['plugins'] if p['type'] not in ('udp_server','tcp_server')]
  for p in c['plugins']:
   if p['tag']=='doh':p['args']['listen']='127.0.0.1:18081'
   if p['type']!='forward':continue
   us=p['args']['upstreams']
   if mode in ('servfail','refused','nxdomain') and any(u['addr'].startswith('https:') for u in us):
    
    for u in us:u.update(addr='udp://127.0.0.1:19553',dial_addr='127.0.0.1')
    continue
   for u in us:
    if mode in ('doh-down','encrypted-down') and u['addr'].startswith('https:'):
     u.update(addr='https://127.0.0.1:1/dns-query',dial_addr='127.0.0.1')
    if mode=='encrypted-down' and u['addr'].startswith('tls:'):
     u.update(addr='tls://127.0.0.1:1',dial_addr='127.0.0.1')
  stub=None
  if mode in ('servfail','refused','nxdomain'):
   stub=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);stub.bind(('127.0.0.1',19553));stub.settimeout(.2)
   stop=threading.Event();rcode={'servfail':2,'refused':5,'nxdomain':3}[mode]
   def respond():
    while not stop.is_set():
     try:
      q,peer=stub.recvfrom(4096);stub.sendto(q[:2]+bytes([0x81,0x80|rcode])+q[4:6]+b'\x00'*6+q[12:],peer)
     except socket.timeout:pass
   thread=threading.Thread(target=respond,daemon=True);thread.start()
  with tempfile.TemporaryDirectory(prefix='dkbox2-dns-reserve-test-') as tmp:
   f=pathlib.Path(tmp)/'config.json';f.write_text(json.dumps(c))
   subprocess.run(['/opt/dkbox2-dns/oxidns','check','-c',str(f)],check=True,capture_output=True)
   proc=subprocess.Popen(['/opt/dkbox2-dns/oxidns','start','-c',str(f),'-d',tmp],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
   try:
    deadline=time.monotonic()+20
    while True:
     if proc.poll() is not None:raise RuntimeError(proc.stderr.read().decode()[-1800:])
     try:
      with socket.create_connection(('127.0.0.1',18081),timeout=.2):break
     except OSError:
      if time.monotonic()>deadline:raise RuntimeError('OxiDNS listener not ready in 20 seconds')
      time.sleep(.1)
    start=time.monotonic()
    req=urllib.request.Request('http://127.0.0.1:18081/dns-query',data=Q,headers={'Content-Type':'application/dns-message'})
    with urllib.request.urlopen(req,timeout=20) as r:answer=r.read()
    elapsed=round(time.monotonic()-start,3);assert answer[:2]==Q[:2] and answer[2]&128
    code=answer[3]&15;assert code==(3 if mode=='nxdomain' else 0),(mode,code)
    with urllib.request.urlopen('http://127.0.0.1:19198/api/metrics',timeout=3) as r:metrics=r.read().decode()
    def count(tag):
     prefix='forward_query_total{plugin_tag="'+tag+'"}'
     return sum(float(l.split()[-1]) for l in metrics.splitlines() if l.startswith(prefix))
    dot=count('dot_reserve');plain=count('plain_reserve')
    if mode in ('doh-down','servfail','refused'):assert dot>0 and plain==0,(mode,dot,plain)
    if mode=='encrypted-down':assert dot>0 and plain>0
    if mode in ('normal','restored','nxdomain'):assert dot==0 and plain==0,(mode,dot,plain)
    results.append({'mode':mode,'rcode':code,'seconds':elapsed,'dot_queries':dot,'plain_queries':plain})
   finally:
    proc.terminate()
    try:proc.wait(timeout=8)
    except subprocess.TimeoutExpired:proc.kill();proc.wait()
    if stub is not None:stop.set();thread.join(timeout=1);stub.close()
 print(json.dumps(results))
if __name__=='__main__':main()
