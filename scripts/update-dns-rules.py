#!/usr/bin/env python3
"""Refresh the two OxiDNS rule exports after the verified geodata update."""
import fcntl,hashlib,json,pathlib,subprocess,tempfile,sys

BASE=pathlib.Path('/var/lib/dkbox2-dns/rules')
SOURCE=pathlib.Path('/var/lib/dkbox2/geo/current/geosite.dat')
CONFIG=pathlib.Path('/etc/dkbox2-dns/config.json')
OXI='/opt/dkbox2-dns/oxidns'
NAMES=('category-ru.txt','category-ads-all.txt')
LIMITS=(1024*1024,10*1024*1024)
def run(*args,**kwargs):return subprocess.run(args,check=True,capture_output=True,**kwargs)
def checksum(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 with (BASE/'.update.lock').open('w') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  with tempfile.TemporaryDirectory(prefix='dkbox-rules-',dir=BASE) as tmp:
   stage=pathlib.Path(tmp)
   run(OXI,'export-dat','--file',str(SOURCE),'--kind','geosite','--selector','category-ru','--selector','category-ads-all','--out-dir',str(stage))
   for name,limit in zip(NAMES,LIMITS):
    size=(stage/name).stat().st_size
    if not 1000<size<=limit:raise ValueError('Unexpected rule size: '+name)
   old={n:checksum(BASE/n) for n in NAMES}
   new={n:checksum(stage/n) for n in NAMES}
   if old==new and "--rehearse" not in sys.argv:
    print(json.dumps({'changed':False,'source_sha256':checksum(SOURCE)}));return
   cfg=json.loads(CONFIG.read_text());assert any(p['tag']=='geo_ads' for p in cfg['plugins'])
   for plugin in cfg['plugins']:
    if plugin['tag'] in ('geo_ru','geo_ads'):
     plugin['args']['files']=[str(stage/pathlib.Path(plugin['args']['files'][0]).name)]
   candidate=stage/'candidate.json';candidate.write_text(json.dumps(cfg))
   run(OXI,'check','-c',str(candidate))
   import dns_rule_transaction as transaction
   def verify():
    memory=int(run('systemctl','show','dkbox2-dns','-p','MemoryCurrent','--value').stdout)
    if memory>150*1024*1024:raise RuntimeError('DNS memory above 150 MiB after update')
    run('getent','ahostsv4','example.com',timeout=15)
    return {'memory_bytes':memory}
   result=transaction.apply({n:(stage/n).read_bytes() for n in NAMES},old,checksum(CONFIG),verify,'--rehearse' in sys.argv)
   print(json.dumps({**result,'source_sha256':checksum(SOURCE),'sizes':{n:(BASE/n).stat().st_size for n in NAMES}}))

if __name__=='__main__':main()
