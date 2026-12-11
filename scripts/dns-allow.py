#!/usr/bin/env python3
"""Local DKBOX2 DNS exceptions: list, test, add, remove, interactive menu."""
import argparse,fcntl,json,pathlib,re,urllib.request
RULE=pathlib.Path('/var/lib/dkbox2-dns/rules/allowlist.txt')
PLACEHOLDER='dkbox-allowlist-placeholder.invalid'
def domains():
 return sorted(x[7:].strip() for x in RULE.read_text().splitlines() if x.startswith('domain:') and x[7:].strip()!=PLACEHOLDER)
def valid(value):
 name=value.strip().lower().rstrip('.')
 if not (3<=len(name)<=253 and re.fullmatch(r'[a-z0-9.-]+',name) and '.' in name and all(0<len(p)<=63 and not p.startswith('-') and not p.endswith('-') for p in name.split('.'))):raise ValueError('Enter an ASCII or punycode domain')
 return name
def query(name):
 wire=bytes.fromhex('aabb01000001000000000000')+b''.join(bytes([len(p)])+p.encode() for p in name.split('.'))+bytes.fromhex('0000010001')
 req=urllib.request.Request('http://127.0.0.1:18080/dns-query',data=wire,headers={'Content-Type':'application/dns-message'})
 return urllib.request.urlopen(req,timeout=20).read()[3]&15
def mutate(action,name):
 if action not in ('add','remove'):raise ValueError('Unsupported exception action')
 import dns_rule_transaction as transaction
 from native_transaction import digest
 name=valid(name)
 with (RULE.parent/'.allow.lock').open('a') as f:
  fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
  original=RULE.read_bytes();config_hash=digest(transaction.CONFIG.read_bytes())
  current=set(domains())
  if action=='add':current.add(name)
  else:current.discard(name)
  data=''.join('domain:'+v+'\n' for v in (sorted(current) or [PLACEHOLDER])).encode()
  def verify():
   result=query(name)
   if action=='add' and name=='doubleclick.net' and result==3:raise RuntimeError('Exception still returns NXDOMAIN')
   # A disabled advertisement filter can legitimately resolve the removed domain.
   return {'rcode':result}
  result=transaction.apply({'allowlist.txt':data},{'allowlist.txt':digest(original)},config_hash,verify)
  return {'action':action,'domain':name,'count':len(current),**result}

def main():
 p=argparse.ArgumentParser();p.add_argument('action',choices=['list','test','add','remove','menu']);p.add_argument('domain',nargs='?');a=p.parse_args()
 if a.action=='list':print(json.dumps({'exceptions':domains()}));return
 if a.action=='menu':
  while True:
   choice=input('DNS: 1 список, 2 проверить домен, 3 добавить исключение, 4 убрать, 0 выход: ').strip()
   if choice=='0':return
   if choice=='1':print('\n'.join(domains()) or '(пусто)');continue
   if choice in ('2','3','4'):
    name=valid(input('Домен: '))
    print(json.dumps({'domain':name,'rcode':query(name)} if choice=='2' else mutate({'3':'add','4':'remove'}[choice],name)))
   else:print('Неизвестный пункт')
  return
 if not a.domain:p.error('domain required')
 name=valid(a.domain)
 print(json.dumps({'domain':name,'rcode':query(name)} if a.action=='test' else mutate(a.action,name)))
if __name__=='__main__':main()
