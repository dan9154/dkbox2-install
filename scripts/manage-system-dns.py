#!/usr/bin/env python3
"""Configure OS DNS separately from Xray and subscriber DNS."""
import argparse
import json
import system_dns


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['status','set','probe'])
    p.add_argument('--mode',choices=['own','public']);p.add_argument('--servers',nargs=2);a=p.parse_args()
    if a.action=='probe':
        import datetime,subprocess,time
        started=time.monotonic()
        try:
            child=subprocess.run(['getent','ahostsv4','example.org'],capture_output=True,text=True,timeout=8)
            addresses=list(dict.fromkeys(line.split()[0] for line in child.stdout.splitlines() if line.split()))
            result={'system_dns_probe':True,'domain':'example.org','ok':child.returncode==0 and bool(addresses),
                    'addresses':addresses,'elapsed_ms':round((time.monotonic()-started)*1000),
                    'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'source':'system NSS/getent; cache may be used'}
        except subprocess.TimeoutExpired:
            result={'system_dns_probe':True,'domain':'example.org','ok':False,'addresses':[],
                    'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'error':'timeout'}
    elif a.action=='status':result=system_dns.status()
    else:result=system_dns.apply(a.mode,a.servers,system_dns.fingerprint())
    print(json.dumps(result))


if __name__=='__main__':main()
