#!/usr/bin/env python3
"""Manage server-core DNS independently from OS and personal subscription DNS."""
import argparse
import json
from pathlib import Path
import native_transaction as tx
from xray_dns_policy import candidate,PROVIDERS
from xray_settings import inventory


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['status','set']);p.add_argument('--mode',choices=['own','public']);p.add_argument('--providers',nargs='+',choices=list(PROVIDERS));p.add_argument('--timeout-ms',type=int,default=2000);a=p.parse_args()
    raw=Path(tx.TARGETS['xray'][0]).read_bytes();config=json.loads(raw)
    if a.action=='status':
        print(json.dumps({'scope':'server Xray only','sources':inventory(config)['dns'],'parallel':config.get('dns',{}).get('enableParallelQuery'),
            'fallback_disabled':config.get('dns',{}).get('disableFallback'),'providers':list(PROVIDERS),'os_and_subscriptions_unchanged':True}));return
    node=None;key=None
    if a.mode=='own':
        from node_config import load_node
        from doh_devices import parse
        node=load_node(required=True);key=parse(Path('/etc/nginx/conf.d/00-dkbox2-dns.conf').read_text())[0].get('nodes')
        tx.run(['systemctl','is-active','--quiet','dkbox2-dns'])
        tx.run(['python3',str(Path(__file__).with_name('dns-health.py'))])
    updated=candidate(config,a.mode,a.providers,a.timeout_ms,node,key)
    print(json.dumps({**tx.apply('xray',updated,tx.digest(raw)),'scope':'server Xray only','os_and_subscriptions_unchanged':True}))


if __name__=='__main__':main()
