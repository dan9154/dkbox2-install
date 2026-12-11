#!/usr/bin/env python3
"""Local code reveal is interactive only; central actions return opaque IDs."""
import argparse
import json
import os
import sys
import hashlib
import lampac_accounts as accounts


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['list','create','expires','delete','code','codes'])
    parser.add_argument('--id');parser.add_argument('--expires');parser.add_argument('--order')
    args=parser.parse_args()
    if os.geteuid()!=0:raise PermissionError('root required')
    if args.action=='codes':
        if not sys.stdin.isatty() or not sys.stdout.isatty():raise ValueError('Interactive administrator terminal required')
        c,e=accounts.load()
        rows=accounts.accounts(c,e)
        order=hashlib.sha256('\n'.join(accounts.identifier(r['id']) for r in rows).encode()).hexdigest()
        if args.order!=order:raise ValueError('Список изменился; откройте его заново')
        for i,row in enumerate(rows,1):
            print(str(i)+'. Код: '+str(row['id']))
            print('   Действует до: '+str(row['expires'])[:10])
        return
    if args.action=='code':
        if not sys.stdout.isatty():raise ValueError('Reveal a code only in an interactive administrator console')
        c,e=accounts.load();row=next((r for r in accounts.accounts(c,e) if accounts.identifier(r['id'])==args.id),None)
        if row is None:raise ValueError('Unknown code')
        from node_config import load_node
        site=load_node(required=True)['site']
        print('Lampac: https://'+site+'/')
        print('Личный код Lampac:',row['id']);return
    result,ok=(accounts.status(),True) if args.action=='list' else accounts.checked_change(args.action,args.id,args.expires)
    print(json.dumps(result,ensure_ascii=False))
    if not ok:raise SystemExit(1)


if __name__=='__main__':main()
