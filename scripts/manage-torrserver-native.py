#!/usr/bin/env python3
"""Standalone TorrServer commands. Secrets only in the local interactive terminal."""
import argparse
import json
import os
import sys
import torrserver_native as ts


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['status','plan','apply','create','delete','rename','credentials','history','recover','torrents','drop-plan','drop'])
    p.add_argument('--mb', type=int); p.add_argument('--disconnect', type=int)
    p.add_argument('--stamp'); p.add_argument('--account'); p.add_argument('--operation')
    p.add_argument('--hash')
    p.add_argument('--new-account')
    a = p.parse_args()
    if os.geteuid() != 0: raise ValueError('root required')
    if a.action == 'status': result = ts.status()
    elif a.action == 'history': result = ts.history()
    elif a.action == 'plan': result = ts.plan(a.mb, a.disconnect)
    elif a.action == 'apply': result = ts.apply(a.mb, a.disconnect, a.stamp)
    elif a.action in ('create','delete','rename'): result = ts.account(a.action, a.account,a.new_account)
    elif a.action == 'recover': result = {'state': ts.rollback(a.operation)['state']}
    elif a.action == 'torrents': result=ts.torrents()
    elif a.action == 'drop-plan': result=ts.drop_plan(a.hash)
    elif a.action == 'drop': result=ts.drop(a.hash,a.stamp)
    else:
        if not sys.stdin.isatty() or not sys.stdout.isatty(): raise ValueError('Local interactive terminal required')
        ts.identifier(a.account); value = ts.load()
        from node_config import load_node
        site=load_node().get('torrserver_site')
        if site: print('Адрес: https://'+site+'/')
        print('Логин:', a.account, '\nПароль:', value['users'][a.account]); return
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__': main()
