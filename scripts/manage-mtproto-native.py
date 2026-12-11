#!/usr/bin/env python3
"""Bounded native MTG account controller. No secret values in RPC output."""
import argparse
import json
import os
import sys
import mtproto_native as native


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['status', 'history', 'create', 'enable', 'disable', 'delete', 'recover', 'url', 'check'])
    parser.add_argument('--account')
    parser.add_argument('--operation')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise PermissionError('root required')
    if args.action == 'check':
        if args.operation or not args.account: raise ValueError('Account ID required')
        from pathlib import Path
        from mtproto_model import user_id
        from mtproto_probe import probe
        user_id(args.account); value = native.load(); native.verify(value)
        if not value['users'].get(args.account, {}).get('enabled'):
            raise ValueError('MTProto account is disabled or absent')
        address = json.loads(Path('/opt/dkbox2/config/node.json').read_text())['ipv4']
        result = probe(address, 443, value['site_host'], bytes.fromhex(value['users'][args.account]['key']))
        result['path'] = 'this node -> own public IPv4:443 -> Telegram DC; not the home/mobile client path'
    elif args.action == 'url':
        if args.operation or not args.account or not sys.stdout.isatty():
            raise ValueError('A local interactive administrator console and account ID are required')
        from mtproto_ingress_tx import require_accepted
        access=require_accepted(allow_testing=True); value=native.load()
        from mtproto_model import user_id, secret
        user_id(args.account)
        if not value['users'].get(args.account,{}).get('enabled'):
            raise ValueError('MTProto account is disabled or absent')
        import urllib.parse
        if access['state']=='awaiting_acceptance':
            print('Тестовая ссылка: без подтверждения внешней проверки маршрут автоматически вернётся к прежнему состоянию.')
        print('tg://proxy?'+urllib.parse.urlencode({'server':value['dial_host'],'port':443,'secret':secret(value,args.account)}))
        return
    elif args.action in ('status', 'history'):
        if args.account or args.operation: raise ValueError('Unexpected parameters')
        result = native.status() if args.action == 'status' else native.history()
    elif args.action == 'recover':
        if args.account or not args.operation: raise ValueError('Operation ID required')
        result = {'state': native.rollback(args.operation)['state']}
    else:
        if args.operation or not args.account: raise ValueError('Account ID required')
        result = native.change(args.action, args.account)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    try: main()
    except Exception as error:
        # A parser/engine exception may include a private configuration fragment.
        print(json.dumps({'ok': False, 'error_type': type(error).__name__,
                          'error': 'MTProto operation was not confirmed; inspect local state and recovery receipts.'}))
        sys.exit(1)
