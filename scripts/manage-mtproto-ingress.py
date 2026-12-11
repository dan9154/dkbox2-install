#!/usr/bin/env python3
"""Bounded publication/recovery for an already provisioned own-site certificate."""
import argparse
import json
import os
import sys
import mtproto_ingress_tx as ingress


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['plan', 'apply', 'accept', 'rollback', 'status'])
    parser.add_argument('--stamp'); parser.add_argument('--operation')
    parser.add_argument('--external-verified', action='store_true')
    args = parser.parse_args()
    if os.geteuid() != 0: raise PermissionError('root required')
    if args.action == 'plan': result = ingress.plan()
    elif args.action == 'apply': result = ingress.apply(args.stamp)
    elif args.action == 'accept': result = ingress.accept(args.operation, args.external_verified)
    elif args.action == 'rollback': result = {'state': ingress.rollback(args.operation)['state']}
    else: result = ingress.status()
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    try: main()
    except Exception as error:
        print(json.dumps({'ok': False, 'error_type': type(error).__name__,
                          'error': 'MTProto ingress was not confirmed; inspect local certificate, Nginx validation and recovery state.'}))
        sys.exit(1)
