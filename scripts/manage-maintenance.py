#!/usr/bin/env python3
"""Native service and geodata maintenance, available through the bounded RPC."""
import argparse
import json
import os
import re
import native_maintenance as maintenance


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['plan','apply','status','geodata-status','geodata-update'])
    parser.add_argument('--action',choices=list(maintenance.ACTIONS));parser.add_argument('--stamp')
    args=parser.parse_args()
    if os.geteuid()!=0:raise PermissionError('Local root maintenance required')
    os.umask(0o077)
    if args.command=='status':result=maintenance.status()
    elif args.command=='geodata-status':result=maintenance.geodata_status()
    elif args.command=='geodata-update':
        # Download/validation stage and durable activation are owned by this script.
        import subprocess
        subprocess.run(['python3',str(maintenance.ROOT/'update-geodata.py')],check=True);return
    elif args.command=='plan':result=maintenance.plan(args.action)
    else:
        if not args.stamp or not re.fullmatch('[a-f0-9]{64}',args.stamp):raise ValueError('Preview fingerprint required')
        result=maintenance.apply(args.action,args.stamp)
    print(json.dumps(result,ensure_ascii=False))
    if args.command=='apply' and not result['completed']:raise SystemExit(1)


if __name__=='__main__':main()
