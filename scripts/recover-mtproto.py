#!/usr/bin/env python3
"""Retry only overdue native MTProto account and ingress compensation."""
import json
import os
import sys
import mtproto_native
import mtproto_ingress_tx


def main():
    if os.geteuid() != 0: raise PermissionError('root required')
    results = []
    for kind, module in (('accounts', mtproto_native), ('ingress', mtproto_ingress_tx)):
        try: results.extend(dict(row, kind=kind) for row in module.recover_due())
        except Exception: results.append({'kind': kind, 'state': 'recovery_needed'})
    print(json.dumps(results))
    return 1 if any(row['state'] == 'recovery_needed' for row in results) else 0


if __name__ == '__main__': sys.exit(main())
