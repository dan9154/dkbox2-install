#!/usr/bin/env python3
"""Native subscriber DNS provisioning; secret values never leave this process."""
import argparse
import json
import os
import subscriber_dns as dns


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['status', 'plan', 'issue', 'verify', 'revoke', 'recover', 'recover-due'])
    p.add_argument('--user'); p.add_argument('--nodes', nargs='+'); p.add_argument('--operation')
    a = p.parse_args()
    if os.geteuid() != 0: raise PermissionError('root required')
    os.umask(0o077)
    with dns.locked():
        if a.action == 'status': result = dns.status()
        elif a.action == 'plan': result = dns.plan(a.user, a.nodes)
        elif a.action == 'issue': result = dns.issue(a.user, a.nodes)
        elif a.action == 'verify': result = dns.verify(a.operation)
        elif a.action == 'recover-due': result = {'recoveries': dns.recover_due()}
        else: result = dns.cleanup(a.operation, revoking=a.action == 'revoke')
    print(json.dumps(result, ensure_ascii=False))
    if a.action == 'issue' and result['state'] != 'committed': return 1
    if result.get('state') == 'recovery_needed' or result.get('ok') is False: return 1
    return 0


if __name__ == '__main__': raise SystemExit(main())
