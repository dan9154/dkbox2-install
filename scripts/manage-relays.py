#!/usr/bin/env python3
"""Local primary relay coordinator; credentials never appear in output."""
import argparse
import json
import os


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['list','create','remove','accept','recover','recover-due'])
    for key in ('peer','id','source','exit-source','family','ipv6','operation'):p.add_argument('--'+key)
    p.add_argument('--external-tested',action='store_true');a=p.parse_args()
    if os.geteuid()!=0:raise ValueError('Root management channel required')
    if a.action=='recover-due':
        from relay_recovery_probe import due
        if not due():
            print('[]');return
    import relay_management as relays
    if a.action=='list':result=relays.inventory(a.peer)
    elif a.action=='create':result=relays.create(a.id,a.source,a.peer,a.exit_source,a.family,a.ipv6)
    elif a.action=='remove':result=relays.remove(a.id)
    elif a.action=='accept':result=relays.accept(a.operation,a.external_tested)
    elif a.action=='recover-due':result=relays.recover_due()
    else:
        with relays.locked():result=relays.recover(a.operation)
    print(json.dumps(result,ensure_ascii=False))


if __name__=='__main__':main()
