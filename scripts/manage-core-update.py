#!/usr/bin/env python3
"""Native core lifecycle; preparation never restarts the running service."""
import argparse
import json
import os
import native_core_update as core


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['status','prepare','apply','accept','rollback','recover-due']);p.add_argument('--version');p.add_argument('--id');p.add_argument('--external-tested',action='store_true');a=p.parse_args()
    if os.geteuid()!=0:raise PermissionError('root required')
    os.umask(0o077)
    if a.action=='status':
        result={'current_version':core.release.current_version(core.BINARY),'sha256':core.digest(core.BINARY),
                'stages':[{'id':p.parent.name,**json.loads(p.read_text())} for p in sorted(core.BASE.glob('*/state.json'),key=lambda p:p.stat().st_mtime,reverse=True)[:20]]}
    elif a.action=='prepare':result=core.prepare(a.version)
    elif a.action=='recover-due':result=core.recover_due()
    else:
        with core.config_lock():
            result=core.accept(a.id,a.external_tested) if a.action=='accept' else getattr(core,a.action)(a.id)
    print(json.dumps(result))
    if a.action=='recover-due' and any(row['state']=='recovery_needed' for row in result):
        raise SystemExit(1)


if __name__=='__main__':main()
