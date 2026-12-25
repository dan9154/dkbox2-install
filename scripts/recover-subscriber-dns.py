#!/usr/bin/env python3
"""Boot-safe local expiry and primary reconciliation; never reissues keys."""
import json
import os
import time
import subscriber_dns_node as node
import subscriber_dns as primary


def waiting_for_users():
    # The management timer can fire several minutes before a fresh primary
    # creates its user registry. Never defer pending recoveries or hide loss
    # of the registry on an already configured node.
    if primary.USERS.exists() or primary.pending():
        return False
    import install_safety
    receipt = install_safety.status()
    return (receipt['state'] == 'installing' and receipt['deadline'] > time.time()
            and any(st['script'] == 'configure-fresh-subscriptions.py'
                    and st['state'] in ('pending', 'running') for st in receipt['stages']))


def main():
    if os.geteuid()!=0:raise PermissionError('root required')
    os.umask(0o077); results=[];failed=False
    from service_access import recover_dns_due
    access_results=recover_dns_due();results.extend(access_results)
    failed=any(r['state']=='recovery_needed' for r in access_results)
    for path in node.BASE.glob('*/state.json'):
        state=json.loads(path.read_text())
        if state['state']=='prepared' and state['created']+300<=time.time():
            try:results.append(node.handle({'action':'expire','operation':path.parent.name}))
            except Exception:failed=True;results.append({'operation':path.parent.name,'state':'recovery_needed'})
    if json.loads(primary.ROLE.read_text())['role']=='primary' and not waiting_for_users():
        with primary.locked():
            for operation in primary.pending():
                if primary.read(operation)['deadline']<=time.time():
                    try:results.append(primary.cleanup(operation))
                    except Exception:failed=True;results.append({'operation':operation,'state':'recovery_needed'})
    print(json.dumps({'recoveries':results,'failed':failed}))
    return int(failed)


if __name__=='__main__':raise SystemExit(main())
