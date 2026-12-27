#!/usr/bin/env python3
"""Separate forced SSH entrypoint. Purpose and sender are pinned in authorized_keys.

No key installation is performed by this script. Never use an unrestricted key.
"""
import os
import json
import re
import subprocess
import sys
from cluster_menu import settings, local


def main(purpose,sender):
    from node_retirement_target import MARKER
    if os.geteuid()!=0 or purpose not in ('replica','console','handover') or not re.fullmatch('[a-z][a-z0-9-]{0,20}',sender):raise ValueError('Denied')
    original=os.environ.get('SSH_ORIGINAL_COMMAND')
    if os.path.lexists(MARKER):
        import cluster_rejoin
        c=settings()
        if purpose=='handover' and original==cluster_rejoin.COMMAND:
            cluster_rejoin.serve(c,sender)
            return 0
        if not cluster_rejoin.permitted(c,sender,purpose,original):raise ValueError('Node retired')
    if purpose=='handover' and original=='handover-ip-seats':
        from ingress_seats import serve
        serve(sender)
        return 0
    if purpose=='handover' and original=='handover-device-limit':
        from device_limits import serve
        serve(sender)
        return 0
    if purpose=='handover' and original=='handover-device-vote':
        from cluster_election import probe
        c=settings()
        state,_,frozen=probe(c)
        if (frozen or state['primary']!=sender or sender==c['node']
                or c['node'] not in state['members'] or sys.stdin.isatty() or sys.stdout.isatty()):
            raise ValueError('Denied')
        # Up to 128 seats, each with a browser digest and three app digests.
        data=sys.stdin.buffer.read(98305)
        if not data or len(data)>98304:raise ValueError('Invalid ballot')
        result=subprocess.run(['/opt/dkbox2/bin/dkbox-device-adapter','-db',c['database'],
                               '-node',c['node'],'-sender',sender,'device-vote'],
                              input=data,capture_output=True,timeout=4,check=True)
        if len(result.stdout)>98304:raise ValueError('Invalid response')
        sys.stdout.buffer.write(result.stdout)
        return 0
    if purpose=='handover' and original=='handover-account-snapshot':
        from account_sync import serve
        from cluster_election import probe
        c=settings()
        state,_,frozen=probe(c)
        serve(c,sender,dict(state=state,frozen=frozen))
        return 0
    dns_vote=purpose=='handover' and original=='handover-dns-vote'
    orbit_info=purpose=='handover' and original in ('handover-orbit-info','handover-orbit-roster')
    recovery=purpose=='handover' and original=='handover-orbit-recovery'
    parent=purpose=='handover' and original=='handover-orbit-parent'
    election=purpose=='handover' and original=='handover-coordinator'
    candidate=purpose=='handover' and original=='handover-candidate-key'
    device=purpose=='handover' and original=='handover-device'
    section=purpose=='console' and original in ('console-routes','console-cascades','console-priority')
    video=purpose=='console' and re.fullmatch(r'console-(video|reserve)(?::([a-z0-9][a-z0-9-]{0,119}))?',original or '')
    if video and video[1]=='reserve' and not video[2]:raise ValueError('Missing profile')
    if not video and not section and not device and not candidate and not election and not parent and not recovery and not orbit_info and not dns_vote and original not in (purpose,purpose+'-check'):raise ValueError('Denied')
    c=settings()
    if election:
        if sys.stdin.isatty() or sys.stdout.isatty():raise ValueError('Terminal denied')
        from cluster_election import rpc
        raw=sys.stdin.buffer.read(8193)
        if len(raw)>8192:raise ValueError('Oversize')
        print(json.dumps(dict(node=c['node'],result=rpc(c,sender,json.loads(raw)))))
        return 0
    s=local(c,'status')
    if sender not in s['state']['members']:raise ValueError('Unknown peer')
    if device:
        if sys.stdin.isatty() or sys.stdout.isatty():raise ValueError('Terminal denied')
        data=sys.stdin.buffer.read(513)
        if not data or len(data)>512:raise ValueError('Invalid device request')
        result=subprocess.run(['/opt/dkbox2/bin/dkbox-device-adapter','-db',c['database'],
                               '-node',c['node'],'device-admit'],input=data,capture_output=True,timeout=6,check=True)
        if len(result.stdout)>128:raise ValueError('Invalid device response')
        sys.stdout.buffer.write(result.stdout)
        return 0
    if candidate:
        from cluster_election import enabled
        from management_jobs import nodes
        from candidate_peer import offer
        if not enabled(c) or s['frozen'] or sys.stdin.isatty() or sys.stdout.isatty():raise ValueError('Denied')
        print(json.dumps({'existing':True} if sender in nodes() else offer(c,sender)))
        return 0
    if parent:
        from orbit_parent import serve
        serve(c,sender)
        return 0
    if recovery:
        if s['frozen']:raise ValueError('Denied')
        from orbit_recovery import serve
        serve(c,sender)
        return 0
    if orbit_info:
        if s['frozen'] or sys.stdout.isatty():raise ValueError('Denied')
        from orbit_authority import offer,roster
        if original=='handover-orbit-roster':
            if s['state']['primary']!=c['node']:raise ValueError('Not primary')
            print(json.dumps(roster(s['state'])));return 0
        print(json.dumps(offer(c['node'])));return 0
    if dns_vote:
        from subscription_quorum import serve
        serve(sender,c,s['state'],sys.stdin)
        return 0
    if original==purpose+'-check':
        # Authenticate the future role's bounded key without granting that role
        # early, entering a shell, changing a replica or requiring a terminal.
        if purpose=='console' and (not sys.stdin.isatty() or not sys.stdout.isatty()):raise ValueError('Terminal not available')
        print(json.dumps({'node':c['node'],'purpose':purpose}));return 0
    if purpose=='handover':
        from cluster_transfer_rpc import serve
        serve(sender);return 0
    if purpose=='replica':
        if sender!=s['state']['primary']:raise ValueError('Not coordinator')
        from cluster_election import enabled,tx
        if enabled(c):
            with tx(c) as (_,state,log,frozen,_bundle):
                if frozen or state!=s['state'] or log['vote'] or not log['holds']:
                    raise ValueError('Replica publisher fenced')
        return subprocess.run([c['binary'],'-db',c['database'],'-sender',sender,'receive']).returncode
    if s['frozen'] or c['node']!=s['state']['primary'] or not sys.stdin.isatty() or not sys.stdout.isatty():raise ValueError('Console unavailable')
    # Existing native management handlers operate on the coordinator, not on the
    # caller's secondary. Keep SSH_ORIGINAL_COMMAND to preserve local-admin gates.
    if video:
        extra=['reserve'] if video[1]=='reserve' else []
        return subprocess.run(['python3','/opt/dkbox2/scripts/warp_priority.py',sender,video[2] or '',*extra],
                              env=dict(os.environ,SSH_ORIGINAL_COMMAND='console')).returncode
    cmd=['python3','/opt/dkbox2/scripts/dkbox2-menu.py']
    if section:
        # Same console permissions, including the local-only operation guards.
        return subprocess.run(cmd+[original],env=dict(os.environ,SSH_ORIGINAL_COMMAND='console')).returncode
    return subprocess.run(cmd).returncode


if __name__=='__main__':
    try:raise SystemExit(main(*sys.argv[1:]))
    except Exception:raise SystemExit('Доступ к управлению схемой отклонён') from None
