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
    if os.geteuid()!=0 or purpose not in ('replica','console','handover') or not re.fullmatch('[a-z][a-z0-9-]{0,20}',sender):raise ValueError('Denied')
    original=os.environ.get('SSH_ORIGINAL_COMMAND')
    if original not in (purpose,purpose+'-check'):raise ValueError('Denied')
    c=settings();s=local(c,'status')
    if sender not in s['state']['members']:raise ValueError('Unknown peer')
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
        return subprocess.run([c['binary'],'-db',c['database'],'-sender',sender,'receive']).returncode
    if s['frozen'] or c['node']!=s['state']['primary'] or not sys.stdin.isatty() or not sys.stdout.isatty():raise ValueError('Console unavailable')
    # Existing native management handlers operate on the coordinator, not on the
    # caller's secondary. Keep SSH_ORIGINAL_COMMAND to preserve local-admin gates.
    return subprocess.run(['python3','/opt/dkbox2/scripts/dkbox2-menu.py']).returncode


if __name__=='__main__':
    try:raise SystemExit(main(*sys.argv[1:]))
    except Exception:raise SystemExit('Доступ к управлению схемой отклонён') from None
