#!/usr/bin/env python3
"""Forced SSH entrypoint for the authenticated primary's operator console."""
import os
import re
import sys
import subprocess
action=os.environ.get('SSH_ORIGINAL_COMMAND','')
if (action=='guard-menu' or action.startswith('lampac-codes')) and (not sys.stdin.isatty() or not sys.stdout.isatty()):raise SystemExit('Interactive administrator terminal required')
commands={
 'dns-enrollment':['python3','/opt/dkbox2/scripts/dns_enrollment_node.py'],
 'relay':['python3','/opt/dkbox2/scripts/relay_exit.py'],
 'chain-entry':['python3','/opt/dkbox2/scripts/chain_entry.py'],
 'subscriber-dns':['python3','/opt/dkbox2/scripts/subscriber_dns_node.py'],
 'control':['python3','/opt/dkbox2/scripts/management_control.py'],
 'menu':['python3','/opt/dkbox2/scripts/dkbox2-menu.py'],
 'guard-menu':['python3','/opt/dkbox2/scripts/original_menu_bridge.py','guard'],
 'status':['systemctl','is-active','dkbox-xray','dkbox2-dns','nginx','dkbox-guard-collect.timer'],
 'guard-status':['/usr/local/bin/dkbox-guard','security','--hours','1'],
 'xray-check':['/usr/local/lib/dkbox-xray/xray','run','-test','-c','/etc/dkbox-xray/server.json'],
}
if action.startswith('lampac-codes '):
    match=re.fullmatch(r'lampac-codes ([a-f0-9]{64})',action)
    if not match:raise SystemExit('Invalid list revision')
    commands[action]=['python3','/opt/dkbox2/scripts/manage-lampac-accounts.py','codes','--order',match[1]]
if action.startswith('lampac-code '):
    match=re.fullmatch(r'lampac-code ([a-f0-9]{24})',action)
    if not match or not sys.stdin.isatty() or not sys.stdout.isatty():raise SystemExit('Interactive code access denied')
    commands[action]=['python3','/opt/dkbox2/scripts/manage-lampac-accounts.py','code','--id',match[1]]
private={
 'doh-device-access':(r'device_[a-z][a-z0-9_-]{0,40}',['python3','/opt/dkbox2/scripts/manage-doh-devices.py','access','--id']),
 'torrserver-access':(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}',['python3','/opt/dkbox2/scripts/manage-torrserver-native.py','credentials','--account']),
 'mtproto-access':(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}',['python3','/opt/dkbox2/scripts/manage-mtproto-native.py','url','--account']),
}
for prefix,(pattern,argv) in private.items():
    if action.startswith(prefix+' '):
        match=re.fullmatch(re.escape(prefix)+' ('+pattern+')',action)
        if not match or not sys.stdin.isatty() or not sys.stdout.isatty():raise SystemExit('Interactive access denied')
        commands[action]=argv+[match[1]]
if action not in commands:raise SystemExit('Operation denied')
env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current')
raise SystemExit(subprocess.run(commands[action],env=env).returncode)
