#!/usr/bin/env python3
"""Explicit Guard choice, only inside an unaccepted fresh installation."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import install_safety as safety

ROOT=Path(__file__).resolve().parents[1]
POLICY=Path('/etc/dkbox-guard/policy.json')
RULES=Path('/var/lib/dkbox-guard/rule-settings.json')


def configure(mode):
    if mode not in ('observe','standard'):raise ValueError('Choose observe or standard Guard')
    receipt=safety.active()
    if not receipt or not any(s['script']=='install-native-web-guard.py' and s['state']=='complete' for s in receipt['stages']):raise ValueError('Fresh web/SSH protection must finish first')
    policy=json.loads(POLICY.read_text());rules=json.loads(RULES.read_text())
    if policy.get('mode')!='observe' or rules.get('activation')!='pending-checks':raise ValueError('Existing operator Guard settings cannot be replaced by a fresh stage')
    if mode=='observe':return {'mode':'observe','changed':False,'ssh_web_fail2ban':'independent active protection','external_tests':'required before installation acceptance'}
    result=subprocess.run(['/usr/local/bin/dkbox-guard','activate-standard','--apply'],check=True,capture_output=True,timeout=300)
    applied=json.loads(result.stdout)
    if not applied.get('changed'):raise RuntimeError('Fresh standard Guard activation was not confirmed')
    policy=json.loads(POLICY.read_text());rules=json.loads(RULES.read_text())
    status=json.loads(subprocess.check_output(['/usr/local/bin/dkbox-guard','enforcement','--action','status'],timeout=60))
    if policy.get('mode')!='enforce' or rules.get('activation')!='active' or not all(status.get(k) is True for k in ('active','persistent','automatic_bans')):raise RuntimeError('Fresh Guard activation needs recovery/inspection')
    return {'mode':'standard','changed':True,'active':True,'persistent':True,'automatic_bans':True,
            'recovery':'Guard activation uses its checked backup and recovery timer',
            'external_tests':'still required before accepting the installation; no client reachability claim'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--mode',choices=['observe','standard'],required=True);args=parser.parse_args()
    if os.geteuid()!=0 or ROOT!=Path('/opt/dkbox2'):raise PermissionError('Run reviewed fresh stage locally as root')
    print(json.dumps(configure(args.mode)))
