#!/usr/bin/env python3
"""Explicit fresh-node acceptance after external testing, never a migration tool."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time
import install_safety as safety
from native_transaction import atomic


def save(state):safety.save(state)


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,timeout=60,env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))


def expire():
    state=json.loads(safety.RECEIPT.read_text())
    if state['state']=='accepted':return {'state':'accepted','changed':False}
    services=['dkbox-xray','dkbox2-subscription']
    if any(s['script']=='configure-fresh-mtproto.py' for s in state['stages']) and Path('/etc/systemd/system/dkbox2-mtproto.service').exists():
        services.append('dkbox2-mtproto')
    if any(s['script']=='configure-fresh-torrserver.py' for s in state['stages']) and Path('/etc/systemd/system/dkbox2-torrserver.service').exists():
        services.extend(['dkbox2-torrserver-guard','dkbox2-torrserver'])
    # Revoke permission to start BEFORE requesting a stop. A failed systemctl
    # must leave the gate closed, and the persistent watchdog retries the stop.
    state.update(state='expired',expired=time.time());save(state)
    errors=[]
    for service in services:
        # A first-stage failure may precede creation of the unit entirely.
        try:
            load=run('systemctl','show',service,'-p','LoadState','--value').stdout
            if load in (b'not-found\n','not-found\n'):continue
            run('systemctl','stop',service)
        except Exception as error:errors.append(type(error).__name__)
    if errors:raise RuntimeError('Fresh installation gate closed; service shutdown requires retry')
    return {'state':'expired','vpn_stopped':True}


def recover_due():
    if not safety.RECEIPT.exists():return {'state':'no_receipt','changed':False}
    state=json.loads(safety.RECEIPT.read_text())
    if state['state']=='accepted':return {'state':'accepted','changed':False}
    due=(state['state'] in ('failed','expired') or state.get('boot_id')!=safety.boot_id()
         or state['deadline']<=time.time()
         or (state['state']=='awaiting_external_acceptance' and safety.acceptance_deadline(state)<=time.time()))
    if not due:return {'state':state['state'],'changed':False}
    return expire()


def accept(external_tested,telegram_tested=False,torrserver_tested=False):
    state=json.loads(safety.RECEIPT.read_text())
    if state['state']=='accepted':return {'state':'accepted','changed':False}
    if state['state']!='awaiting_external_acceptance' or not external_tested:raise ValueError('Complete external tests before accepting this fresh installation')
    telegram=any(s['script']=='configure-fresh-mtproto.py' for s in state['stages'])
    if telegram and telegram_tested is not True:raise ValueError('Confirm external Telegram 443 testing with --telegram-tested')
    standalone=any(s['script']=='configure-fresh-torrserver.py' for s in state['stages'])
    if standalone and torrserver_tested is not True:raise ValueError('Confirm external TorrServer authentication and playback with --torrserver-tested')
    if safety.acceptance_deadline(state)<time.time() or state['deadline']<=time.time():raise ValueError('Acceptance deadline expired')
    if state.get('boot_id',safety.boot_id())!=safety.boot_id():raise ValueError('Installation rebooted before acceptance; inspect recovery state')
    session=os.environ.get('SSH_CONNECTION','')
    if not session or session==state['ssh_session']:raise ValueError('Verify access in a new SSH session first')
    if safety.fingerprint()!=state['fingerprint']:raise ValueError('Installed configuration changed after checks')
    run('/usr/local/lib/dkbox-xray/xray','run','-test','-c','/etc/dkbox-xray/server.json')
    run('nginx','-t');run('fail2ban-client','-t')
    run('systemctl','is-active','--quiet','dkbox-xray','dkbox2-subscription','nginx','lampac','fail2ban')
    guard_stage=next((s for s in state['stages'] if s['script']=='configure-fresh-guard.py'),None)
    if guard_stage and guard_stage.get('command',[])[-1:] == ['standard']:
        guard=json.loads(run('/usr/local/bin/dkbox-guard','enforcement','--action','status').stdout)
        if not all(guard.get(k) is True for k in ('active','persistent','automatic_bans')):
            raise ValueError('Standard Guard is not healthy; acceptance refused')
    if any(s['script']=='install-dns-local.py' for s in state['stages']):run('systemctl','start','dkbox2-dns-health.service')
    if telegram:
        import mtproto_ingress_tx as ingress
        import mtproto_native as mtg
        from mtproto_probe import probe
        value=mtg.load();mtg.verify(value)
        node=json.loads((safety.RECEIPT.parent/'node.json').read_text())
        probe(node['ipv4'],443,value['site_host'],bytes.fromhex(value['users'][value['owner']]['key']))
        receipt=json.loads((safety.RECEIPT.parent/'mtproto.json').read_text())
        if receipt['state']!='awaiting_external_acceptance':raise ValueError('MTProto fresh stage is incomplete')
        op=receipt['operation'];operation=json.loads((ingress.folder(op)/'state.json').read_text())
        if operation['state']=='committed':ingress.require_accepted()
        else:ingress.accept(op,True)
    if standalone:
        import torrserver_native as ts
        import torrserver_https as https
        node=json.loads((safety.RECEIPT.parent/'node.json').read_text());ts.health();value=ts.load()
        receipt=json.loads((safety.RECEIPT.parent/'torrserver.json').read_text())
        if receipt['state']!='awaiting_external_acceptance':raise ValueError('Standalone TorrServer stage is incomplete')
        https.check(node['ipv4'],443,node['torrserver_site'],value['owner'],value['users'][value['owner']])
    if any(s['script']=='install_readiness.py' for s in state['stages']):
        from install_readiness import sample
        node=json.loads((safety.RECEIPT.parent/'node.json').read_text())
        kind,ready=sample(node['site'])
        if not ready:
            raise ValueError('Ubuntu обновляет пакеты. Дождитесь окончания и повторите подтверждение.'
                             if kind=='waiting-packages' else 'Службы ещё не готовы. Проверьте Lampac и HTTPS перед подтверждением.')
    if safety.acceptance_deadline(state)<time.time() or state['deadline']<=time.time():raise ValueError('Acceptance deadline expired during checks')
    if safety.fingerprint()!=state['fingerprint']:raise ValueError('Configuration changed during acceptance checks')
    # Root's explicit external-test attestation is distinct from local checks.
    state.update(state='accepted',accepted=time.time(),external_tests='operator_attested',local_checks=True);save(state)
    for timer in state['timers']+['dkbox2-install-deadline','dkbox2-install-acceptance']:run('systemctl','stop',timer+'.timer')
    return {'state':'accepted','local_checks':True,'external_tests':'operator_attested'}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['status','accept','expire','recover-due']);p.add_argument('--external-tested',action='store_true');p.add_argument('--telegram-tested',action='store_true');p.add_argument('--torrserver-tested',action='store_true');a=p.parse_args()
    if os.geteuid()!=0:raise PermissionError('root required')
    if a.action=='status':
        result=safety.status()
    else:
        if a.action=='recover-due' and not safety.RECEIPT.exists():
            print(json.dumps({'state':'no_receipt','changed':False}));return
        import fcntl
        with (safety.RECEIPT.parent/'acceptance.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            result=accept(a.external_tested,a.telegram_tested,a.torrserver_tested) if a.action=='accept' else recover_due() if a.action=='recover-due' else expire()
    print(json.dumps(result))


if __name__=='__main__':main()
