#!/usr/bin/env python3
"""Local native-Xray installation coordinator. Plan by default, never reinstalls.

Separate fresh installation from existing-node management upgrades. An existing
VPN installation can only receive the management layer, never fresh defaults.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]


def check_orbit_adapter(binary):
    # Check before running any installation stages. A legacy binary can serve
    # snapshots but cannot accept a subscriber's registration release.
    raw=subprocess.check_output([binary,'capabilities'],timeout=8)
    caps=json.loads(raw)
    if not isinstance(caps,dict) or any(type(caps.get(k)) is not int or caps[k]!=1
                                        for k in ('quorum_repair','subscription_actions')):
        raise ValueError('Модуль кластера не поддерживает восстановление или управление местами на странице подписки. Обновите бинарный файл и его контрольную сумму в плане.')


def acceptance_command(telegram=False,standalone_ts=False):
    return 'python3 /opt/dkbox2/scripts/accept-native-install.py accept --external-tested'+(' --telegram-tested' if telegram else '')+(' --torrserver-tested' if standalone_ts else '')


def build_plan(mode,config,role,primary,dns=False,management_ips=(),lampac=None,modules=(),torrserver=False,system_dns='keep',xray_dns='keep',reserves=None,providers=None,client_dns='keep',client_providers=None,guard_mode='observe',telegram=False,standalone_ts=False,warp=False,cluster_plan=None):
    management=[sys.executable,str(ROOT/'scripts/install-management.py'),'--role',role,'--primary',primary,'--apply']
    cluster=[[sys.executable,str(ROOT/'scripts/install-cluster.py'),'--plan',str(cluster_plan),'--apply']] if cluster_plan else []
    if mode=='management':return [management]+cluster
    if not config:raise ValueError('Fresh installation requires --config')
    if guard_mode not in ('observe','standard'):raise ValueError('Choose standard or observe Guard')
    if system_dns not in ('keep','own','public') or xray_dns not in ('keep','own','public'):raise ValueError('Invalid DNS consumer mode')
    if client_dns not in ('keep','own','public'):raise ValueError('Invalid subscription DNS choice')
    if not dns and 'own' in (system_dns,xray_dns,client_dns):raise ValueError('Own DNS consumer mode requires --dns yes')
    from system_dns import addresses
    reserves=addresses(reserves or ['1.1.1.1','8.8.8.8'])
    from xray_dns_policy import candidate
    providers=providers or ['cloudflare','google']
    candidate({},'public',providers,2000)
    client_providers=client_providers or ['cloudflare','google'];candidate({},'public',client_providers,2000)
    guard=[sys.executable,str(ROOT/'scripts/install-native-web-guard.py'),'--apply']
    for address in management_ips:guard.extend(['--management-ip',address])
    plan=[
        [sys.executable,str(ROOT/'scripts/bootstrap-fi.py'),'--config',str(config),'--apply',
         *(['--warp-video'] if warp else [])],
        [sys.executable,str(ROOT/'scripts/configure-fresh-transports.py')],
        management,
        [sys.executable,str(ROOT/'scripts/configure-web-realip.py'),'--apply'],
        guard,
    ]
    if lampac:
        if lampac not in ('open','closed'):raise ValueError('Unknown Lampac mode')
        if lampac=='open' and (set(modules)-{'metadata'} or torrserver):raise ValueError('Open cover cannot enable media modules')
        selected=sorted(set(modules)|{'metadata'}|({'torrserver'} if torrserver else set()))
        plan.append([sys.executable,str(ROOT/'scripts/configure-fresh-lampac.py'),'--access',lampac,'--modules',','.join(selected),'--apply'])
    if dns:plan.append([sys.executable,str(ROOT/'scripts/install-dns-local.py'),'--apply'])
    if lampac:plan.append([sys.executable,str(ROOT/'scripts/configure-lampac-posters.py'),'--ipv4','--apply'])
    if system_dns!='keep':plan.append([sys.executable,str(ROOT/'scripts/manage-system-dns.py'),'set','--mode',system_dns,'--servers',*reserves])
    if xray_dns!='keep':plan.append([sys.executable,str(ROOT/'scripts/manage-xray-dns.py'),'set','--mode',xray_dns,'--providers',*providers])
    plan.append([sys.executable,str(ROOT/'scripts/install-background-budget.py'),'--apply'])
    plan.append([sys.executable,str(ROOT/'scripts/configure-fresh-subscriptions.py'),'--client-dns',client_dns,'--providers',*client_providers])
    plan.append([sys.executable,str(ROOT/'scripts/configure-fresh-guard.py'),'--mode',guard_mode])
    if dns:plan.append([sys.executable,str(ROOT/'scripts/install-guard-dns-local.py'),'--apply'])
    if warp:plan.append([sys.executable,str(ROOT/'scripts/install-warp-native.py'),'--apply'])
    if telegram:plan.append([sys.executable,str(ROOT/'scripts/configure-fresh-mtproto.py')])
    if standalone_ts:plan.append([sys.executable,str(ROOT/'scripts/configure-fresh-torrserver.py')])
    if lampac or standalone_ts:plan.append([sys.executable,str(ROOT/'scripts/install-media-auth-guard.py'),'--apply'])
    return plan+cluster


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode',choices=['fresh','management'])
    p.add_argument('--config',type=Path)
    p.add_argument('--cluster-plan',type=Path,help='Reviewed private cluster enrollment plan; does not create peer trust or public DNS')
    p.add_argument('--coordinator-auto',action='store_true',help='Automatic coordinator on 3–7 members, manual handover on a pair')
    p.add_argument('--orbit-manual',action='store_true',help='Delegate DNS manually without provider credentials')
    p.add_argument('--orbit-join',action='store_true',help='Join an existing delegated subscription zone')
    p.add_argument('--orbit-authority',action='store_true',help='Prepare delegated DNS on a cluster member')
    p.add_argument('--subscription-failover-plan',type=Path,help='Private new DNS name and checked HTTPS replicas, observer only')
    p.add_argument('--subscription-https-credentials',type=Path,help='Private Certbot DNS-01 credentials; publish HTTPS after cluster installation')
    p.add_argument('--link-inventory',type=Path,help='Reviewed node addresses for all directed TCP/TLS monitoring paths')
    p.add_argument('--role',choices=['primary','secondary'],required=True)
    p.add_argument('--primary',required=True)
    p.add_argument('--apply',action='store_true')
    p.add_argument('--check-host',action='store_true',help='Read-only fresh-host prerequisite and port checks before installation')
    p.add_argument('--warp',choices=['yes','no'],default='no',help='Install isolated WARP alongside DKBOX; does not assign user traffic')
    p.add_argument('--dns',choices=['yes','no'],help='Install own OxiDNS on a fresh node')
    p.add_argument('--system-dns',choices=['keep','own','public'],help='Independent OS resolver choice')
    p.add_argument('--xray-dns',choices=['keep','own','public'],help='Independent server Xray DNS choice')
    p.add_argument('--client-dns',choices=['keep','own','public'],help='Fresh owner DNS; future users receive public defaults until personal keys are provisioned')
    p.add_argument('--client-dns-providers',nargs='+',default=['cloudflare','google'])
    p.add_argument('--dns-reserves',nargs=2,default=['1.1.1.1','8.8.8.8'],help='Two emergency/public port-53 IPs for OS DNS')
    p.add_argument('--xray-dns-providers',nargs='+',default=['cloudflare','google'],help='At least two public DoH names, in order')
    p.add_argument('--management-ip',action='append',default=[],help='Verified operator IP exempt from bans')
    p.add_argument('--guard-mode',choices=['observe','standard'],help='Explicit fresh Guard choice; independent SSH/web protection remains active')
    p.add_argument('--lampac',choices=['open','closed'])
    p.add_argument('--lampac-modules',help='Comma-separated module IDs for a closed site')
    p.add_argument('--torrserver',choices=['yes','no'])
    p.add_argument('--standalone-torrserver',choices=['yes','no'],default='no',help='Separate authenticated HTTPS service; requires dedicated torrserver_site')
    p.add_argument('--telegram',choices=['yes','no'],default='no',help='Fresh-only MTProto; requires dedicated telegram_site/telegram_address in node.json')
    p.add_argument('--cloudflare-token-file',type=Path,help='Optional root-only token file; token never printed')
    a=p.parse_args()
    import re
    if a.primary=='@plan' and a.cluster_plan and a.role=='secondary':
        import importlib.util
        spec=importlib.util.spec_from_file_location('install_cluster',ROOT/'scripts/install-cluster.py')
        loader=importlib.util.module_from_spec(spec);spec.loader.exec_module(loader)
        _,prepared=loader.load_plan(a.cluster_plan)
        a.primary=prepared['state']['primary']
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}',a.primary):raise ValueError('Invalid primary ID')
    if a.mode=='fresh' and a.apply and a.dns is None:
        if not sys.stdin.isatty():raise ValueError('Choose --dns yes or --dns no explicitly')
        a.dns='yes' if input('Установить собственный DNS (OxiDNS, DoH/DoT)? [да/НЕТ]: ').strip().lower() in ('да','yes','y') else 'no'
    if a.mode=='fresh' and a.apply:
        if a.guard_mode is None:
            if not sys.stdin.isatty():raise ValueError('Choose --guard-mode observe or standard explicitly')
            answer=input('Guard: 1 — стандартная защита; 2 — наблюдение [1]: ').strip() or '1'
            if answer not in ('1','2'):raise ValueError('Invalid Guard choice')
            a.guard_mode='standard' if answer=='1' else 'observe'
        for field,label in (('system_dns','Системный DNS'),('xray_dns','DNS серверного Xray'),('client_dns','DNS подписки владельца')):
            if getattr(a,field) is None:
                if not sys.stdin.isatty():raise ValueError('Choose --'+field.replace('_','-')+' keep, own or public explicitly')
                choices={'1':'keep','2':'own','3':'public'}
                answer=input(label+': 1 — оставить; 2 — свой OxiDNS; 3 — публичные [1]: ').strip() or '1'
                if answer not in choices:raise ValueError('Invalid DNS selection')
                setattr(a,field,choices[answer])
        if a.lampac is None:
            if not sys.stdin.isatty():raise ValueError('Choose --lampac open or --lampac closed')
            a.lampac='closed' if input('Закрыть Lampac кодом владельца? [ДА/нет]: ').strip().lower() not in ('нет','no','n') else 'open'
        if a.torrserver is None:
            if a.lampac=='open':a.torrserver='no'
            elif not sys.stdin.isatty():raise ValueError('Choose --torrserver yes or no')
            else:a.torrserver='yes' if input('Установить встроенный TorrServer? [да/НЕТ]: ').strip().lower() in ('да','yes','y') else 'no'
    import ipaddress
    addresses=list(a.management_ip)
    if os.environ.get('SSH_CONNECTION'):addresses.append(os.environ['SSH_CONNECTION'].split()[0])
    addresses=sorted({str(ipaddress.ip_address(v)) for v in addresses})
    if a.mode=='fresh' and a.apply and not addresses:raise ValueError('Supply --management-ip before installation or run in a verified SSH session')
    selected=[v for v in (a.lampac_modules if a.lampac_modules is not None else 'online' if a.lampac=='closed' else '').split(',') if v]
    from fresh_lampac import validate_selection
    validate_selection(a.lampac or 'open',selected+(['torrserver'] if a.torrserver=='yes' else []))
    plan=build_plan(a.mode,a.config,a.role,a.primary,a.dns=='yes',addresses,a.lampac,selected,a.torrserver=='yes',a.system_dns or 'keep',a.xray_dns or 'keep',a.dns_reserves,a.xray_dns_providers,a.client_dns or 'keep',a.client_dns_providers,a.guard_mode or 'observe',a.telegram=='yes',a.standalone_torrserver=='yes',a.warp=='yes')
    if a.cluster_plan:
        if a.apply and any(Path(name).exists() for name in ('/etc/dkbox2/cluster-console.json','/var/lib/dkbox2/cluster/state.db')):raise ValueError('Cluster already exists; use role transfer, not installation')
        import importlib.util
        spec=importlib.util.spec_from_file_location('install_cluster',ROOT/'scripts/install-cluster.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        cluster,snapshot=module.load_plan(a.cluster_plan)
        if snapshot['state']['primary']!=a.primary or (cluster['node']==a.primary)!=(a.role=='primary'):raise ValueError('Cluster plan and installation role differ')
        source=json.loads((a.config or ROOT/'config/node.json').read_text())['node']
        if cluster['node']!=source:raise ValueError('Cluster plan belongs to another node')
        plan.append([sys.executable,str(ROOT/'scripts/install-cluster.py'),'--plan',str(a.cluster_plan.resolve()),'--apply'])
    if a.orbit_manual and (a.subscription_https_credentials or a.orbit_join or a.orbit_authority or a.subscription_failover_plan):
        raise ValueError('Ручное делегирование несовместимо с автоматическим управлением родительской зоной')
    if a.subscription_https_credentials:
        if not a.cluster_plan:raise ValueError('HTTPS stage requires the prepared cluster plan')
        from subscription_https import credentials
        credentials(a.subscription_https_credentials)
        site_node=json.loads((a.config or ROOT/'config/node.json').read_text())
        if not site_node.get('subscription_address'):raise ValueError('Dedicated subscription hostname required')
        if not a.orbit_authority:plan.append([sys.executable,str(ROOT/'scripts/subscription_https.py'),'--credentials',str(a.subscription_https_credentials.resolve()),'--apply'])
    if a.orbit_authority or a.orbit_join or a.orbit_manual:
        if not a.cluster_plan or a.subscription_failover_plan or (a.orbit_join and a.orbit_authority) or bool(a.subscription_https_credentials)!=a.orbit_authority:
            raise ValueError('Orbit requires one enrollment mode and no legacy observer')
        if not json.loads((a.config or ROOT/'config/node.json').read_text()).get('subscription_address'):
            raise ValueError('Orbit requires cluster HTTPS without legacy failover')
        if a.apply:
            check_orbit_adapter(cluster['binary'])
        if cluster['offline_policy']!='last-accepted' or cluster['max_age_seconds']!=3600:
            raise ValueError('Для Orbit в плане кластера выберите last-accepted и срок свежести 3600 секунд')
        if not 2<=len(snapshot['state']['members'])<=7:
            raise ValueError('Orbit requires 2–7 authorities')
        if a.orbit_authority and a.role!='primary':
            raise ValueError('Создание зоны доступно первой ноде. На остальных выберите подключение.')
        plan.append([sys.executable,str(ROOT/'scripts/orbit_authority.py')]+(['manual'] if a.orbit_manual else ['join'] if a.orbit_join else ['install',str(a.subscription_https_credentials.resolve())]))
        plan.append([sys.executable,str(ROOT/'scripts/orbit_recovery.py'),'arm'])
    from cluster_election import installation_mode
    if a.coordinator_auto and not a.cluster_plan:
        raise ValueError('Для автовыбора нужен план кластера')
    state=snapshot['state'] if a.cluster_plan else {'members':[a.primary]}
    coordinator=installation_mode(state,a.coordinator_auto)
    if a.coordinator_auto and len(state['members'])>=3:
        if not (a.orbit_manual or a.orbit_join or a.orbit_authority):
            raise ValueError('Для автоматической смены нужен общий адрес')
        plan.append([sys.executable,str(ROOT/'scripts/cluster_election.py'),'install'])
    elif a.coordinator_auto:
        print(coordinator,file=sys.stderr,flush=True)
    if a.subscription_failover_plan:
        if not a.cluster_plan:
            raise ValueError('Observer requires a cluster plan and must be separate from HTTPS replicas')
        from subscription_dns_bootstrap import observer_plan
        from subscription_failover import CONFIG
        if a.apply and CONFIG.exists():raise ValueError('Observer already configured')
        voting=observer_plan(a.subscription_failover_plan,json.loads((a.config or ROOT/'config/node.json').read_text()))
        if bool(a.subscription_https_credentials)!=bool(voting.get('quorum')):
            raise ValueError('DNS voting requires a local HTTPS replica, standalone mode forbids one')
        plan.append([sys.executable,str(ROOT/'scripts/subscription_dns_bootstrap.py'),'--plan',
                     str(a.subscription_failover_plan.resolve()),'--apply','--enable-observer'])
    if a.link_inventory:
        from link_monitor import inventory_targets
        source=json.loads(a.config.read_text())['node'] if a.config else json.loads((ROOT/'config/node.json').read_text())['node']
        inventory_targets(json.loads(a.link_inventory.read_text()),source)
        plan.append([sys.executable,str(ROOT/'scripts/install-link-monitor.py'),'--inventory',str(a.link_inventory.resolve()),'--node',source])
    plan.append([sys.executable,str(ROOT/'scripts/ssh_routes_manager.py'),'install'])
    if a.config:
        os.environ['DKBOX_NODE_CONFIG']=str(a.config.resolve())
        from node_config import load_node
        node=load_node(required=True)
        if a.role=='primary' and node['node']!=a.primary:raise ValueError('Primary node ID mismatch')
        if a.mode=='fresh' and (a.telegram=='yes') != bool(node.get('telegram_site')):
            raise ValueError('Telegram choice and dedicated node names must agree')
        if a.mode=='fresh' and (a.standalone_torrserver=='yes') != bool(node.get('torrserver_site')):
            raise ValueError('Standalone TorrServer choice and dedicated hostname must agree')
        if a.mode=='fresh' and node.get('cover_website'):
            plan.append([sys.executable,str(ROOT/'scripts/configure-fresh-website.py')])
    if a.mode=='fresh':
        plan.append([sys.executable,str(ROOT/'scripts/install_readiness.py')])
    print(json.dumps({'mode':a.mode,'commands':plan,'coordinator':coordinator,'external_acceptance_required':a.mode=='fresh',
                     'guard':{'existing':'preserved','fresh_choice':a.guard_mode or 'observe','external_source_and_transport_tests':'required before acceptance'},
                     'dns':{'install_own':a.dns=='yes' and a.mode=='fresh','system':a.system_dns or 'keep','xray':a.xray_dns or 'keep','subscriptions':a.client_dns or 'keep','future_users':'public reserves; own mode requires personal keys'},
                     'x_ui':'not installed or used'},ensure_ascii=False),flush=True)
    if a.check_host:
        if a.mode!='fresh':raise ValueError('--check-host is only for fresh installation')
        from install_preflight import check
        print(json.dumps({'preflight':check(node,a.dns=='yes',a.torrserver=='yes')}))
    if not a.apply:return
    if os.geteuid()!=0 or ROOT!=Path('/opt/dkbox2'):raise ValueError('Run reviewed repository as root from /opt/dkbox2')
    if a.mode=='fresh':
        for path in ('/etc/x-ui','/usr/local/x-ui','/etc/dkbox-xray','/opt/lampac'):
            if Path(path).exists():raise ValueError('Fresh installation refuses existing state: '+path)
        # Fail before Cloudflare writes, service gates or deadline timers.
        from install_preflight import check
        check(node,a.dns=='yes',a.torrserver=='yes')
    elif not Path('/etc/dkbox-xray/server.json').is_file():raise ValueError('Native Xray installation required')
    if a.mode=='fresh':
        token=None
        if a.cloudflare_token_file:
            if a.cloudflare_token_file.stat().st_mode & 0o077:raise ValueError('Cloudflare token file must be root-only (0600)')
            token=a.cloudflare_token_file.read_text().strip()
        elif sys.stdin.isatty() and input('Подключить Cloudflare и создать DNS-записи автоматически? [да/НЕТ]: ').strip().lower() in ('да','yes','y'):
            import getpass
            token=getpass.getpass('Cloudflare API token (Zone Read + DNS Write): ').strip()
        if token:
            import cloudflare_dns
            client=cloudflare_dns.Client(token);dns_plan=cloudflare_dns.plan(client,node)
            print(json.dumps({'cloudflare_preview':dns_plan},ensure_ascii=False))
            if sys.stdin.isatty() and input('Создать только отсутствующие записи? Напишите ДА: ')!='ДА':raise SystemExit('DNS preparation cancelled')
            receipt=cloudflare_dns.apply(client,node,dns_plan)
            folder=Path('/var/lib/dkbox2/install');folder.mkdir(parents=True,exist_ok=True,mode=0o700)
            (folder/'cloudflare-receipt.json').write_text(json.dumps(receipt))
            print(json.dumps({'dns_created':receipt['created'],'dns_kept':receipt['kept']}))
    if a.mode=='management':
        for command in plan:subprocess.run(command,check=True)
        return
    import install_safety as safety
    launcher=Path('/usr/local/bin/dkbox2-setup')
    launcher_data=(ROOT/'templates/dkbox2-setup').read_bytes()
    if launcher.is_symlink() or (launcher.exists() and launcher.read_bytes()!=launcher_data):raise ValueError('Existing setup launcher differs; refusing overwrite')
    launcher.write_bytes(launcher_data);launcher.chmod(0o755)
    os.environ['DKBOX_FRESH_TRANSACTION']=safety.begin(plan,node)
    os.environ['DKBOX_NODE_CONFIG']=str(safety.RECEIPT.parent/'node.json')
    # Persist the deadline sweep before the first stage. Transient timers alone
    # disappear on reboot and do not retry an unsuccessful service stop.
    import shutil
    for suffix in ('.service','.timer'):
        shutil.copyfile(ROOT/'templates'/('dkbox2-install-watchdog'+suffix),Path('/etc/systemd/system')/('dkbox2-install-watchdog'+suffix))
    subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True)
    subprocess.run(['systemctl','enable','--now','dkbox2-install-watchdog.timer'],check=True,capture_output=True)
    subprocess.run(['systemctl','is-active','--quiet','dkbox2-install-watchdog.timer'],check=True,capture_output=True)
    for service in ('dkbox-xray','dkbox2-subscription')+(('dkbox2-mtproto',) if a.telegram=='yes' else ())+(('dkbox2-torrserver','dkbox2-torrserver-guard') if a.standalone_torrserver=='yes' else ()):
        dropin=Path('/etc/systemd/system')/(service+'.service.d');dropin.mkdir(parents=True,exist_ok=True)
        (dropin/'acceptance.conf').write_text('[Service]\nExecStartPre=/usr/bin/python3 /opt/dkbox2/scripts/install_safety.py check-start\n')
    # A two-hour deadline covers package downloads/builds. It does not extend an
    # existing node's lifetime: fresh mode has already refused existing state.
    subprocess.run(['systemd-run','--unit=dkbox2-install-deadline','--on-active=2h','/usr/bin/python3',str(ROOT/'scripts/accept-native-install.py'),'expire'],check=True,capture_output=True)
    for index,command in enumerate(plan):
        print('Этап '+str(index+1)+'/'+str(len(plan))+': '+Path(command[1]).name+' · журнал сохраняется на ноде',flush=True)
        try:safety.run_stage(index)
        except BaseException:
            safety.failure(index)
            subprocess.run(['systemctl','stop','dkbox-xray','dkbox2-subscription']+(['dkbox2-mtproto'] if a.telegram=='yes' else [])+(['dkbox2-torrserver-guard','dkbox2-torrserver'] if a.standalone_torrserver=='yes' else []),check=False,capture_output=True)
            raise RuntimeError('Fresh stage failed; VPN stopped. Inspect the root-only installation receipt; do not reinstall over it.') from None
    safety.finish()
    subprocess.run(['systemd-run','--unit=dkbox2-install-acceptance','--on-active=60m','/usr/bin/python3',str(ROOT/'scripts/accept-native-install.py'),'expire'],check=True,capture_output=True)
    if a.mode=='fresh':
        print('Fresh node awaits external transport/source-IP tests'+(' and Telegram on 443' if a.telegram=='yes' else '')+(' and TorrServer authentication/playback' if a.standalone_torrserver=='yes' else '')+'. After testing, open a NEW SSH session and run: '+acceptance_command(a.telegram=='yes',a.standalone_torrserver=='yes')+'. Without acceptance VPN stops within 60 minutes (or the original installation deadline). Do not send users here before acceptance.')


if __name__=='__main__':main()
