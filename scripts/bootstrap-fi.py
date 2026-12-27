#!/usr/bin/env python3
"""Prepare a clean node from an explicitly supplied configuration. No SSH."""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
from node_config import load_node
from install_progress import emit

ROOT=Path(__file__).resolve().parent.parent

def run(*args):
    if args[:2]==('apt-get','install'):
        args=('apt-get','-o','DPkg::Lock::Timeout=900',*args[1:])
    if args==('apt-get','update'):
        deadline=time.monotonic()+900
        while True:
            result=subprocess.run(args,stderr=subprocess.PIPE,env=dict(os.environ,LC_ALL='C'))
            if result.stderr: print(result.stderr.decode(errors='replace'),file=sys.stderr,flush=True)
            if result.returncode==0:return
            if b'/var/lib/apt/lists/lock' not in result.stderr or time.monotonic()>=deadline:
                result.check_returncode()
            print('Ubuntu обновляет список пакетов. Повтор через 5 секунд.',flush=True)
            time.sleep(5)
    subprocess.run(args,check=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--warp-video',action='store_true')
    parser.add_argument('--config',type=Path,required=True,help='Configuration for this fresh node')
    args=parser.parse_args()
    source=args.config.resolve()
    os.environ['DKBOX_NODE_CONFIG']=str(source)
    n=load_node(required=True)
    print(json.dumps({'node':n,'stages':['preflight','packages','Lampac','local TLS',
        'stage Xray','verified geodata','policy and subscription','local health'],
        'external_acceptance_required':True},ensure_ascii=True),flush=True)
    if not args.apply:return
    if os.geteuid()!=0:raise SystemExit('root required')
    interfaces=json.loads(subprocess.check_output(['ip','-j','-4','addr','show']))
    if not any(a.get('local')==n['ipv4'] for i in interfaces for a in i.get('addr_info',[])):
        raise SystemExit('Wrong host: expected node IPv4 not assigned locally')
    from install_preflight import check
    check(n,bootstrap=True)
    for p in ['/etc/x-ui','/usr/local/x-ui','/etc/dkbox-xray','/opt/lampac',
              '/etc/nginx/conf.d/dkbox-local-cover.conf']:
        if Path(p).exists():raise SystemExit('Not a fresh host: '+p)
    for port in [80,443,8443,9118,2097]:
        with socket.socket() as s:s.bind(('0.0.0.0',port))
    for host in [n['site'],n['address']]:
        if {a[4][0] for a in socket.getaddrinfo(host,None,socket.AF_INET)}!={n['ipv4']}:
            raise SystemExit('DNS does not point exclusively at this node: '+host)
    if ROOT!=Path('/opt/dkbox2'):
        raise SystemExit('Deploy this reviewed repository to /opt/dkbox2 first')
    memory = {line.split(':')[0]: int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith(('MemTotal:', 'SwapTotal:'))}
    if memory['MemTotal'] + memory['SwapTotal'] < 2 * 1024 * 1024:
        raise SystemExit('Geodata build and Lampac require at least 2 GiB RAM + swap; provision swap before installation')
    if source.resolve()!=(ROOT/'config/node.json').resolve():shutil.copyfile(source,ROOT/'config/node.json')
    (ROOT/'config/node.json').chmod(0o644)
    os.environ['DKBOX_NODE_CONFIG']=str(ROOT/'config/node.json')
    # Package upgrades must not restart the installer service mid-transaction.
    os.environ['NEEDRESTART_MODE']='l'
    emit('packages-index',completed=0,total=9)
    run('apt-get','update')
    emit('packages',completed=1,total=9)
    run('apt-get','install','-y','nginx','certbot','curl','unzip','python3','python3-cryptography','ca-certificates','nftables','fail2ban','logrotate','openssh-client')
    from runtime_update import Updater
    Updater().install_rotation_order()
    run('systemctl','enable','--now','logrotate.timer')
    if n.get('subscription_address'):run('apt-get','install','-y','python3-certbot-dns-cloudflare')
    if n.get('telegram_site'):run('apt-get','install','-y','libnginx-mod-stream')
    default=Path('/etc/nginx/sites-enabled/default')
    if default.is_symlink():default.unlink()
    emit('lampac',completed=2,total=9)
    run('bash',str(ROOT/'scripts/install-lampac-official.sh'),'--apply')
    emit('cover',completed=3,total=9)
    run(sys.executable,str(ROOT/'scripts/configure-lampac-cover.py'))
    emit('tls',completed=4,total=9)
    run(sys.executable,str(ROOT/'scripts/configure-local-cover.py'))
    emit('xray',completed=5,total=9)
    run(sys.executable,str(ROOT/'scripts/install-xray-pilot.py'),
        '--version',n['xray_version'],'--sni',n['site'],'--address',n['address'],
        '--target','127.0.0.1:8443')
    emit('geodata',completed=6,total=9)
    run(sys.executable,str(ROOT/'scripts/update-geodata.py'))
    emit('policy',completed=7,total=9)
    try:
        run(sys.executable,str(ROOT/'scripts/apply-node-policy.py'),*(['--warp-video'] if args.warp_video else []))
    except Exception:
        subprocess.run(['systemctl','disable','--now','dkbox-xray'])
        raise
    for name in ['dkbox2-geodata.service','dkbox2-geodata.timer']:
        shutil.copyfile(ROOT/'templates'/name,Path('/etc/systemd/system')/name)
    run('systemctl','daemon-reload')
    run('systemctl','enable','--now','dkbox2-geodata.timer')
    emit('health',completed=8,total=9)
    run('systemctl','is-active','dkbox-xray','lampac','nginx','dkbox2-subscription')
    run('nginx','-t')
    import hashlib
    folder=Path('/var/lib/dkbox2/install');folder.mkdir(parents=True,exist_ok=True,mode=0o700)
    marker=folder/'fresh-lampac.json'
    if marker.exists():raise RuntimeError('Fresh Lampac receipt already exists')
    marker.write_text(json.dumps({'node':n['node'],'state':'pending','sha256':hashlib.sha256(Path('/opt/lampac/init.conf').read_bytes()).hexdigest()}));marker.chmod(0o600)
    if os.environ.get('DKBOX_FRESH_TRANSACTION'):
        print('Bootstrap stage complete; the parent installer coordinates recovery and final acceptance.')
        return
    print('External node acceptance required within 15 minutes; otherwise Xray stops. '
          'After verified acceptance stop dkbox2-policy-rollback.timer. '
          'Never re-run this fresh installer over partial state.')

if __name__=='__main__':main()
