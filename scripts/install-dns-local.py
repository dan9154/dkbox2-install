#!/usr/bin/env python3
"""Install the existing checked DNS stages locally on a fresh native node.

No SSH, no hardcoded node inventory, no replacement of existing resolvers.
System, Xray and subscriber DNS remain independent consumer settings.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from node_config import load_node
from dns_config import config
from dns_geo_policy import candidate
from dns_observation_policy import candidate as observe_candidate

ROOT=Path(__file__).resolve().parents[1]


def stage_source(script,constant):
    # The release does not need the legacy fleet scripts or their inventories.
    from dns_install_stages import STAGES
    value=STAGES.get((script,constant))
    if not isinstance(value,str):raise ValueError('Local installation stage not found')
    compile(value,script,'exec')
    return value


def stage(script,constant,payload):
    logs=Path('/var/lib/dkbox2/install/dns-logs');logs.mkdir(parents=True,exist_ok=True,mode=0o700);logs.chmod(0o700)
    with tempfile.NamedTemporaryFile(mode='w+',prefix=script+'-',suffix='.stdout',dir=logs,delete=False) as out, tempfile.NamedTemporaryFile(mode='w+',prefix=script+'-',suffix='.stderr',dir=logs,delete=False) as err:
        p=subprocess.run([sys.executable,'-c',stage_source(script,constant)],input=json.dumps(payload),text=True,stdout=out,stderr=err,timeout=600)
        if p.returncode:raise RuntimeError('DNS stage failed: '+script+'; root-only diagnostics in '+str(logs))
        out.seek(0);lines=out.read().strip().splitlines()
    return json.loads(lines[-1]) if lines else {}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--apply',action='store_true');a=p.parse_args()
    node=load_node(required=True)
    if not a.apply:
        print(json.dumps({'node':node['node'],'stages':['verified binary','local resolver','keyed DoH and rate-limited DoT','health timer','geo filters','rule updates'],'consumers_unchanged':True}));return
    if os.geteuid()!=0 or ROOT!=Path('/opt/dkbox2'):raise ValueError('Run reviewed installation as root from /opt/dkbox2')
    if Path('/etc/dkbox2-dns').exists():raise ValueError('Resolver already exists; use settings instead of reinstalling')
    keyfile=Path('/etc/dkbox2/dns-keys.json')
    if keyfile.exists():raise ValueError('Existing key registry requires explicit reconciliation')
    os.umask(0o077)
    region=node.get('routing_region','ru' if node['node']=='ru' else 'foreign')
    asset=json.loads((ROOT/'config/oxidns-source.json').read_text())['assets']['amd64']
    if os.uname().machine!='x86_64':raise ValueError('Pinned DNS binary is amd64 only')
    stage('deploy-dns.py','INSTALL',{'asset':asset,'config':config(region)})
    keyfile.parent.mkdir(exist_ok=True)
    keys={name:secrets.token_hex(32) for name in ('owner','nodes')}
    keyfile.write_text(json.dumps(keys));keyfile.chmod(0o600)
    publication=stage('publish-dns.py','REMOTE',{'node':node['node'],'keys':keys,'config':config(region,True)})
    geo=None
    try:
        from nginx_rotation import configure, DNS
        configure(DNS)
        health=stage('install-dns-monitor.py','CODE',{'node':node,'script':(ROOT/'scripts/dns-health.py').read_text(),'observer':(ROOT/'scripts/guard_dns_observer.py').read_text()})
        if not health.get('ok'):raise RuntimeError('DNS health failed')
        rules=Path('/var/lib/dkbox2-dns/rules');rules.mkdir(mode=0o750,exist_ok=True)
        subprocess.run(['/opt/dkbox2-dns/oxidns','export-dat','--file','/var/lib/dkbox2/geo/current/geosite.dat','--kind','geosite','--selector','category-ru','--selector','category-ads-all','--out-dir',str(rules),'--overwrite'],check=True,capture_output=True,timeout=180)
        (rules/'allowlist.txt').write_text('domain:dkbox-allowlist-placeholder.invalid\n')
        import shutil
        shutil.chown(rules,user='dkbox2-dns',group='dkbox2-dns')
        for item in rules.glob('*.txt'):shutil.chown(item,user='dkbox2-dns',group='dkbox2-dns');item.chmod(0o640)
        before=json.loads(Path('/etc/dkbox2-dns/config.json').read_text())
        geo=stage('deploy-dns-geo.py','APPLY',{'before':before,'after':observe_candidate(candidate(before))})
        stage('install-dns-rule-updater.py','INSTALL',{})
        subprocess.run(['systemctl','stop',geo['timer'],publication['timer']],check=True,capture_output=True)
    except BaseException:
        if geo:
            subprocess.run(['sh',geo['backup']+'/restore.sh'],check=True,capture_output=True)
            subprocess.run(['systemctl','stop',geo['timer']],check=True,capture_output=True)
        subprocess.run(['sh',publication['backup']+'/rollback.sh'],check=True,capture_output=True)
        subprocess.run(['systemctl','stop',publication['timer']],check=True,capture_output=True)
        raise
    print(json.dumps({'resolver':True,'keyed_doh':True,'dot':True,'geo_rules':True,'health_timer':True,'consumers_unchanged':True,'keys_file':str(keyfile)}))


if __name__=='__main__':main()
