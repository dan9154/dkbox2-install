#!/usr/bin/env python3
"""Restore catalogue-only public covers; preserve accounts and VPN config."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import time
import urllib.request
import urllib.parse
import lampac_transaction as lampac
import lampac_dns_policy
import native_transaction as tx

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--apply',action='store_true');parser.add_argument('--ipv4',action='store_true',help='Use IPv4 only inside Lampac; system and Xray IPv6 are unchanged');args=parser.parse_args()
    config=json.loads(lampac.CONFIG.read_text())
    closed=config.get('accsdb',{}).get('enable',False)
    dns=Path('/etc/dkbox2-dns/config.json')
    if not args.apply:
        print(json.dumps({'closed':closed,'own_dns':dns.exists(),'public_modules':['metadata'],'vpn_changed':False}));return
    result={}
    vpn=Path('/etc/dkbox-xray/server.json');before=tx.digest(vpn.read_bytes())
    accounts=lampac.snapshot()[str(lampac.USERS)]
    if args.ipv4:
        dropin=Path('/etc/systemd/system/lampac.service.d/40-dkbox-media-ipv4.conf')
        wanted=b'[Service]\nEnvironment=DOTNET_SYSTEM_NET_DISABLEIPV6=1\n'
        previous=dropin.read_bytes() if dropin.exists() else None
        if previous!=wanted:
            backup=Path('/var/backups/dkbox-lampac-network')/str(time.time_ns());backup.mkdir(parents=True,mode=0o700)
            (backup/'previous.json').write_text(json.dumps({'path':str(dropin),'content':previous.decode() if previous else None}))
            try:
                dropin.parent.mkdir(exist_ok=True);tx.atomic(dropin,wanted)
                subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True)
                lampac.activate()
            except BaseException:
                if previous is None:dropin.unlink(missing_ok=True)
                else:tx.atomic(dropin,previous)
                subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True);lampac.activate();raise
            result['network_backup']=str(backup)
    if dns.exists():
        raw=dns.read_bytes();result['dns']=tx.apply('dns',lampac_dns_policy.candidate(json.loads(raw)),tx.digest(raw))
    if not closed:
        expected=lampac.snapshot()
        for key in ('chromium','firefox'):config.setdefault(key,{})['enable']=False
        config.setdefault('tmdb',{})['httpversion']=1
        result['browser']=lampac.apply({lampac.CONFIG:json.dumps(config).encode()},expected,lampac.health) if config!=json.loads(lampac.CONFIG.read_text()) else {'changed':False}
        spec=importlib.util.spec_from_file_location('modules',Path(__file__).with_name('manage-lampac-modules.py'))
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        with lampac.locked():
            state=module.apply({'metadata'}) if not module.lampac_ready({'metadata'}) else {}
        result['modules_backup']=state.get('backup')
    # Validate actual image bytes, not just HTTP status or service readiness.
    url='http://127.0.0.1:9118/tmdb/img/t/p/w300/8Gxv8gSFCU0XGDykEGv7zR1n2ua.jpg'
    if closed:
        users=config.get('accsdb',{}).get('users',[])
        if not users or not users[0].get('id'):raise ValueError('Closed Lampac has no access to verify posters')
        url+='?'+urllib.parse.urlencode({'account_email':users[0]['id']})
    with urllib.request.urlopen(url,timeout=25) as response:
        data=response.read(4*1024*1024+1)
        if response.status!=200 or data[:2]!=b'\xff\xd8' or len(data)>4*1024*1024:
            raise RuntimeError('Lampac did not return a bounded JPEG image')
    result['jpeg_bytes']=len(data)
    assert tx.digest(vpn.read_bytes())==before
    assert lampac.snapshot()[str(lampac.USERS)]==accounts
    result.update(vpn_unchanged=True,users_unchanged=True)
    print(json.dumps(result))

if __name__=='__main__':main()
