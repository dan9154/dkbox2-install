#!/usr/bin/env python3
"""Restore catalogue-only public covers; preserve accounts and VPN config."""
import argparse
import http.client
import importlib.util
import json
from pathlib import Path
import subprocess
import time
import urllib.request
import urllib.parse
import urllib.error
import lampac_transaction as lampac
import lampac_dns_policy
import install_progress
import native_transaction as tx


def fetch_poster(url):
    # Keep the no-redirect opener. A redirect can include a private account ID.
    with lampac.opener().open(url,timeout=25) as response:
        data=response.read(4*1024*1024+1)
        length=response.headers.get('Content-Length')
        if (response.status!=200 or not data.startswith(b'\xff\xd8')
                or not data.endswith(b'\xff\xd9') or len(data)>4*1024*1024
                or (length is not None and length.strip()!=str(len(data)))):
            raise RuntimeError('Lampac did not return a complete bounded JPEG image')
        return len(data)


def retry_poster(url, attempts=3):
    # A slow CDN edge can make Lampac redirect or return a partial image.
    # Only repeat the original loopback request, never follow Location.
    # During setup keep the private resolver in place for one extra round.
    # Only the missing size is requested again, never the entire setup stage.
    for attempt in range(2*attempts):
        try:
            return fetch_poster(url)
        except (OSError, RuntimeError, http.client.IncompleteRead) as error:
            if isinstance(error, urllib.error.HTTPError) and 400<=error.code<500:
                raise
            if attempt+1==2*attempts:raise
            if attempt+1>=attempts:
                if not install_progress.fresh_retry('poster-retry',attempt+2,15):raise
            else:
                time.sleep(8)


def verify_posters(dns, url):
    def images():
        return {'jpeg_bytes':retry_poster(url),
                'large_jpeg_bytes':retry_poster(url.replace('/w300/', '/w500/'))}
    # The first thumbnail may already be cached even on a new installation.
    # Check the resolver independently before testing two different sizes.
    if dns.exists() and local_dns_needed():
        return {**private_dns(dns,images), 'lampac_only_dns':True}
    return images()

def local_dns_needed():
    import ipaddress
    import socket
    try:
        addresses = socket.getaddrinfo('image.tmdb.org', 443, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror:
        return True
    return not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses)


def private_dns(dns, check):
    # A separate mount namespace keeps the OS, Xray and other services unchanged.
    folder = Path('/etc/systemd/system/lampac.service.d')
    folder.mkdir(exist_ok=True, parents=True)
    resolv = folder/'dkbox-resolv'
    unit = folder/'45-dkbox-resolver.conf'
    files = {resolv: ('nameserver '+lampac_dns_policy.MEDIA_DNS+'\noptions timeout:4 attempts:2\n').encode(),
             unit: ('[Service]\nBindReadOnlyPaths='+str(resolv)+':/etc/resolv.conf\n').encode()}
    for path, data in files.items():
        if path.is_symlink() or (path.exists() and path.read_bytes() != data):
            raise ValueError('Unexpected Lampac resolver file')
    before = dns.read_bytes()
    candidate = lampac_dns_policy.private_resolver(json.loads(before))
    tx.apply('dns',candidate,tx.digest(before))
    created = []
    try:
        for path, data in files.items():
            if not path.exists():
                tx.atomic(path,data)
                created.append(path)
                path.chmod(0o644)
        lampac.run('systemctl','daemon-reload')
        lampac.activate()
        return check()
    except BaseException:
        for path in reversed(created):
            if path.read_bytes() == files[path]:
                path.unlink()
        lampac.run('systemctl','daemon-reload')
        lampac.activate()
        current = dns.read_bytes()
        if json.loads(current) == candidate:
            tx.apply('dns',json.loads(before),tx.digest(current))
        raise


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
    result.update(verify_posters(dns,url))
    assert tx.digest(vpn.read_bytes())==before
    assert lampac.snapshot()[str(lampac.USERS)]==accounts
    result.update(vpn_unchanged=True,users_unchanged=True)
    print(json.dumps(result))

if __name__=='__main__':main()
