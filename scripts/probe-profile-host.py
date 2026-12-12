#!/usr/bin/env python3
"""Private isolated client: real HTTPS through an existing profile, no VPN edits."""
import argparse
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from domain_transition import hostname


def probe(path, sni=None, url='https://www.cloudflare.com/cdn-cgi/trace'):
    target=urlsplit(url)
    if target.scheme!='https' or not target.hostname or target.username or target.password or target.fragment:raise ValueError('HTTPS probe URL required')
    client=json.loads(path.read_text())
    if sni:client['sni']=hostname(sni)
    node=json.loads(Path('/opt/dkbox2/config/node.json').read_text())
    transport=client.get('transport','raw')
    if transport not in ('raw','xhttp','xhttp-reality','ws','grpc'):raise ValueError('Unknown transport')
    stream={'network':'raw','security':'reality','realitySettings':{'serverName':client['sni'],'fingerprint':'chrome',
            'publicKey':client.get('public_key',''),'shortId':client.get('short_id','')}}
    user={'id':client['uuid'],'encryption':client.get('encryption','none')}
    if transport=='raw':user['flow']=client.get('flow','')
    elif transport=='xhttp-reality':stream.update(network='xhttp',xhttpSettings={'path':client['path'],'mode':'auto'})
    else:
        stream={'network':transport,'security':'tls','tlsSettings':{'serverName':client['sni'],'fingerprint':'chrome','alpn':['http/1.1' if transport=='ws' else 'h2']}}
        if transport=='xhttp':stream['xhttpSettings']={'path':client['path'],'mode':'auto'}
        if transport=='ws':stream['wsSettings']={'path':client['path'],'host':client['sni']}
        if transport=='grpc':stream['grpcSettings']={'serviceName':client['service_name'],'multiMode':False}
    address=client.get('dial_ipv4') or (node['ipv4'] if client['address']==node['address'] else client['address'])
    config={'log':{'loglevel':'warning'},'outbounds':[{'protocol':'vless','settings':{'vnext':[{'address':address,'port':client.get('port',443),'users':[user]}]},'streamSettings':stream}]}
    # Force the diagnostic request through the selected profile, never bypass it
    # through client routing exceptions. This does not test the full client rules.
    config.pop('routing',None);config.pop('dns',None)
    config['outbounds']=config['outbounds'][:1]
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    config['inbounds']=[{'listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'auth':'noauth'}}]
    with tempfile.TemporaryDirectory(prefix='dkbox-host-probe-') as name:
        root=Path(name);root.chmod(0o700)
        candidate=root/'client.json';candidate.write_text(json.dumps(config));candidate.chmod(0o600)
        with (root/'core.log').open('wb') as log:
            process=subprocess.Popen(['/usr/local/lib/dkbox-xray/xray','run','-c',str(candidate)],stdout=log,stderr=log,
                env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'))
            try:
                for _ in range(50):
                    if process.poll() is not None:raise ValueError('Probe core failed')
                    try:
                        with socket.create_connection(('127.0.0.1',port),.1):break
                    except OSError:time.sleep(.1)
                result=subprocess.run(['curl','--silent','--show-error','--fail','--noproxy','','--proxy','socks5h://127.0.0.1:'+str(port),
                    '--connect-timeout','8','--max-time','20','--write-out','\nDKBOX_HTTP=%{http_code}\n',url],capture_output=True,timeout=25)
                rows=dict(line.split('=',1) for line in result.stdout.decode(errors='replace').splitlines() if '=' in line)
                if result.returncode or rows.get('DKBOX_HTTP') not in ('200','204'):
                    # Preserve diagnostics privately; never print config/credentials.
                    archive=Path('/var/backups/dkbox2/domain-probe')
                    archive.mkdir(parents=True,exist_ok=True,mode=0o700)
                    receipt=archive/(str(time.time_ns())+'-'+path.stem)
                    receipt.mkdir(mode=0o700)
                    (receipt/'curl.log').write_bytes(result.stderr)
                    (receipt/'core.log').write_bytes((root/'core.log').read_bytes())
                    raise ValueError('Profile HTTPS probe failed; curl code '+str(result.returncode)+'; private logs '+str(receipt))
                return {'profile':path.name,'sni':client['sni'],'https':True,'target':target.hostname,'status':int(rows['DKBOX_HTTP']),**({'exit_ip':rows['ip']} if rows.get('ip') else {})}
            finally:
                process.terminate()
                try:process.wait(5)
                except subprocess.TimeoutExpired:process.kill();process.wait()


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--profile',required=True);p.add_argument('--sni')
    p.add_argument('--url',default='https://www.cloudflare.com/cdn-cgi/trace')
    a=p.parse_args()
    if not re.fullmatch(r'[a-z0-9-]+-client\.json',a.profile):raise ValueError('Invalid profile filename')
    print(json.dumps(probe(Path('/etc/dkbox-xray')/a.profile,a.sni,a.url)))


if __name__=='__main__':main()
