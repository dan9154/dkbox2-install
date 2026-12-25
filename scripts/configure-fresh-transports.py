#!/usr/bin/env python3
"""Create and locally check six owner transports only inside a fresh transaction."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
import install_safety as safety
from fresh_transports import build
from native_transaction import atomic
from node_config import load_node

ROOT=Path(__file__).resolve().parents[1]


def run(*args,**kwargs):return subprocess.run(args,check=True,capture_output=True,timeout=90,env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'),**kwargs)


SYSTEM_CA = Path('/etc/ssl/certs/ca-certificates.crt')
IDENTITY = 'https://api.ipify.org'
PRIVATE_NETS = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))


class ProbeError(RuntimeError):
    """Only fixed labels and numeric status codes may enter the install log."""


def expected_answers(node):
    if node.get('routing_region','ru' if node['node']=='ru' else 'foreign') == 'ru':
        return ['-o','/dev/null','-w','%{http_code}','https://yandex.ru/'], ('200','302')
    expected = ipaddress.IPv4Address(node['ipv4'])
    if any(expected in network for network in PRIVATE_NETS):
        # A local VM behind NAT has a different external IP. Establish it
        # independently once, never from the profile under test.
        try:
            result = run('curl','-q','-4','--noproxy','*','-fsS','--max-time','20',IDENTITY)
            expected = ipaddress.IPv4Address(result.stdout.decode('ascii').strip())
        except (ValueError, subprocess.SubprocessError, OSError):
            raise ProbeError('Cannot determine public IPv4 behind NAT') from None
        if not expected.is_global or expected.is_multicast:
            raise ProbeError('Invalid public IPv4 behind NAT')
    return [IDENTITY], (str(expected),)


def local_proxy(proxy):
    proxy['settings']['vnext'][0]['address']='127.0.0.1'
    stream = proxy['streamSettings']
    if stream.get('security') == 'tls' and SYSTEM_CA.is_file():
        stream['tlsSettings']['certificates']=[{'usage':'verify','certificateFile':str(SYSTEM_CA)}]
    return proxy


def check_response(port, target, expected):
    try:
        # Never let no_proxy or a user curlrc bypass the SOCKS client.
        result = run('curl','-q','-sS','--max-time','20','--noproxy','',
                     '--proxy','socks5h://127.0.0.1:'+str(port),*target)
    except subprocess.CalledProcessError as exc:
        raise ProbeError('curl exit '+str(exc.returncode)) from None
    if result.stdout.strip() not in [value.encode('ascii') for value in expected]:
        raise ProbeError('Unexpected HTTP status' if len(target)>1 else 'Unexpected exit IPv4')


def main():
    if os.geteuid()!=0 or ROOT!=Path('/opt/dkbox2') or safety.active() is None:raise ValueError('Fresh installation coordinator required; existing nodes are refused')
    os.umask(0o077);node=load_node(required=True);base=Path('/etc/dkbox-xray');server=base/'server.json';cover=Path('/etc/nginx/conf.d/dkbox-local-cover.conf');unit=Path('/etc/systemd/system/dkbox2-subscription.service')
    for port in (10081,10082,10083,10084,10085,10086):
        with socket.socket() as sock:sock.bind(('127.0.0.1',port))
    old=json.loads(server.read_text());pilot=json.loads((base/'pilot-client.json').read_text())
    pair=run('/usr/local/lib/dkbox-xray/xray','vlessenc').stdout.decode()
    encryption=re.findall(r'"encryption"\s*:\s*"([^"\n]+)"',pair)[0];decryption=re.findall(r'"decryption"\s*:\s*"([^"\n]+)"',pair)[0]
    config,nginx,clients=build(old,cover.read_text(),node,pilot,encryption,decryption)
    if any((base/name).exists() for name in clients):raise ValueError('Client files already exist')
    backup=Path('/root/dkbox2-fresh-transports-'+str(time.time_ns()));backup.mkdir(mode=0o700)
    for source,name in ((server,'server.json'),(cover,'cover.conf'),(unit,'subscription.service')):shutil.copy2(source,backup/name)
    rollback=backup/'rollback.py'
    rollback.write_text('import pathlib,shutil,subprocess\nb=pathlib.Path('+repr(str(backup))+')\n'
        'for source,target in '+repr([('server.json',str(server)),('cover.conf',str(cover)),('subscription.service',str(unit))])+':shutil.copy2(b/source,target)\n'
        'for name in '+repr([str(base/name) for name in clients])+':pathlib.Path(name).unlink(missing_ok=True)\n'
        'subprocess.run(["nginx","-t"],check=True)\nsubprocess.run(["systemctl","daemon-reload"],check=True)\nsubprocess.run(["systemctl","reload","nginx"],check=True)\nsubprocess.run(["systemctl","restart","dkbox-xray","dkbox2-subscription"],check=True)\n')
    trial=backup/'candidate.json';atomic(trial,json.dumps(config).encode());run('/usr/local/lib/dkbox-xray/xray','run','-test','-c',str(trial))
    timer=backup.name;run('systemd-run','--unit='+timer,'--on-active='+safety.rollback_window(timer),*safety.timer_command(timer,['/usr/bin/python3',str(rollback)]))
    step='service activation'
    try:
        atomic(cover,nginx.encode(),cover.stat());run('nginx','-t');atomic(server,json.dumps(config).encode(),server.stat())
        for name,value in clients.items():atomic(base/name,json.dumps(value).encode())
        text=unit.read_text();line='ExecStart=/usr/bin/python3 /opt/dkbox2/scripts/subscription.py'
        if text.count(line)!=1:raise ValueError('Unexpected fresh subscription unit')
        text=text.replace(line,''.join('LoadCredential='+name+':'+str(base/name)+'\n' for name in clients)+line)
        atomic(unit,text.encode(),unit.stat());run('systemctl','daemon-reload');run('systemctl','reload','nginx');run('systemctl','restart','dkbox-xray','dkbox2-subscription')
        run('systemctl','is-active','--quiet','dkbox-xray','dkbox2-subscription')
        # Real local client traffic; these are not external ISP/DPI tests.
        import subscription
        results=[]
        step='egress check'
        target,expected=expected_answers(node)
        for name,value in {'pilot-client.json':pilot,**clients}.items():
            step='RAW' if name=='pilot-client.json' else ('ML-KEM' if value.get('encryption') else value['transport'])
            proxy=local_proxy(subscription.full_config(value)['outbounds'][0])
            with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
            with tempfile.TemporaryDirectory(prefix='dkbox-fresh-probe-') as tmp:
                path=Path(tmp)/'client.json';atomic(path,json.dumps({'log':{'loglevel':'error'},'inbounds':[{'port':port,'listen':'127.0.0.1','protocol':'socks','settings':{'auth':'noauth'}}],'outbounds':[proxy]}).encode())
                process=subprocess.Popen(['/usr/local/lib/dkbox-xray/xray','run','-c',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:
                    for _ in range(50):
                        if process.poll() is not None:raise ProbeError('Probe client failed to start')
                        try:
                            with socket.create_connection(('127.0.0.1',port),.2):break
                        except OSError:time.sleep(.1)
                    check_response(port,target,expected)
                    results.append({'profile':name,'passed':True})
                finally:
                    process.terminate()
                    try:process.wait(5)
                    except subprocess.TimeoutExpired:process.kill();process.wait()
        atomic(backup/'local-checks.json',json.dumps(results).encode())
    except BaseException as exc:
        run('/usr/bin/python3',str(rollback))
        reason=str(exc) if isinstance(exc,ProbeError) else type(exc).__name__
        raise RuntimeError(f'Fresh transports failed at {step} ({reason}); previous stage restored, private output suppressed') from None
    print(json.dumps({'transports':6,'local_traffic_checks':6,'external_acceptance_required':True,'backup':str(backup)}))


if __name__=='__main__':main()
