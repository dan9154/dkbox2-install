"""Bounded real TCP/UDP probe, using an isolated loopback Xray client.

No OS routes, existing clients, or service state are changed. Only fixed public
probe destinations are used; a caller cannot supply a URL or shell command.
"""
import copy
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time


def receive(sock, size):
    result=b''
    while len(result)<size:
        part=sock.recv(size-len(result))
        if not part:raise ValueError('SOCKS connection closed')
        result+=part
    return result


def udp_dns(port):
    with socket.create_connection(('127.0.0.1',port),timeout=8) as tcp:
        tcp.settimeout(8);tcp.sendall(b'\x05\x01\x00')
        if receive(tcp,2)!=b'\x05\x00':raise ValueError('SOCKS authentication failed')
        tcp.sendall(b'\x05\x03\x00\x01'+b'\x00'*6)
        header=receive(tcp,4)
        if header!=b'\x05\x00\x00\x01':raise ValueError('SOCKS UDP refused')
        address=socket.inet_ntoa(receive(tcp,4));remote=struct.unpack('!H',receive(tcp,2))[0]
        if address=='0.0.0.0':address='127.0.0.1'
        token=os.urandom(2)
        query=token+struct.pack('!HHHHH',0x100,1,0,0,0)+b'\x07example\x03com\x00'+struct.pack('!HH',1,1)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            udp.settimeout(8)
            udp.sendto(b'\x00\x00\x00\x01'+socket.inet_aton('1.1.1.1')+struct.pack('!H',53)+query,(address,remote))
            data,_=udp.recvfrom(4096)
        if len(data)<23 or data[:4]!=b'\x00\x00\x00\x01':raise ValueError('Invalid UDP wrapper')
        answer=data[10:]
        if answer[:2]!=token or not answer[2]&0x80 or answer[3]&15 or struct.unpack('!H',answer[6:8])[0]<1:
            raise ValueError('Invalid DNS answer')
        return True


def probe(profile, expected_ipv4, core='/usr/local/lib/dkbox-xray/xray', assets='/var/lib/dkbox2/geo/current'):
    from connection_codec import full_config
    return probe_config(full_config(profile),expected_ipv4,core,assets)


def probe_config(original, expected_ipv4, core='/usr/local/lib/dkbox-xray/xray', assets='/var/lib/dkbox2/geo/current'):
    # A tunnel can reset the first TLS handshake just after both cores start.
    # Retry the complete probe once, with a new client and the same target.
    started=time.monotonic()
    try:
        return _probe_once(original, expected_ipv4, core, assets)
    except subprocess.CalledProcessError as error:
        if (error.returncode!=35 or not error.cmd or error.cmd[0]!='curl'
                or time.monotonic()-started>8):
            raise
    time.sleep(3)
    result=_probe_once(original, expected_ipv4, core, assets)
    return {**result, 'attempts':2, 'seconds':round(time.monotonic()-started,3)}


def _probe_once(original, expected_ipv4, core, assets):
    expected=str(ipaddress.IPv4Address(expected_ipv4))
    config=copy.deepcopy(original)
    from cascade_batch import trust_internal
    trust_internal(config['outbounds'][0])
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    config['inbounds']=[{'tag':'probe','listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'auth':'noauth','udp':True}}]
    config['routing']={'rules':[{'type':'field','inboundTag':['probe'],'outboundTag':'proxy'}]}
    config['log']={'loglevel':'none'}
    # Keep server-side policy. The client deliberately sends all probe traffic
    # through the selected profile rather than its per-app/local bypass rules.
    with tempfile.TemporaryDirectory(prefix='dkbox-chain-probe-') as name:
        path=Path(name)/'client.json';path.write_text(json.dumps(config));path.chmod(0o600)
        env=dict(os.environ,XRAY_LOCATION_ASSET=assets)
        subprocess.run([core,'run','-test','-c',str(path)],check=True,capture_output=True,timeout=20,env=env)
        process=subprocess.Popen([core,'run','-c',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env)
        started=time.time()
        try:
            for _ in range(100):
                if process.poll() is not None:raise RuntimeError('Probe core exited')
                try:
                    with socket.create_connection(('127.0.0.1',port),.2):break
                except OSError:time.sleep(.1)
            else:raise TimeoutError('Probe core not ready')
            args=['curl','-q','--noproxy','','--socks5-hostname','127.0.0.1:'+str(port),'--connect-timeout','8','--max-time','18','-fsS']
            response=subprocess.run(args+['https://api.ipify.org'],check=True,capture_output=True,timeout=22)
            address=str(ipaddress.IPv4Address(response.stdout.decode().strip()))
            if address!=expected:raise ValueError('Unexpected cascade exit IPv4')
            response=subprocess.run(args+['-o','/dev/null','-w','%{http_code}','https://example.com/'],check=True,capture_output=True,timeout=22)
            if response.stdout!=b'200':raise ValueError('HTTPS content probe failed')
            udp_dns(port)
            return {'tcp':True,'udp':True,'https':200,'exit_ipv4':address,'measured_at':time.time(),'seconds':round(time.time()-started,3),'source':'isolated Xray client on entry node'}
        finally:
            process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait()
