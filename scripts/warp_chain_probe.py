"""Bounded real probes of a candidate owner-only WARP chain.

Ephemeral loopback client, no OS route changes or service restarts. Authenticated
YouTube comments on a phone are outside this unauthenticated API check.
"""
import copy,json,os,socket,subprocess,tempfile,time
from pathlib import Path
from chain_probe import udp_dns
from warp_health import youtube_api


def probe_config(original,expected_exit,exit_warp,core='/usr/local/lib/dkbox-xray/xray',assets='/var/lib/dkbox2/geo/current',*,link_only=False,diagnostic=False):
    options=dict(link_only=link_only,diagnostic=diagnostic)
    start=time.monotonic()
    try:
        return _probe_once(original,expected_exit,exit_warp,core,assets,**options)
    except subprocess.CalledProcessError as error:
        if (link_only or diagnostic or error.returncode!=35 or not error.cmd
                or error.cmd[0]!='curl' or time.monotonic()-start>8):
            raise
    time.sleep(3)
    result=_probe_once(original,expected_exit,exit_warp,core,assets,**options)
    return dict(result,attempts=2)


def _probe_once(original,expected_exit,exit_warp,core,assets,*,link_only,diagnostic):
    config=copy.deepcopy(original)
    if config.get('outbounds'):
        from cascade_batch import trust_internal
        trust_internal(config['outbounds'][0])
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    config['inbounds']=[{'tag':'probe','listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'auth':'noauth','udp':True}}]
    config['routing']={'rules':[{'type':'field','inboundTag':['probe'],'outboundTag':'proxy'}]}
    config['log']={'loglevel':'none'}
    with tempfile.TemporaryDirectory(prefix='dkbox-warp-chain-probe-') as name:
        path=Path(name)/'client.json';path.write_text(json.dumps(config));path.chmod(0o600)
        env=dict(os.environ,XRAY_LOCATION_ASSET=assets)
        subprocess.run([core,'run','-test','-c',str(path)],check=True,capture_output=True,timeout=20,env=env)
        proc=subprocess.Popen([core,'run','-c',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env)
        try:
            for _ in range(100):
                if proc.poll() is not None:raise RuntimeError('Probe core exited')
                try:
                    with socket.create_connection(('127.0.0.1',port),.2):break
                except OSError:time.sleep(.1)
            else:raise TimeoutError('Probe core not ready')
            args=['curl','-q','--noproxy','','--socks5-hostname','127.0.0.1:'+str(port),'--connect-timeout','8','--max-time','20','-fsS']
            if diagnostic:
                import ipaddress
                result={'checked_at':time.time()}
                try:
                    p=subprocess.run(args+['https://api.ipify.org'],check=True,capture_output=True,timeout=24)
                    result['exit_ip']=str(ipaddress.ip_address(p.stdout.decode().strip()))
                except (OSError,ValueError,subprocess.SubprocessError):pass
                try:
                    p=subprocess.run(args+['-o','/dev/null','-w','%{http_code} %{time_appconnect}','https://www.youtube.com/generate_204'],capture_output=True,timeout=24,text=True)
                    if not p.returncode:
                        code,elapsed=p.stdout.split()
                        result.update(youtube_http=int(code),tls_ms=round(float(elapsed)*1000))
                except (OSError,ValueError,subprocess.SubprocessError):pass
                try:result['udp']=udp_dns(port)
                except (OSError,ValueError,RuntimeError):result['udp']=False
                result['youtube_api']=youtube_api(port,ephemeral=True).get('http_code')
                return result
            if link_only:
                p=subprocess.run(args+['-o','/dev/null','-w','%{http_code}','https://www.youtube.com/generate_204'],check=True,capture_output=True,timeout=24)
                if p.stdout!=b'204':raise ValueError('YouTube HTTPS не подтверждён')
                address=subprocess.run(args+['https://api.ipify.org'],check=True,capture_output=True,timeout=24)
                __import__('ipaddress').ip_address(address.stdout.decode().strip())
                return {'https':204,'udp':udp_dns(port)}
            def fetch(url):return subprocess.run(args+[url],check=True,capture_output=True,timeout=24).stdout.decode()
            trace=dict(line.split('=',1) for line in fetch('https://www.cloudflare.com/cdn-cgi/trace').splitlines() if '=' in line)
            address=fetch('https://api.ipify.org').strip()
            if exit_warp:
                if trace.get('warp') not in ('on','plus'):raise ValueError('Expected WARP exit')
            elif address!=expected_exit or trace.get('warp')!='off':raise ValueError('Expected direct node exit')
            result={'exit_warp':exit_warp,'exit_verified':True,'tcp':True,'udp':udp_dns(port),'checks':[],'measured_at':time.time()}
            for url,expected in [('https://example.com/',200),('https://www.youtube.com/generate_204',204),('https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg',200)]:
                p=subprocess.run(args+['-o','/dev/null','-w','%{http_code}',url],check=True,capture_output=True,timeout=24)
                if p.stdout.decode()!=str(expected):raise ValueError('Content HTTP check failed')
                result['checks'].append({'url':url,'http':expected})
            result['youtube_api']=youtube_api(port,ephemeral=True)
            if not result['youtube_api']['ok']:raise ValueError('YouTube API rejected/unavailable')
            return result
        finally:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
