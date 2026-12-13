#!/usr/bin/env python3
"""Install a separate userspace WARP egress, never host routes or VPN rules.

Requires a local, node-specific wgcf registration. Existing configurations and
keys are never replaced. Default AUTO starts with IPv4; IPv6 is only a reserve.
"""
import argparse,configparser,json,os,socket,subprocess,time
from pathlib import Path
import warp_settings
from warp_transaction import atomic,healthy
ROOT=Path('/var/lib/dkbox-warp-tests')
UNIT=Path('/etc/systemd/system/dkbox-warp-egress.service')

def build(profile,endpoint):
 cp=configparser.ConfigParser();cp.read(profile)
 return {'log':{'loglevel':'warning','access':'none'},
 'dns':{'servers':['1.1.1.1'],'queryStrategy':'UseIPv4'},
 'inbounds':[{'tag':'warp-egress','listen':'127.0.0.1','port':19492,'protocol':'socks','settings':{'auth':'noauth','udp':True}}],
 'outbounds':[{'tag':'warp','protocol':'wireguard','settings':{
 'secretKey':cp['Interface']['PrivateKey'],'address':[a.strip() for a in cp['Interface']['Address'].split(',')],
 'noKernelTun':True,'mtu':1280,'reserved':[0,0,0],'remoteDNS':['1.1.1.1'],
 'peers':[{'publicKey':cp['Peer']['PublicKey'],'endpoint':endpoint,'allowedIPs':['0.0.0.0/0']+(['::/0'] if any(':' in a for a in cp['Interface']['Address'].split(',')) else [])}]}},
 {'tag':'block','protocol':'blackhole'}],
 'routing':{'rules':[{'type':'field','inboundTag':['warp-egress'],'outboundTag':'warp'}]}}

def run(args):return subprocess.run(args,capture_output=True,check=True,timeout=40)

def wait_ready(probe=healthy,clock=time.monotonic,sleep=time.sleep):
 # A newly registered tunnel may reject early sockets while starting. Keep
 # the same process alive for a bounded warm-up instead of resetting it.
 deadline=clock()+30
 while True:
  if probe():return True
  if clock()>=deadline:return False
  sleep(2)

def main():
 p=argparse.ArgumentParser();p.add_argument('--mode',choices=['ipv4-only','ipv6-only','auto'],default='auto');p.add_argument('--apply',action='store_true');a=p.parse_args()
 if not a.apply:print(json.dumps({'service':str(UNIT),'mode':a.mode,'listener':'127.0.0.1:19492','host_routes_changed':False,'vpn_assignments_changed':False}));return
 if os.geteuid()!=0:raise PermissionError('root required')
 profile=Path('/var/lib/dkbox-warp-lab/wgcf-profile.conf')
 if UNIT.exists() or (ROOT/'warp-egress.json').exists():raise ValueError('WARP уже установлен; используйте управление, не переустановку')
 if not profile.exists():raise ValueError('Сначала нужна отдельная регистрация WARP этой ноды')
 slice_path=Path('/etc/systemd/system/dkbox-warp-test.slice')
 if slice_path.exists():raise ValueError('Existing slice needs review')
 with socket.socket() as sock:sock.bind(('127.0.0.1',19492))
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:sock.bind(('127.0.0.1',19492))
 settings=warp_settings.validate({'outer_mode':a.mode})
 v6=subprocess.run(['ip','-6','route','get','2606:4700:d0::a29f:c001'],capture_output=True).returncode==0
 choices=warp_settings.endpoints(settings,v6)
 if not choices:raise ValueError('На ноде нет маршрута IPv6')
 ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
 cfg=build(profile,choices[0]);atomic(ROOT/'warp-egress.json',json.dumps(cfg).encode());atomic(ROOT/'warp-settings.json',json.dumps(settings).encode())
 run(['/usr/local/lib/dkbox-xray/xray','run','-test','-c',str(ROOT/'warp-egress.json')])
 unit='''[Unit]
Description=DKBOX separate WARP egress
After=network-online.target
[Service]
User=dkbox-warp-lab
LoadCredential=config.json:/var/lib/dkbox-warp-tests/warp-egress.json
ExecStart=/usr/local/lib/dkbox-xray/xray run -config %d/config.json
Environment=XRAY_LOCATION_ASSET=/var/lib/dkbox2/geo/current
Slice=dkbox-warp-test.slice
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=128M
TasksMax=64
Restart=on-failure
RestartSec=3
TimeoutStopSec=5
[Install]
WantedBy=multi-user.target
'''
 UNIT.write_text(unit);slice_path.write_text('[Slice]\nCPUQuota=40%\nCPUWeight=10\nMemoryMax=320M\n')
 try:
  run(['systemctl','daemon-reload'])
  selected=None
  for endpoint in choices:
   cfg['outbounds'][0]['settings']['peers'][0]['endpoint']=endpoint
   atomic(ROOT/'warp-egress.json',json.dumps(cfg).encode())
   run(['systemctl','restart','dkbox-warp-egress.service'])
   if wait_ready():selected=endpoint;break
  if selected is None:raise RuntimeError('WARP не прошёл проверку; новые службы остановлены, ключи сохранены')
  run(['systemctl','enable','dkbox-warp-egress.service'])
  run(['python3',str(Path(__file__).with_name('install-warp-test-recovery.py'))])
 except BaseException:
  subprocess.run(['systemctl','disable','--now','dkbox-warp-egress.service'],capture_output=True)
  raise
 print(json.dumps({'installed':True,'mode':a.mode,'endpoint':selected,'warp_verified':True,'routes_changed':False,'users_changed':False}))

if __name__=='__main__':main()
