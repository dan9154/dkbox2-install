"""Pinned MASQUE/H2 fallback for an independent IPv6 WARP slot.

No host routes, client assignments or existing WireGuard registrations change.
The device credential is separate from all WireGuard keys.
"""
import base64
import datetime
import ipaddress
import json
from pathlib import Path
import subprocess
from native_transaction import atomic

API='https://api.cloudflareclient.com/v0a5641/reg'
SNI='www.cloudflare.com'
PORTS=(443,8443,4500)


def api(method,body,device=None):
    url=API
    lines=['header = "Content-Type: application/json"',
           'header = "User-Agent: 1.1.1.1/6.38.9-5641 (Android 16.0.0)"',
           'header = "CF-Client-Version: a-6.38.9-5641"']
    if device:
        import uuid
        ident=str(uuid.UUID(device['id']))
        url+='/'+ident
        lines.append('header = '+json.dumps('Authorization: Bearer '+device['token']))
    lines+=['url = '+json.dumps(url),'request = '+json.dumps(method),'data = '+json.dumps(json.dumps(body))]
    result=subprocess.run(['curl','-4','--fail','--silent','--show-error','--connect-timeout','5','--max-time','20','--config','-'],
                          input='\n'.join(lines)+'\n',text=True,capture_output=True,timeout=25)
    if result.returncode:raise RuntimeError('API MASQUE не ответил; ключи сохранены, рабочий WARP не изменён')
    try:return json.loads(result.stdout)
    except ValueError:raise RuntimeError('Некорректный ответ API MASQUE') from None


def register(folder):
    folder=Path(folder)
    if folder.is_symlink():raise ValueError('Каталог MASQUE не должен быть ссылкой')
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    key=folder/'private.pem';record=folder/'registration.json';pending=folder/'registration.pending'
    if key.is_symlink() or record.is_symlink():raise ValueError('Файл MASQUE не должен быть ссылкой')
    if record.exists() and not key.exists():raise ValueError('Регистрация существует, но ключ отсутствует; замена запрещена')
    if not key.exists():
        result=subprocess.run(['openssl','ecparam','-name','prime256v1','-genkey','-noout'],capture_output=True,check=True,timeout=10)
        atomic(key,result.stdout)
    if not record.exists():
        if pending.exists():raise ValueError('Предыдущая регистрация MASQUE не подтверждена; автоматический повтор запрещён')
        pub=subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-outform','DER'],capture_output=True,check=True,timeout=10).stdout
        atomic(pending,b'API registration started; preserve private.pem\n')
        result=api('POST',{'key':base64.b64encode(pub).decode(),'key_type':'secp256r1','tunnel_type':'masque',
                          'install_id':'','fcm_token':'','tos':datetime.datetime.now(datetime.timezone.utc).isoformat(),
                          'type':'Android','model':'PC','os_version':'16.0.0','locale':'en_US','warp_enabled':True})
        if not result.get('token') or not result.get('id'):raise ValueError('Регистрация MASQUE не подтверждена')
        atomic(record,json.dumps(result).encode())
    device=json.loads(record.read_bytes())
    if not device.get('warp_enabled'):
        device.update(api('PATCH',{'warp_enabled':True},device));atomic(record,json.dumps(device).encode())
    if not device.get('warp_enabled'):raise ValueError('Cloudflare не включил MASQUE для этой регистрации')
    return folder


def config(folder,listen_port,port=443):
    if port not in PORTS or listen_port!=19660:raise ValueError('MASQUE предназначен для выделенного IPv6-выхода')
    folder=Path(folder);device=json.loads((folder/'registration.json').read_bytes())
    if not device.get('warp_enabled'):raise ValueError('Регистрация MASQUE не активирована')
    peer=device['config']['peers'][0];public=peer['public_key']
    if public.startswith('-----BEGIN PUBLIC KEY-----'):
        encoded=''.join(public.splitlines()[1:-1])
    else:encoded=public
    if len(base64.b64decode(encoded,validate=True))<60:raise ValueError('Отсутствует серверный ключ MASQUE')
    host=peer['endpoint']['v6'].split(']')[0].lstrip('[')
    if ipaddress.ip_address(host) not in ipaddress.ip_network('2606:4700:103::/48'):raise ValueError('Неожиданный IPv6-адрес MASQUE')
    addresses=device['config']['interface']['addresses']
    ipv4=ipaddress.IPv4Address(addresses['v4']);ipv6=ipaddress.IPv6Address(addresses['v6'])
    return {'log':{'loglevel':'warning','access':'none'},
            'dns':{'servers':['1.1.1.1'],'queryStrategy':'UseIPv4'},
            'inbounds':[{'tag':'slot','listen':'127.0.0.1','port':listen_port,'protocol':'socks','settings':{'auth':'noauth','udp':True}}],
            'outbounds':[{'tag':'warp','protocol':'masque','settings':{'address':str(host),'port':port},
                'streamSettings':{'network':'masque','security':'tls','tlsSettings':{'serverName':SNI,'alpn':['h2']},
                    'masqueSettings':{'warp':{'privateKey':(folder/'private.pem').read_text(),'publicKey':public,
                                             'address':[str(ipv4)+'/32',str(ipv6)+'/128']}}}}],
            'routing':{'rules':[{'type':'field','inboundTag':['slot'],'outboundTag':'warp'}]}}
