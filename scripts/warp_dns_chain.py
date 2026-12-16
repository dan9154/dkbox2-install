"""Private TCP DNS for WARP only. One upstream at a time; no query logs."""
import copy
import ipaddress
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import threading
import time

PORT = 15354
ADDRESS = f'tcp+local://127.0.0.1:{PORT}'
UNIT = 'dkbox2-warp-dns.service'
POLICY = Path('/var/lib/dkbox2/warp-slots/dns-peers.json')
PUBLIC = [('1.1.1.1', 853, 'one.one.one.one'), ('8.8.8.8', 853, 'dns.google')]
LOCAL = ('127.0.0.1', 5354, None)


def peers():
    import dns_policy
    from node_config import load_node
    inventory = dns_policy.nodes()
    me = load_node(required=True)['node']
    result = []
    for key in dns_policy.ordered(inventory):
        row = inventory[key]
        if key == me:
            continue
        if not ipaddress.IPv4Address(row['ipv4']).is_global:
            raise ValueError('Нужен публичный адрес резервной ноды DNS')
        result.append((row['ipv4'], 853, row['host']))
    return result


def receive(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        sock.settimeout(remaining)
        part = sock.recv(size - len(data))
        if not part:
            raise OSError('Incomplete DNS response')
        data.extend(part)
    return bytes(data)


def message(sock, deadline):
    size = int.from_bytes(receive(sock, 2, deadline), 'big')
    if not 12 <= size <= 16384:
        raise ValueError('DNS frame size')
    return receive(sock, size, deadline)


def send(sock, data):
    sock.sendall(struct.pack('!H', len(data)) + data)


def question(data):
    if len(data) < 17 or data[4:6] != b'\x00\x01' or data[2] & 0x78:
        raise ValueError('DNS question')
    pos = 12
    while pos < len(data) and data[pos]:
        if data[pos] > 63:
            raise ValueError('Invalid question label')
        pos += 1 + data[pos]
    if pos > 266 or pos+5 > len(data) or data[pos+3:pos+5] != b'\x00\x01':
        raise ValueError('Invalid question')
    return data[12:pos+5]


class Resolver:
    def __init__(self, remotes):
        self.remotes = remotes
        self.tls = ssl.create_default_context()

    def exchange(self, target, request, timeout):
        ip, port, host = target
        deadline = time.monotonic() + timeout
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            if host:
                raw.settimeout(max(.01, deadline-time.monotonic()))
            with self.tls.wrap_socket(raw, server_hostname=host) if host else raw as s:
                send(s, request)
                return message(s, deadline)

    def resolve(self, request):
        q = question(request)
        if request[2] & 128:
            raise ValueError('Unexpected DNS reply')
        # Bound the total time spent on other nodes even for large fleets.
        remote_limit = time.monotonic() + 1.65
        for target in [LOCAL, *self.remotes, *PUBLIC]:
            timeout = .75
            if target != LOCAL and target not in PUBLIC:
                timeout = min(.55, remote_limit-time.monotonic())
                if timeout <= .05:
                    continue
            try:
                reply = self.exchange(target, request, timeout)
                if (reply[:2] != request[:2] or len(reply) < 12 or reply[2] & 0x82 != 128
                        or question(reply).lower() != q.lower()):
                    continue
                # Negative answers and policy refusals are final, never bypass them.
                if reply[3] & 15 != 2:
                    return reply
            except (OSError, ValueError):
                continue
        return request[:2] + bytes([128 | (request[2] & 1), 130]) + request[4:6] + bytes(6) + q


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            for _ in range(64):
                query = message(self.request, time.monotonic()+5)
                send(self.request, self.server.resolver.resolve(query))
        except (OSError, ValueError):
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


def candidate(config):
    result = copy.deepcopy(config)
    out = next(o for o in result['outbounds'] if o['tag']=='warp')
    if out['protocol'] not in ('wireguard','masque') or out.get('targetStrategy','AsIs') not in ('AsIs','ForceIPv4','ForceIPv6v4'):
        raise ValueError('Неизвестный тип выхода или режим разрешения имён')
    dns = result['dns']
    if dns.get('servers') not in (['1.1.1.1'], [ADDRESS], ['tcp+local://127.0.0.1:5354']) or set(dns)-{'servers','queryStrategy'}:
        raise ValueError('Индивидуальные настройки DNS оставлены без изменений')
    addresses=(out['settings'].get('address',[]) if out['protocol']=='wireguard'
               else out.get('streamSettings',{}).get('masqueSettings',{}).get('warp',{}).get('address',[]))
    dual=any(':' in a for a in addresses) and any('.' in a for a in addresses)
    dns.update(servers=[ADDRESS], queryStrategy='UseIP' if dual else 'UseIPv4')
    out['targetStrategy']='ForceIPv6v4' if dual else 'ForceIPv4'
    return result


def service():
    return f"""[Unit]
Description=DKBOX DNS for WARP
After=network.target
[Service]
DynamicUser=yes
LoadCredential=peers.json:{POLICY}
LoadCredential=resolver.py:/opt/dkbox2/scripts/warp_dns_chain.py
ExecStart=/usr/bin/python3 -I %d/resolver.py
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_UNIX
TasksMax=48
MemoryMax=96M
Restart=on-failure
RestartSec=2
[Install]
WantedBy=multi-user.target
"""


def ensure():
    from warp_transaction import atomic
    path = Path('/etc/systemd/system') / UNIT
    data = json.dumps(peers()).encode()
    if path.exists() and path.read_text() != service():
        raise ValueError('Обнаружена другая служба DNS WARP')
    POLICY.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    changed = not POLICY.exists() or POLICY.read_bytes()!=data
    def system(*args):
        subprocess.run(['systemctl',*args],check=True,capture_output=True,timeout=15)
    if not path.exists():
        with socket.socket() as test:
            test.bind(('127.0.0.1',PORT))
        atomic(path,service().encode())
        path.chmod(0o644)
        system('daemon-reload')
    if changed:
        atomic(POLICY,data)
    system('enable',UNIT)
    system('restart' if changed else 'start',UNIT)
    for _ in range(30):
        try:
            with socket.create_connection(('127.0.0.1',PORT),timeout=.2) as s:
                token=os.urandom(2)
                send(s,token+bytes.fromhex('01000001000000000000')+b'\x07example\x03com\x00\x00\x01\x00\x01')
                response=message(s,time.monotonic()+4)
                if response[:2]==token and not response[3]&15 and response[6:8]!=bytes(2):
                    return
                break
        except ConnectionRefusedError:
            time.sleep(.1)
    raise RuntimeError('DNS WARP не подтвердил разрешение имени')


FAMILIES = ('ipv6-only','ipv4-only')
PROVIDERS = {'fleet':'OxiDNS → другие ноды → Cloudflare → Google',
             'slots-cloudflare':'Cloudflare без резервов на отдельных выходах'}


def provider(c):
    try:
        if c['dns']['servers']==[ADDRESS] and c['outbounds'][0].get('targetStrategy') in ('ForceIPv4','ForceIPv6v4'):
            return 'fleet'
        if c['dns']['servers']==['1.1.1.1'] and c['outbounds'][0].get('targetStrategy','AsIs')=='AsIs':
            return 'slots-cloudflare'
    except (TypeError,KeyError,IndexError):
        pass
    return 'custom'


def inventory():
    import warp_slots as slots
    return {f:(slots.ROOT/f/'config.json').read_bytes() for f in FAMILIES
            if (slots.ROOT/f/'config.json').is_file()}


def states():
    return {f:provider(json.loads(raw)) for f,raw in inventory().items()}


def prepare(mode):
    import hashlib
    if mode not in PROVIDERS:
        raise ValueError('Неизвестный режим DNS')
    before=inventory()
    if not before:
        raise ValueError('Сначала установите отдельные выходы WARP')
    updates={}
    for f,raw in before.items():
        c=json.loads(raw)
        if provider(c)=='custom':
            raise ValueError('Обнаружена нестандартная настройка DNS')
        if provider(c)==mode and (mode!='fleet' or candidate(c)==c):
            continue
        new=candidate(c)
        if mode=='slots-cloudflare':
            new['dns'].update(servers=['1.1.1.1'],queryStrategy='UseIPv4')
            new['outbounds'][0].pop('targetStrategy',None)
        updates[f]=json.dumps(new).encode()
    report={'allowed':bool(updates),'reasons':[] if updates else ['Этот режим уже установлен.'],
            'scope':PROVIDERS[mode]+'. Выходы IPv4 и IPv6, включая использующий их AUTO. Общий выход и DNS устройств не меняются.',
            'interruption':'Будут по очереди перезапущены изменённые выходы WARP. Возможен обрыв их соединений.',
            'expected':hashlib.sha256(repr(list(before.items())).encode()).hexdigest(),
            'policy_revision':hashlib.sha256(json.dumps([mode,peers()]).encode()).hexdigest()}
    return report,before,updates


def verify(family):
    import warp_slots as slots
    for _ in range(3):
        time.sleep(.5)
        if not slots.probe(family):
            continue
        result=subprocess.run(['curl','--noproxy','','--max-time','6','--socks5-hostname',
            '127.0.0.1:'+str(slots.PORTS[family]),'-fsS','-o','/dev/null','https://example.com/'],
            capture_output=True,timeout=8)
        if result.returncode==0:
            return True
    return False


def restore(folder,receipt):
    import warp_slots as slots
    from warp_transaction import atomic,digest
    failures=[]
    for f in reversed(FAMILIES):
        if f not in receipt['touched']:
            continue
        try:
            src=slots.ROOT/f/'config.json'
            old=(folder/(f+'.before')).read_bytes()
            if digest(old)!=receipt['before'][f] or digest(src.read_bytes()) not in (digest(old),receipt['after'][f]):
                raise ValueError('Конфигурация изменилась вне операции')
            atomic(src,old)
            slots.run(['systemctl','restart',slots.unit(f)])
            if not verify(f):
                failures.append(f)
        except Exception:
            failures.append(f)
    receipt.update(rollback_verified=not failures,rolled_back=not failures,slots_pending=False,failed_restore=failures)
    atomic(folder/'result.json',json.dumps(receipt).encode())
    return receipt


def apply(mode,expected,revision):
    import uuid,warp_slots as slots,warp_management
    from warp_transaction import atomic,digest
    with slots.locked():
        recover()
        report,before,updates=prepare(mode)
        if not report['allowed'] or report['expected']!=expected or report['policy_revision']!=revision:
            raise ValueError('Повторите предпросмотр DNS выходов')
        if mode=='fleet':
            ensure()
        folder=warp_management.ROOT/'operations'/uuid.uuid4().hex
        folder.mkdir(parents=True,mode=0o700)
        for f,new in updates.items():
            atomic(folder/(f+'.before'),before[f])
            path=folder/(f+'.candidate.json')
            atomic(path,new)
            slots.run([slots.XRAY,'run','-test','-c',str(path)])
            slots.run(['systemctl','is-active','--quiet',slots.unit(f)])
        receipt=dict(kind='slot-dns',operation=folder.name,applied=False,slots_pending=True,touched=[],
            before={f:digest(before[f]) for f in updates},after={f:digest(v) for f,v in updates.items()})
        result=folder/'result.json'
        marker=slots.ROOT/'pending-dns'
        atomic(result,json.dumps(receipt).encode())
        atomic(marker,folder.name.encode())
        try:
            for f,new in updates.items():
                path=slots.ROOT/f/'config.json'
                if path.read_bytes()!=before[f]:
                    raise ValueError('Настройки изменились')
                receipt['touched'].append(f)
                atomic(result,json.dumps(receipt).encode())
                atomic(path,new)
                slots.run(['systemctl','restart',slots.unit(f)])
                if not verify(f):
                    raise RuntimeError('Выход WARP не прошёл проверку')
            receipt.update(applied=True,slots_pending=False)
            atomic(result,json.dumps(receipt).encode())
        except BaseException:
            receipt['applied']=False
            return restore(folder,receipt)
        marker.unlink(missing_ok=True)
        return receipt


def recover():
    import re,warp_slots as slots,warp_management
    marker=slots.ROOT/'pending-dns'
    if not marker.exists():
        return
    name=marker.read_text()
    if not re.fullmatch('[a-f0-9]{32}',name):
        raise ValueError('Некорректный журнал DNS')
    folder=warp_management.ROOT/'operations'/name
    receipt=json.loads((folder/'result.json').read_bytes())
    if receipt.get('kind')!='slot-dns':
        raise ValueError('Операция другого типа')
    if receipt.get('slots_pending'):
        restore(folder,receipt)
    if not receipt.get('applied') and not receipt.get('rollback_verified'):
        raise RuntimeError('Требуется проверка отката DNS выходов')
    marker.unlink(missing_ok=True)


def sync():
    if POLICY.exists() and json.loads(POLICY.read_bytes())!=[list(x) for x in peers()]:
        ensure()


if __name__ == '__main__':
    inventory = json.loads((Path(os.environ['CREDENTIALS_DIRECTORY'])/'peers.json').read_bytes())
    with Server(('127.0.0.1',PORT), Handler) as server:
        server.resolver=Resolver([tuple(x) for x in inventory])
        server.serve_forever()
