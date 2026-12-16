"""Loopback-only inter-hop TLS connect retry. No TLS termination or data replay."""
import asyncio as aio
import ipaddress
import json
import time
from pathlib import Path

HOST='127.0.0.1'
PORT=19682
ACL=Path('/etc/dkbox2-warp-links.json')
LIMIT=128


async def upstream(port, request, hello):
    reader,writer=await aio.open_connection(HOST,port)
    try:
        writer.write(b'\x05\x01\x00')
        if await reader.readexactly(2)!=b'\x05\x00':raise ValueError()
        writer.write(request)
        resp=await reader.readexactly(4)
        if resp[:3]!=b'\x05\x00\x00' or resp[3] not in (1,4):raise ValueError()
        await reader.readexactly(6 if resp[3]==1 else 18)
        writer.write(hello)
        await writer.drain()
        header=await reader.readexactly(5)
        if header[:2]!=b'\x16\x03' or not 1<=int.from_bytes(header[3:],'big')<=18432:raise ValueError()
        first=await reader.readexactly(int.from_bytes(header[3:],'big'))
        if first[0]!=2:raise ValueError()
        return reader,writer,header+first,port
    except BaseException:
        writer.close()
        raise


async def accept(reader):
    ver,n=await reader.readexactly(2)
    if ver!=5 or 0 not in await reader.readexactly(n):raise ValueError()
    return True


async def target(reader,allowed):
    request=await reader.readexactly(4)
    if request[:3]!=b'\x05\x01\x00' or request[3] not in (1,4):raise ValueError()
    addr=await reader.readexactly(4 if request[3]==1 else 16)
    port=await reader.readexactly(2)
    ip=ipaddress.ip_address(addr)
    if not ip.is_global or ip.is_multicast or port!=b'\x01\xbb' or str(ip) not in allowed:raise ValueError()
    return request+addr+port


async def client_hello(reader):
    head=await reader.readexactly(5)
    size=int.from_bytes(head[3:],'big')
    if head[:2]!=b'\x16\x03' or not 40<=size<=16384:raise ValueError()
    body=await reader.readexactly(size)
    if body[0]!=1 or int.from_bytes(body[1:4],'big')!=size-4:raise ValueError()
    return head+body


async def pump(reader,writer):
    while True:
        data=await reader.read(65536)
        if not data:
            if writer.can_write_eof():writer.write_eof()
            return
        writer.write(data)
        await writer.drain()


async def connect(request,hello,ports):
    end=time.monotonic()+7
    for port in ports:
        remaining=end-time.monotonic()
        if remaining<=0:break
        try:
            return await aio.wait_for(upstream(port,request,hello),min(1.8,remaining))
        except (OSError,ValueError,aio.IncompleteReadError,aio.TimeoutError):
            continue
    raise ConnectionError()


class Bridge:
    def __init__(self,allowed,ports=(19640,19660,19640,19660,19640,19660,19640,19660,19640,19660)):
        self.allowed=allowed
        self.ports=ports
        self.busy=0
        self.counts={19640:0,19660:0,0:0}

    async def serve(self,r,w):
        if self.busy>=LIMIT:
            w.close()
            return
        self.busy+=1
        peer=None
        jobs=[]
        try:
            await aio.wait_for(accept(r),3)
            w.write(b'\x05\x00')
            request=await aio.wait_for(target(r,self.allowed()),3)
            w.write(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
            hello=await aio.wait_for(client_hello(r),4)
            try:back,peer,first,used=await connect(request,hello,self.ports)
            except ConnectionError:
                self.counts[0]+=1
                raise
            self.counts[used]+=1
            # Once the server responds, never switch or resend any bytes.
            w.write(first)
            jobs=[aio.create_task(pump(r,peer)),aio.create_task(pump(back,w))]
            await aio.gather(*jobs)
        except (OSError,ValueError,aio.IncompleteReadError,aio.TimeoutError):
            pass
        finally:
            for job in jobs:job.cancel()
            if peer:peer.close()
            w.close()
            self.busy-=1


UNIT=Path('/etc/systemd/system/dkbox2-warp-links.service')
RUNTIME=Path('/opt/dkbox2/scripts/warp_link_bridge.py')
SERVER=Path('/etc/dkbox-xray/server.json')
LEGACY=tuple(Path('/var/lib/dkbox2')/name/'config.json' for name in
             ('warp-interhop-tests','warp-interhop-youtube'))
SERVICE='''[Unit]
Description=DKBOX inter-node WARP TLS retry
After=network.target dkbox2-warp-slot-ipv4-only.service dkbox2-warp-slot-ipv6-only.service
Before=dkbox-xray.service
[Service]
DynamicUser=yes
ExecStart=/usr/bin/python3 -IB /opt/dkbox2/scripts/warp_link_bridge.py
Restart=always
RestartSec=1
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET
IPAddressDeny=any
IPAddressAllow=localhost
CapabilityBoundingSet=
MemoryMax=128M
[Install]
WantedBy=multi-user.target
'''


def addresses(config, legacy=False):
    result=set()
    for out in config.get('outbounds',[]):
        tag=out.get('tag','')
        if legacy:
            if tag not in ('interhop-warp','interhop-direct','interhop-youtube'):continue
        elif not tag.startswith(('managed-chain-','managed-relay-')):continue
        if out.get('protocol')!='vless':continue
        for dest in out.get('settings',{}).get('vnext',[]):
            if dest.get('port')!=443:continue
            try:ip=ipaddress.ip_address(dest['address'])
            except (ValueError,KeyError):continue
            if ip.is_global and not ip.is_multicast:result.add(str(ip))
    return result


def sync():
    """Only registered relay endpoints from the current local server files."""
    import fcntl,os
    from types import SimpleNamespace
    from native_transaction import atomic
    if not UNIT.is_file():return
    if UNIT.is_symlink() or UNIT.read_text()!=SERVICE or ACL.is_symlink():
        raise ValueError('Проверьте службу межнодового резерва')
    with UNIT.open('rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        allowed=addresses(json.loads(SERVER.read_bytes())) if SERVER.exists() else set()
        for path in LEGACY:
            if path.exists():allowed.update(addresses(json.loads(path.read_bytes()),True))
        data={'allowed':sorted(allowed)}
        if not ACL.exists() or json.loads(ACL.read_bytes())!=data:
            atomic(ACL,json.dumps(data).encode(),SimpleNamespace(st_mode=0o644,st_uid=os.geteuid(),st_gid=os.getegid()))
        return len(allowed)


def install():
    """Idempotent. Never restart an active service or adopt an unrelated unit."""
    import socket
    from native_transaction import atomic,run
    if UNIT.is_symlink() or ACL.is_symlink():raise ValueError('Небезопасный путь службы WARP')
    fresh=not UNIT.exists()
    if fresh and ACL.exists():raise ValueError('Неизвестный список адресов WARP')
    if not fresh and UNIT.read_text()!=SERVICE:raise ValueError('Служба WARP изменена вне управления')
    if not RUNTIME.is_file():raise ValueError('Отсутствует модуль резерва')
    if fresh:
        with socket.socket() as sock:sock.bind((HOST,PORT))
        atomic(UNIT,SERVICE.encode())
        UNIT.chmod(0o644)
    try:
        count=sync()
        run(['systemctl','daemon-reload'])
        run(['systemctl','enable','--now',UNIT.name])
        for attempt in range(30):
            try:
                with socket.create_connection((HOST,PORT),timeout=.3) as sock:
                    sock.sendall(bytes([5,1,0]))
                    if sock.recv(2,socket.MSG_WAITALL)==bytes([5,0]):break
            except OSError:pass
            time.sleep(.1)
        else:raise ValueError('Межнодовый WARP не ответил')
        run(['systemctl','is-active','--quiet',UNIT.name])
        return {'state':'installed' if fresh else 'preserved','targets':count}
    except BaseException:
        if fresh:
            run(['systemctl','disable','--now',UNIT.name])
            UNIT.unlink()
            if ACL.exists():ACL.unlink()
            run(['systemctl','daemon-reload'])
        raise


async def main():
    bridge=Bridge(lambda:json.loads(ACL.read_bytes())['allowed'])
    async with await aio.start_server(bridge.serve,HOST,PORT):
        while True:
            await aio.sleep(15)
            if any(bridge.counts.values()):
                print('TLS IPv4=%d IPv6=%d failed=%d'%(bridge.counts[19640],bridge.counts[19660],bridge.counts[0]),flush=True)
                bridge.counts=dict.fromkeys(bridge.counts,0)


if __name__=='__main__':aio.run(main())
