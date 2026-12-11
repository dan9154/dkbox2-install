"""Local OS resolver policy with a two-file, locked and timed transaction.

No VPN, subscriber or upstream changes. Own mode talks to OxiDNS on loopback;
its upstream policy supplies encrypted DNS. Public mode explicitly uses port 53.
"""
import copy
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import uuid
import native_transaction as tx

BASE=Path('/var/lib/dkbox2/system-dns')
RESOLV=Path('/etc/resolv.conf')
CONFIG=Path('/etc/dkbox2-dns/config.json')
FILE_OWNER=(0,0)
NSS=Path('/etc/nsswitch.conf')


def addresses(values):
    if not isinstance(values,list) or len(values)!=2:raise ValueError('Choose two distinct DNS IP addresses')
    result=[]
    for value in values:
        if not isinstance(value,str):raise ValueError('DNS addresses must be strings')
        ip=ipaddress.ip_address(value)
        if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local:raise ValueError('Invalid public DNS address')
        result.append(str(ip))
    if len(set(result))!=2:raise ValueError('DNS addresses must differ')
    return result


def candidate(original,mode,servers):
    servers=addresses(servers)
    if mode not in ('own','public'):raise ValueError('Choose own or public mode')
    result=copy.deepcopy(original)
    if mode=='own':
        if result is None:raise ValueError('Install OxiDNS before choosing own mode')
        plugins=result.get('plugins',[])
        if not any(p.get('tag')=='main' for p in plugins):raise ValueError('Missing OxiDNS main entry')
        for typ in ('udp_server','tcp_server'):
            matches=[p for p in plugins if p.get('type')==typ and p.get('args',{}).get('listen')=='127.0.0.1:53']
            if matches:
                if len(matches)!=1 or matches[0]['args'].get('entry')!='main':raise ValueError('Conflicting loopback DNS listener')
            else:
                tag='system_'+typ
                if any(p.get('tag')==tag for p in plugins):raise ValueError('Conflicting system DNS tag')
                plugins.append({'tag':tag,'type':typ,'args':{'listen':'127.0.0.1:53','entry':'main'}})
    text='# Managed by DKBOX 2.0; '+('OxiDNS first; emergency port-53 reserves' if mode=='own' else 'public port-53 resolvers')+'\n'
    text+=''.join('nameserver '+ip+'\n' for ip in (['127.0.0.1'] if mode=='own' else [])+servers)
    return result,(text+'options timeout:6 attempts:1\n').encode()


def snapshot():
    st=RESOLV.lstat()
    if not RESOLV.is_file():raise ValueError('resolv.conf must be a regular file or a link to one')
    return {'link':os.readlink(RESOLV) if RESOLV.is_symlink() else None,
            'text':RESOLV.read_text(), 'mode':st.st_mode & 0o777,'uid':st.st_uid,'gid':st.st_gid}


def fingerprint():
    return tx.digest(json.dumps(snapshot(),sort_keys=True).encode()+b'\0'+(CONFIG.read_bytes() if CONFIG.exists() else b'')+b'\0'+NSS.read_bytes())


def restore_resolv(saved):
    if saved['link'] is None:
        tx.atomic(RESOLV,saved['text'].encode());RESOLV.chmod(saved['mode']);os.chown(RESOLV,saved['uid'],saved['gid'])
    else:
        target=Path(saved['link'])
        if not target.is_absolute():target=RESOLV.parent/target
        # Never overwrite a resolver managed by resolved/NetworkManager/DHCP.
        if target.read_text()!=saved['text']:raise RuntimeError('Original resolver link target changed; manual reconciliation required')
        temporary=RESOLV.parent/('.dkbox-resolv-'+uuid.uuid4().hex)
        try:
            temporary.symlink_to(saved['link']);os.lchown(temporary,saved['uid'],saved['gid']);os.replace(temporary,RESOLV)
        finally:
            if temporary.is_symlink():temporary.unlink()


def probe_local():
    query=bytes.fromhex('abcd01000001000000000000076578616d706c6503636f6d0000010001')
    def valid(answer):
        if len(answer)<12 or answer[:2]!=query[:2] or not answer[2]&128 or answer[3]&15 or answer[6:8]==b'\0\0':raise RuntimeError('Invalid loopback DNS response')
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(12);sock.connect(('127.0.0.1',53));sock.send(query);valid(sock.recv(4096))
    with socket.create_connection(('127.0.0.1',53),timeout=12) as sock:
        sock.sendall(struct.pack('!H',len(query))+query)
        def read(n):
            data=b''
            while len(data)<n:
                part=sock.recv(n-len(data))
                if not part:raise RuntimeError('Short DNS response')
                data+=part
            return data
        valid(read(struct.unpack('!H',read(2))[0]))


def probe_system():
    for name in ('example.com','example.net'):
        # nss-resolve may bypass resolv.conf over D-Bus. Test the file-backed
        # libc resolver explicitly, then the actual system NSS chain as well.
        for args in (['getent','-s','dns','ahostsv4',name],['getent','ahostsv4',name]):
            answer=tx.run(args).stdout
            if not answer.strip():raise RuntimeError('System resolver returned no addresses')


def save(folder,state):tx.atomic(folder/'state.json',json.dumps(state).encode())


def folder_for(identifier):
    if not isinstance(identifier,str) or len(identifier)!=32 or any(c not in 'abcdef0123456789' for c in identifier):raise ValueError('Invalid transaction ID')
    return BASE/identifier


def _rollback(identifier):
    folder=folder_for(identifier);state=json.loads((folder/'state.json').read_text())
    if state['state'] in ('committed','rolled_back'):return state
    current=CONFIG.read_bytes() if CONFIG.exists() else None
    old=(folder/'before.json').read_bytes() if state['has_config'] else None
    if (tx.digest(current) if current is not None else None) not in (state['config_before'],state['config_after']):raise RuntimeError('OxiDNS changed outside transaction; refusing stale rollback')
    before=json.loads((folder/'resolv-before.json').read_text());now=snapshot()
    after={**before,'link':None,'text':(folder/'resolv-after').read_text(),'mode':0o644,'uid':FILE_OWNER[0],'gid':FILE_OWNER[1]}
    if now not in (before,after):raise RuntimeError('System resolver changed outside transaction; refusing stale rollback')
    if current!=old:
        tx.atomic(CONFIG,old,CONFIG.stat());tx.validate('dns',CONFIG);tx.activate('dns')
    restore_resolv(before)
    if snapshot()!=before or (CONFIG.read_bytes() if CONFIG.exists() else None)!=old:raise RuntimeError('DNS restoration verification failed')
    state['state']='rolled_back';save(folder,state);return state


def rollback(identifier):
    import fcntl
    with (tx.BASE/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX);return _rollback(identifier)


def apply(mode,servers,expected):
    import fcntl
    tx.BASE.mkdir(parents=True,exist_ok=True,mode=0o700);BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (tx.BASE/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        from native_core_update import ensure_idle
        ensure_idle()
        for record in BASE.glob('*/state.json'):
            if json.loads(record.read_text())['state']=='prepared':raise RuntimeError('Unresolved system-DNS transaction; inspect recovery first')
        if fingerprint()!=expected:raise ValueError('DNS configuration changed; repeat preview')
        chain=next((line.split('#',1)[0].split()[1:] for line in NSS.read_text().splitlines() if line.startswith('hosts:')),[])
        if 'dns' not in chain or 'resolve' in chain:raise ValueError('This NSS chain bypasses resolv.conf; resolved-specific management is required')
        if RESOLV.is_mount():raise ValueError('Bind-mounted resolv.conf cannot be managed here')
        original=CONFIG.read_bytes() if CONFIG.exists() else None
        updated,text=candidate(json.loads(original) if original else None,mode,servers)
        config_changed=updated!=(json.loads(original) if original else None)
        if not config_changed and not RESOLV.is_symlink() and RESOLV.read_bytes()==text:
            if mode=='own':probe_local()
            probe_system();return {'changed':False,'verified':True}
        identifier=uuid.uuid4().hex;folder=folder_for(identifier);folder.mkdir(mode=0o700)
        before=snapshot();tx.atomic(folder/'resolv-before.json',json.dumps(before).encode());tx.atomic(folder/'resolv-after',text)
        if original is not None:tx.atomic(folder/'before.json',original)
        data=(json.dumps(updated,indent=2)+'\n').encode() if config_changed else original
        if config_changed:tx.atomic(folder/'candidate.json',data);tx.validate('dns',folder/'candidate.json')
        state={'state':'prepared','mode':mode,'has_config':original is not None,'config_before':tx.digest(original) if original else None,'config_after':tx.digest(data) if data else None}
        save(folder,state);unit='dkbox2-system-dns-'+identifier
        try:
            tx.run(['systemd-run','--unit='+unit,'--on-active=3m','/usr/bin/python3',str(Path(__file__).resolve()),'rollback',identifier])
            if config_changed:tx.atomic(CONFIG,data,CONFIG.stat());tx.activate('dns')
            if mode=='own':probe_local()
            # Only replace resolv.conf after loopback answers over UDP and TCP.
            restore_resolv({**before,'link':None,'text':text.decode(),'mode':0o644,'uid':FILE_OWNER[0],'gid':FILE_OWNER[1]})
            probe_system()
            if RESOLV.read_bytes()!=text or (CONFIG.read_bytes() if CONFIG.exists() else None)!=data:raise RuntimeError('Applied DNS files changed')
            state['state']='committed';save(folder,state)
            tx.run(['systemctl','stop',unit+'.timer'])
        except BaseException:
            if state['state']!='committed':_rollback(identifier)
            raise
        return {'changed':True,'mode':mode,'transaction':identifier,'backup':str(folder),'verified':True,'xray_and_subscriptions_unchanged':True}


def status():
    saved=snapshot();names=[line.split()[1] for line in saved['text'].splitlines() if line.split()[:1]==['nameserver'] and len(line.split())>1]
    return {'scope':'system resolver only','nameservers':names,'managed':'# Managed by DKBOX 2.0' in saved['text'],
            'symlink':saved['link'],'own_first':names[:1]==['127.0.0.1'],
            'nss':next((line for line in NSS.read_text().splitlines() if line.startswith('hosts:')),None),'xray_and_subscriptions_unchanged':True}


if __name__=='__main__':
    import sys
    if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1]!='rollback':raise SystemExit('Root rollback ID required')
    print(json.dumps(rollback(sys.argv[2])))
