"""Read-only prerequisites for the native installer, before any installation writes."""
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import sys

EXISTING=('/etc/x-ui','/usr/local/x-ui','/etc/dkbox-xray','/opt/lampac',
          '/var/lib/dkbox2/install/transaction.json','/etc/dkbox2/install-gate.json',
          '/etc/dkbox2-dns','/var/lib/dkbox2/users','/etc/dkbox2/dns-keys.json',
          '/etc/dkbox2-mtproto','/opt/dkbox2-mtproto','/var/lib/dkbox2-mtproto',
          '/etc/dkbox2-torrserver','/opt/dkbox2-torrserver','/var/lib/dkbox2-torrserver','/var/lib/torrserver-standalone')


def requirements(facts,dns=False):
    errors=[]
    if facts['os']!='ubuntu' or facts['version'] not in ('24.04','26.04'):errors.append('Fresh installer supports Ubuntu 24.04/26.04 only')
    if facts['arch'] not in ('x86_64','aarch64'):errors.append('Unsupported CPU architecture')
    if dns and facts['arch']!='x86_64':errors.append('Pinned OxiDNS release currently requires amd64; no installation has started')
    if not facts['systemd']:errors.append('systemd must be PID 1')
    if facts['python']<(3,10):errors.append('Python 3.10+ required')
    if facts['memory_kib']<2*1024*1024:errors.append('At least 2 GiB RAM + swap required for geodata/Lampac staging')
    if facts['missing_commands']:errors.append('Required commands absent: '+', '.join(facts['missing_commands']))
    if facts['existing']:errors.append('Existing state is protected: '+', '.join(facts['existing']))
    if not facts['address_local']:errors.append('Configured IPv4 is not assigned locally')
    for path,free in facts['free_bytes'].items():
        if free<4*1024**3:errors.append('Installer staging requires 4 GiB free on '+path)
    return errors


def existing_state(bootstrap=False):
    ignored=set()
    if bootstrap:
        import install_safety
        state=install_safety.active()
        if state is not None:
            stages=state.get('stages',[])
            if not stages or stages[0].get('script')!='bootstrap-fi.py' or stages[0].get('state')!='running':
                raise ValueError('Bootstrap is not the active installation stage')
            ignored={str(install_safety.RECEIPT),str(install_safety.GATE)}
    return [p for p in EXISTING if p not in ignored and Path(p).exists()]


def check(node,dns=False,torrserver=False,bootstrap=False):
    if os.name!='posix' or os.geteuid()!=0:raise ValueError('Run host preflight as root on the intended Linux VPS')
    release=platform.freedesktop_os_release()
    memory={line.split(':')[0]:int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith(('MemTotal:','SwapTotal:'))}
    missing=[name for name in ('apt-get','systemctl','systemd-run','ip','bash') if not shutil.which(name)]
    interfaces=json.loads(subprocess.check_output(['ip','-j','-4','addr','show'],timeout=10)) if 'ip' not in missing else []
    facts={'os':release.get('ID'),'version':release.get('VERSION_ID'),'arch':platform.machine(),
           'python':tuple(sys.version_info[:2]),'systemd':Path('/proc/1/comm').read_text().strip()=='systemd',
           'memory_kib':memory.get('MemTotal',0)+memory.get('SwapTotal',0),'missing_commands':missing,
           'existing':existing_state(bootstrap),
           'address_local':any(a.get('local')==node['ipv4'] for row in interfaces for a in row.get('addr_info',[])),
           'free_bytes':{p:shutil.disk_usage(p).free for p in ('/opt','/var/lib','/var/tmp')}}
    errors=requirements(facts,dns)
    if node.get('torrserver_site') and facts['arch']!='x86_64':errors.append('Pinned standalone TorrServer requires amd64')
    # Never bind diagnostic sockets on an existing installation. No listeners,
    # firewall rules, files, packages or services are changed by this check.
    if not errors:
        ports=[('0.0.0.0',p,socket.SOCK_STREAM) for p in (80,443)]
        ports += [('127.0.0.1',p,socket.SOCK_STREAM) for p in (8443,9118,2097,18443,10081,10082,10083,10084,10085,10086,10087)]
        if node.get('cover_website'):ports.append(('127.0.0.1',19180,socket.SOCK_STREAM))
        if dns:ports += [('0.0.0.0',853,socket.SOCK_STREAM),('127.0.0.1',18080,socket.SOCK_STREAM),('127.0.0.1',19199,socket.SOCK_STREAM),('127.0.0.1',5354,socket.SOCK_STREAM),('127.0.0.1',5354,socket.SOCK_DGRAM)]
        if torrserver:ports += [('127.0.0.1',p,socket.SOCK_STREAM) for p in (9085,9088)]
        if node.get('torrserver_site'):
            ports += [('127.0.0.1',p,socket.SOCK_STREAM) for p in (9086,9087,32086)]
            ports += [('127.0.0.1',32086,socket.SOCK_DGRAM)]
        if node.get('telegram_site'):ports += [('127.0.0.1',p,socket.SOCK_STREAM) for p in (1443,18444,31004,31005)]
        for address,port,kind in ports:
            try:
                with socket.socket(socket.AF_INET,kind) as sock:sock.bind((address,port))
            except OSError:errors.append('Port unavailable: '+address+':'+str(port)+('/udp' if kind==socket.SOCK_DGRAM else '/tcp'))
    if errors:raise ValueError('Host preflight refused before installation: '+'; '.join(errors))
    return {'ok':True,'node':node['node'],'os':facts['version'],'arch':facts['arch'],
            'dns_checked':dns,'torrserver_checked':torrserver,'dns_records_and_external_access':'checked separately; not certified by host preflight'}
