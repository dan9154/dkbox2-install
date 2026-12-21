"""Install the local, on-demand shared-link endpoint without touching Xray."""
from pathlib import Path
import re
from cluster_native import atomic, safe

SOCKET = 'dkbox2-reissue.socket'
SERVICE = 'dkbox2-reissue@.service'
UNITS = {SOCKET: b"""[Unit]
Description=DKBOX shared subscription requests
[Socket]
ListenStream=/run/dkbox2-reissue.sock
SocketUser=root
SocketGroup=www-data
SocketMode=0660
RemoveOnStop=yes
Accept=yes
MaxConnections=4
[Install]
WantedBy=sockets.target
""", SERVICE: b"""[Unit]
Description=DKBOX subscription operation
[Service]
Type=exec
ExecStart=/usr/bin/python3 -EsB /opt/dkbox2/scripts/reissue_gateway.py
StandardInput=socket
StandardOutput=null
StandardError=null
UMask=0077
LimitCORE=0
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ReadWritePaths=-/etc/dkbox-xray -/etc/dkbox2
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
"""}


def upgrade(site,host):
    """Only add a rate zone and one exact location to an existing HTTPS site."""
    if not re.fullmatch('[a-z0-9.-]+',host) or set(re.findall(r'(?m)^\s*server_name\s+([^;]+);',site)) != {host}:
        raise ValueError('Unverified subscription host')
    template=(Path(__file__).resolve().parents[1]/'templates/subscription-replica.nginx.conf.in').read_text()
    zone=template.splitlines(keepends=True)[0]
    start='    location = /_dkbox/key {'
    anchor='    location = /_dkbox/replica-health {'
    if (not zone.startswith('limit_req_zone $server_name zone=dkbox_reissue:') or site.count(anchor)!=1
            or template.count(start)!=1 or template.count(anchor)!=1):
        raise ValueError('Unexpected site')
    block=template[template.index(start):template.index(anchor)].replace('@@SUBSCRIPTION_HOST@@',host)
    if 'dkbox_reissue' in site or '/_dkbox/key' in site:
        if not site.startswith(zone) or block+anchor not in site:
            raise ValueError('Conflicting endpoint')
        return site
    return zone+site.replace(anchor,block+anchor)


def provision(root,command):
    """Refuse unrelated units. Undo only files created by this installation."""
    paths={name:safe(root,'etc/systemd/system/'+name) for name in UNITS}
    for name,p in paths.items():
        if p.exists() and p.read_bytes()!=UNITS[name]:
            raise ValueError('Different existing subscription unit')
    if any(p.exists() for p in paths.values()) and not all(p.exists() for p in paths.values()):
        raise ValueError('Partial subscription installation')
    created=[]
    def rollback():
        if created:
            if SOCKET in created:
                command(['systemctl','disable','--now',SOCKET])
            for name in created:
                if paths[name].read_bytes()==UNITS[name]:
                    paths[name].unlink()
            command(['systemctl','daemon-reload'])
    try:
        for name in (SERVICE,SOCKET):
            if not paths[name].exists():
                paths[name].parent.mkdir(parents=True,exist_ok=True)
                atomic(paths[name],UNITS[name])
                created.append(name)
                paths[name].chmod(0o644)
        if created:
            command(['systemctl','daemon-reload'])
        command(['systemctl','enable','--now',SOCKET])
        command(['systemctl','is-active','--quiet',SOCKET])
    except BaseException:
        rollback()
        raise
    return rollback
