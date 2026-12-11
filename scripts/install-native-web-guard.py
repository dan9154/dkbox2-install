#!/usr/bin/env python3
"""Install web-only scanner protection after native Xray real-IP acceptance.

No nftables VPN rules. SSH jail only matches the existing SSH ports. The
operator's current SSH source is protected before enabling either jail.
"""
import datetime
import argparse
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT=Path(__file__).resolve().parents[1]
VENDOR=ROOT/'vendor/dkbox-guard'
BAN='if ($dkbox_guard_web_banned) { return 403; }'


def trusted_policy(original,admins,ports):
    import copy
    policy=copy.deepcopy(original)
    ports=sorted({int(p) for p in ports})
    if not ports or any(not 1<=p<=65535 for p in ports):raise ValueError('Invalid actual SSH listener ports')
    services=[s for s in policy.get('services',[]) if s.get('id')=='ssh']
    if len(services)!=1:raise ValueError('Exactly one SSH service policy required')
    services[0].update(ports=ports,enabled=True)
    trusted=policy.setdefault('trusted',{}).setdefault('management_cidrs',[])
    for address in admins:
        cidr=str(ipaddress.ip_network(address,strict=False))
        if cidr not in trusted:trusted.append(cidr)
    return policy


def layout(text):
    assert 'real_ip_header proxy_protocol;' in text
    assert 'listen 127.0.0.1:18443' in text
    assert BAN not in text
    # Each root location is Lampac, never a transport/subscription/DoH location.
    assert 2 <= text.count('    location / {') <= 3
    text=text.replace('    location / {', '    location / { '+BAN)
    text=text.replace('    server_name ', '    include /etc/nginx/dkbox-web-guard/server.conf;\n    server_name ')
    return text


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,text=True).stdout


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--management-ip',action='append',default=[])
    args=parser.parse_args()
    addresses=list(args.management_ip)
    if os.environ.get('SSH_CONNECTION'):addresses.append(os.environ['SSH_CONNECTION'].split()[0])
    admins=sorted({str(ipaddress.ip_address(value)) for value in addresses})
    if not admins:raise ValueError('Provide a verified management IP or use an existing SSH session')
    cover=Path('/etc/nginx/conf.d/dkbox-local-cover.conf')
    changed=layout(cover.read_text())
    if not args.apply:
        print(json.dumps({'management_addresses':admins,'web_only':True,'ssh_scoped':True,'external_acceptance_required':True}));return
    assert os.geteuid()==0
    run('fail2ban-client','--version')
    ports=sorted({line.split()[1] for line in run('/usr/sbin/sshd','-T').splitlines() if line.startswith('port ')})
    assert ports and all(p.isdigit() for p in ports)
    ignore='127.0.0.0/8 ::1 '+' '.join(admins)
    policy_path=Path('/etc/dkbox-guard/policy.json')
    policy=trusted_policy(json.loads(policy_path.read_text()),admins,ports)
    files={
      policy_path:json.dumps(policy,indent=2)+'\n',
      Path('/var/lib/dkbox-guard/rule-settings.json'):Path('/var/lib/dkbox-guard/rule-settings.json').read_text(),
      cover:changed,
      Path('/etc/nginx/conf.d/10-dkbox-web-guard-zone.conf'):'limit_req_zone $binary_remote_addr zone=dkbox_scanner:1m rate=2r/s;\n',
      Path('/etc/nginx/conf.d/11-dkbox-guard-geo.conf'):'geo $remote_addr $dkbox_guard_web_banned { default 0; include /etc/nginx/dkbox-web-guard/blocked.map; }\n',
      Path('/etc/nginx/dkbox-web-guard/server.conf'):(VENDOR/'templates/nginx/dkbox-web-guard-server.conf').read_text(),
      Path('/etc/fail2ban/filter.d/dkbox-nginx-scanner.conf'):(VENDOR/'templates/fail2ban/dkbox-nginx-scanner.conf').read_text(),
      Path('/etc/fail2ban/action.d/dkbox-nginx-only.conf'):(VENDOR/'templates/fail2ban/dkbox-nginx-only.conf').read_text(),
      Path('/etc/fail2ban/jail.d/dkbox-nginx-scanner.local'):(VENDOR/'templates/fail2ban/dkbox-nginx-scanner.local').read_text().replace('ignoreip = 127.0.0.0/8 ::1','ignoreip = '+ignore),
      Path('/usr/local/sbin/dkbox-nginx-ban.py'):(VENDOR/'scripts/dkbox-nginx-ban.py').read_text(),
      Path('/etc/fail2ban/jail.d/zz-dkbox-sshd.local'):'[sshd]\nenabled = true\nbackend = systemd\nport = '+','.join(ports)+'\nbanaction = nftables-multiport\naction = nftables-multiport\nmaxretry = 3\nfindtime = 900\nbantime = 86400\nbantime.increment = true\nbantime.multipliers = 1 7 30\nbantime.maxtime = 30d\nignoreip = '+ignore+'\n',
      Path('/etc/logrotate.d/dkbox-web-guard'):'/var/log/nginx/dkbox-source.log /var/log/nginx/dkbox-scanners.log {\n daily\n rotate 7\n missingok\n notifempty\n compress\n delaycompress\n sharedscripts\n postrotate\n /usr/sbin/nginx -s reopen\n endscript\n}\n',
    }
    guard=Path('/etc/nginx/dkbox-web-guard');guard.mkdir(exist_ok=True)
    for name,value in [('blocked.map','# Web-only bans\n'),('blocked.json','[]\n')]:
        path=guard/name
        if not path.exists():files[path]=value
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d%H%M%S')
    backup=Path('/root/dkbox2-webguard-'+stamp);backup.mkdir(mode=0o700)
    old={str(p):p.read_text() if p.exists() else None for p in files}
    (backup/'files.json').write_text(json.dumps(old))
    rb=backup/'rollback.py'
    rb.write_text('import json,pathlib,subprocess\nsubprocess.run(["systemctl","stop","fail2ban"])\n'
                  'for name,value in json.loads(pathlib.Path(__file__).with_name("files.json").read_text()).items():\n'
                  ' p=pathlib.Path(name)\n if value is None:p.unlink(missing_ok=True)\n else:p.write_text(value)\n'
                  'if pathlib.Path("/var/lib/dkbox-guard/enforcement.json").is_file():\n subprocess.run(["/usr/local/bin/dkbox-guard","enforcement","--action","sync"],check=True)\n'
                  'subprocess.run(["nginx","-t"],check=True)\nsubprocess.run(["systemctl","reload","nginx"],check=True)\n')
    timer='dkbox2-webguard-'+stamp
    from install_safety import rollback_window,timer_command
    run('systemd-run','--unit='+timer,'--on-active='+rollback_window(timer),*timer_command(timer,['/usr/bin/python3',str(rb)]))
    try:
        for path,value in files.items():
            path.parent.mkdir(parents=True,exist_ok=True);path.write_text(value)
            path.chmod(0o755 if path.suffix=='.py' else 0o644)
        Path('/var/log/nginx/dkbox-scanners.log').touch(exist_ok=True)
        run('nginx','-t');run('fail2ban-client','-t')
        run('systemctl','reload','nginx');run('systemctl','enable','--now','fail2ban');run('systemctl','restart','fail2ban')
    except BaseException:
        run('/usr/bin/python3',str(rb));run('systemctl','stop',timer+'.timer');raise
    print(json.dumps({'timer':timer,'backup':str(backup),'state':'awaiting-external-tests'}))


if __name__=='__main__':main()
