#!/usr/bin/env python3
"""Install recovery only after isolated WARP health listener has been provisioned."""
import json,os,subprocess
from pathlib import Path
ROOT=Path('/var/lib/dkbox-warp-tests')
def main():
 assert os.geteuid()==0
 split=(ROOT/'warp-egress.json').exists()
 c=json.loads((ROOT/('warp-egress.json' if split else 'config.json')).read_text())
 tag,port=('warp-egress',19492) if split else ('warp-health',19491)
 assert any(i.get('tag')==tag and i.get('listen')=='127.0.0.1' and i.get('port')==port for i in c['inbounds'])
 assert any(r.get('inboundTag')==[tag] and r.get('outboundTag')=='warp' for r in c['routing']['rules'])
 src=Path(__file__).with_name('warp-test-recovery.py');assert src.exists()
 settings_module=Path(__file__).with_name('warp_settings.py');assert settings_module.exists()
 settings_tmp=ROOT/'warp_settings.py.new';settings_tmp.write_bytes(settings_module.read_bytes());settings_tmp.chmod(0o600);settings_tmp.replace(ROOT/'warp_settings.py')
 module=Path(__file__).with_name('warp_transaction.py');tmp=ROOT/'warp_transaction.py.new';tmp.write_bytes(module.read_bytes());tmp.chmod(0o600);tmp.replace(ROOT/'warp_transaction.py')
 module=Path(__file__).with_name('warp_health.py');tmp=ROOT/'warp_health.py.new';tmp.write_bytes(module.read_bytes());tmp.chmod(0o600);tmp.replace(ROOT/'warp_health.py')
 dst=ROOT/'recovery.py';tmp=ROOT/'recovery.py.new';tmp.write_bytes(src.read_bytes());tmp.chmod(0o700);tmp.replace(dst)
 service='[Unit]\nDescription=Health and bounded recovery for isolated WARP tests only\nAfter=network-online.target\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 /var/lib/dkbox-warp-tests/recovery.py\nTimeoutStartSec=55\nCPUQuota=10%\nCPUWeight=1\nMemoryMax=64M\nNoNewPrivileges=yes\nProtectSystem=strict\nReadWritePaths=/var/lib/dkbox-warp-tests\nProtectHome=yes\nPrivateTmp=yes\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n'
 timer='[Unit]\nDescription=Observe isolated WARP tunnel every 15 seconds\n[Timer]\nOnBootSec=45\nOnUnitInactiveSec=15\nAccuracySec=1\n[Install]\nWantedBy=timers.target\n'
 for name,data in [('service',service),('timer',timer)]:
  p=Path('/etc/systemd/system/dkbox-warp-tests-recovery.'+name)
  if p.exists():
   backup=ROOT/('recovery-'+name+'.before')
   if not backup.exists():backup.write_bytes(p.read_bytes());backup.chmod(0o600)
  p.write_text(data);p.chmod(0o644)
 subprocess.run(['systemctl','daemon-reload'],check=True)
 subprocess.run(['systemctl','start','dkbox-warp-tests-recovery.service'],check=True)
 subprocess.run(['systemctl','enable','--now','dkbox-warp-tests-recovery.timer'],check=True)
if __name__=='__main__':main()
