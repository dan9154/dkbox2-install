#!/usr/bin/env python3
"""Install independent recovery without touching VPN configuration or restarting it."""
import os
from pathlib import Path
import shutil
import subprocess
import runtime_update


def main():
    if os.geteuid()!=0: raise PermissionError('root required')
    updater=runtime_update.Updater()
    with updater.lock():
        updater.idle()
        source=Path(__file__).resolve().parent
        key_source=source.parent/'config/release-signing.pub'
        key_target=Path('/etc/dkbox2-update/release.pub')
        if key_target.exists() and key_target.read_bytes()!=key_source.read_bytes():
            raise ValueError('Existing release signing key differs; refusing replacement')
        if not key_target.exists():runtime_update.atomic(key_target,key_source.read_bytes())
        target=Path('/usr/local/lib/dkbox2-updater')
        target.mkdir(parents=True,exist_ok=True,mode=0o700)
        runtime_update.atomic(target/'runtime_update.py',(source/'runtime_update.py').read_bytes())
        for suffix in ('service','timer'):
            name='dkbox2-runtime-update-recovery.'+suffix
            runtime_update.atomic(Path('/etc/systemd/system')/name,(source.parent/'templates'/name).read_bytes(),0o644)
        subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True)
        subprocess.run(['systemctl','enable','--now','dkbox2-runtime-update-recovery.timer'],check=True,capture_output=True)
        subprocess.run(['systemctl','is-active','--quiet','dkbox2-runtime-update-recovery.timer'],check=True)


if __name__=='__main__':main()
