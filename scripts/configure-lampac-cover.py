#!/usr/bin/env python3
"""Select the local Lampa web UI for the first cover-site acceptance."""
import json, pathlib, subprocess, shutil
from lampac_policy import apply
p=pathlib.Path('/opt/lampac/init.conf')
backup=p.with_name('init.before-cover.conf')
if not backup.exists(): shutil.copy2(p,backup)
c=json.loads(p.read_text())
c=apply(c,[d.name for d in pathlib.Path('/opt/lampac/module').iterdir() if d.is_dir()])
p.write_text(json.dumps(c,indent=2));p.chmod(0o600)
subprocess.run(['systemctl','restart','lampac'],check=True)
print('Local Lampac configured; access mode preserved, public cover minimized')
