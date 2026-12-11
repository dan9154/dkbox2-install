#!/usr/bin/env python3
"""Finish the Lampac choice from this fresh installation only; never migrate users."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import time
import traceback
import urllib.parse
import urllib.request
from fresh_lampac import candidate,validate_selection
from native_transaction import atomic

ROOT=Path(__file__).resolve().parents[1]


def selection(access, modules):
    validate_selection(access, modules)
    spec=importlib.util.spec_from_file_location('lampac_modules',ROOT/'scripts/manage-lampac-modules.py')
    manager=importlib.util.module_from_spec(spec);spec.loader.exec_module(manager)
    selected,added=manager.normalize_selection(set(modules)|{'metadata'})
    added=selected-set(modules)
    return manager,selected,added


def rollback(folder):
    folder=folder.resolve()
    if folder.parent!=Path('/var/lib/dkbox2/install') or not folder.name.startswith('lampac-'):raise ValueError('Invalid recovery directory')
    if (folder/'committed').exists():return
    for item in json.loads((folder/'files.json').read_text()):
        path=Path(item['path'])
        if item['backup'] is None:path.unlink(missing_ok=True)
        else:
            path.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(folder/item['backup'],path);os.chown(path,item['uid'],item['gid'])
    subprocess.run(['systemctl','restart','lampac'],check=True,capture_output=True,timeout=120)
    subprocess.run(['systemctl','is-active','--quiet','lampac'],check=True,capture_output=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--access',choices=['open','closed']);p.add_argument('--modules',default='');p.add_argument('--apply',action='store_true');p.add_argument('--rollback',type=Path);a=p.parse_args()
    if a.rollback:
        if os.geteuid()!=0:raise PermissionError('root required')
        rollback(a.rollback);return
    manager,selected,added=selection(a.access,{v for v in a.modules.split(',') if v})
    if not a.apply:print(json.dumps({'access':a.access,'modules':sorted(selected),'auto_enabled':sorted(added),'existing_accounts':'refused'}));return
    if os.geteuid()!=0 or ROOT!=Path('/opt/dkbox2'):raise ValueError('Run reviewed installation as root from /opt/dkbox2')
    os.umask(0o077)
    marker=Path('/var/lib/dkbox2/install/fresh-lampac.json');config=Path('/opt/lampac/init.conf')
    receipt=json.loads(marker.read_text());old=config.read_bytes();metadata=config.stat()
    if receipt.get('state')!='pending' or receipt.get('sha256')!=hashlib.sha256(old).hexdigest():raise ValueError('Fresh-stage receipt missing, used or stale')
    if Path('/opt/lampac/users.json').exists():raise ValueError('Separate Lampac account file already exists')
    code=secrets.token_hex(12);password=secrets.token_urlsafe(32)
    updated=candidate(json.loads(old),a.access,selected,code,password)
    backup=marker.parent/('lampac-'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime()));backup.mkdir(mode=0o700)
    paths={config,manager.STATE,manager.LAMPA_INIT,marker}
    paths.update(path for spec in manager.MODULES.values() for path in manager.manifest_paths(spec))
    snapshot=[]
    for i,path in enumerate(sorted(paths)):
        name=str(i) if path.exists() else None
        if name is not None:
            shutil.copy2(path,backup/name);stat=path.stat()
        snapshot.append({'path':str(path),'backup':name,'uid':stat.st_uid if name else None,'gid':stat.st_gid if name else None})
    (backup/'files.json').write_text(json.dumps(snapshot))
    # Recovery credentials exist on the node before activation, never in stdout.
    credentials={'owner_code':code if a.access=='closed' else None,'torrserver_password':password if 'torrserver' in selected else None}
    (backup/'credentials.json').write_text(json.dumps(credentials));(backup/'credentials.json').chmod(0o600)
    def run(script,*args):
        # Root-only diagnostics must survive rollback; never expose credentials
        # or subprocess output through the management response.
        with (backup/(script+'.log')).open('xb') as log:
            subprocess.run(['/usr/bin/python3',str(ROOT/'scripts'/script),*args],check=True,stdout=log,stderr=subprocess.STDOUT,timeout=240)
    timer='dkbox2-fresh-'+backup.name
    subprocess.run(['systemd-run','--unit='+timer,'--on-active=10m','/usr/bin/python3',str(Path(__file__).resolve()),'--rollback',str(backup)],check=True,capture_output=True)
    try:
        if 'torrserver' in selected:run('install-lampac-ts-protection.py','--apply')
        atomic(config,(json.dumps(updated,indent=2)+'\n').encode(),metadata)
        if 'torrserver' in selected:run('manage-lampac-torrserver.py','prepare')
        manager.apply(selected)
        actual=json.loads(config.read_text())
        if actual.get('accsdb')!=updated.get('accsdb'):raise RuntimeError('Access verification failed')
        if a.access=='closed':
            for value,expected in ((code,True),(secrets.token_hex(16),False)):
                url='http://127.0.0.1:9118/reqinfo?'+urllib.parse.urlencode({'account_email':value})
                with urllib.request.urlopen(url,timeout=5) as response:info=json.load(response)
                if bool(info.get('user'))!=expected or expected and info.get('user_uid')!=code:raise RuntimeError('Owner access check failed')
        receipt.update(state='complete',access=a.access,modules=sorted(selected),credentials_file=str(backup/'credentials.json'))
        marker.write_text(json.dumps(receipt));marker.chmod(0o600)
        with (backup/'committed').open('w') as stream:stream.write('verified\n');stream.flush();os.fsync(stream.fileno())
    except BaseException:
        (backup/'failure.log').write_text(traceback.format_exc())
        rollback(backup)
        subprocess.run(['systemctl','stop',timer+'.timer'],check=False,capture_output=True)
        receipt.update(state='failed',backup=str(backup));marker.write_text(json.dumps(receipt));raise RuntimeError('Lampac stage failed; original config restored; inspect root-only receipt') from None
    subprocess.run(['systemctl','stop',timer+'.timer'],check=False,capture_output=True)
    print(json.dumps({'access':a.access,'modules':sorted(selected),'verified':True,'credentials_file':str(backup/'credentials.json'),'existing_users_changed':False}))


if __name__=='__main__':main()
