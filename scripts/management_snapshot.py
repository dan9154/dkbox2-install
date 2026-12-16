"""Private management-state archive. No Xray server, SSH or provider keys.

Export is a preparation step; this module never restores files to a live node.
Unfinished jobs and inconsistent SQLite backups block export.
"""
import hashlib
import io
import json
import os
from pathlib import Path
from pathlib import PurePosixPath
import sqlite3
import tarfile
import tempfile
from contextlib import closing

TREES=('var/lib/dkbox2/users','var/lib/dkbox2/onboarding','var/lib/dkbox2/user-access',
       'var/lib/dkbox2/chain-management','var/lib/dkbox2/relay-management',
       'var/lib/dkbox2/subscriber-dns','var/lib/dkbox2/dns-enrollment','var/lib/dkbox2/cascade-enrollment')
FILES=('etc/dkbox-xray/subscription.json','etc/dkbox2/client-dns-base.json',
       'etc/dkbox2/dns-hosts.json','etc/dkbox2/dns-fleet.json','etc/dkbox2/cascade-enrollment.json',
       'opt/dkbox2/config/private-routing-policy.json','opt/dkbox2/config/android-bypass-packages.json')
DATABASES={'var/lib/dkbox2/management/jobs.sqlite':'jobs',
           'var/lib/dkbox2/management/operations.sqlite':'operations',
           'var/lib/dkbox2/users/distributed.sqlite':'user_operations'}
TERMINAL={'succeeded','failed','cancelled','expired','committed','rolled_back'}
LIMIT=128*1024*1024


def allowed(name):
    p=PurePosixPath(name)
    if p.is_absolute() or '..' in p.parts or p.as_posix()!=name or '\\' in name:return False
    if p.name=='.lock' or p.name.endswith(('-wal','-shm','-journal')):return False
    return name in FILES or name in DATABASES or any(name.startswith(prefix+'/') for prefix in TREES) or (p.parent.as_posix()=='etc/dkbox-xray' and p.name.endswith('-client.json'))


def inspect(archive_path):
    with tarfile.open(archive_path,'r') as archive:
        members=archive.getmembers()
        if len(members)>10001 or len({m.name for m in members})!=len(members) or any(not m.isfile() for m in members):raise ValueError('Unsafe archive entries')
        total=sum(m.size for m in members)
        if total>LIMIT+2*1024*1024:raise ValueError('Archive limit exceeded')
        manifest_entry=archive.getmember('manifest.json')
        if manifest_entry.size>2*1024*1024:raise ValueError('Manifest limit exceeded')
        with archive.extractfile(manifest_entry) as f:manifest=json.load(f)
        if set(manifest)!={'version','files'} or manifest['version']!=1:raise ValueError('Invalid manifest')
        declared={}
        for row in manifest['files']:
            if set(row)!={'path','sha256','size'} or not allowed(row['path']) or row['path'] in declared:raise ValueError('Invalid managed path')
            declared[row['path']]=row
        if set(declared)!={m.name for m in members if m.name!='manifest.json'}:raise ValueError('Manifest mismatch')
        payload={}
        for name,row in declared.items():
            member=archive.getmember(name)
            if member.size!=row['size']:raise ValueError('Size mismatch')
            with archive.extractfile(member) as f:data=f.read()
            if hashlib.sha256(data).hexdigest()!=row['sha256']:raise ValueError('Checksum mismatch')
            payload[name]=data
    return payload


def stage(archive_path,destination):
    """Restore only into a NEW private staging directory, never into / or a VPS."""
    destination=Path(destination)
    if not destination.is_absolute():raise ValueError('Absolute staging directory required')
    payload=inspect(archive_path)
    destination.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,data in payload.items():
        p=destination/name;p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
    return {'files':len(payload),'staged':True,'live_files_changed':False}


def files(root):
    root=Path(root).resolve();result={}
    def add(p):
        if p.is_symlink() or not p.is_file():raise ValueError('Unsupported managed file')
        p.resolve().relative_to(root)
        name=p.relative_to(root).as_posix()
        if p.name=='.lock' or p.name.endswith(('-wal','-shm','-journal')):return
        result[name]=p
    for name in TREES:
        p=root/name
        if p.is_symlink():raise ValueError('Symlink management tree')
        if p.exists():
            for child in p.rglob('*'):
                if child.is_symlink():raise ValueError('Symlink management entry')
                if child.is_file():add(child)
    for name in (*FILES,*DATABASES):
        p=root/name
        if p.exists() or p.is_symlink():add(p)
    directory=root/'etc/dkbox-xray'
    for p in directory.glob('*-client.json'):add(p)
    if 'var/lib/dkbox2/users/registry.json' not in result:raise ValueError('Missing user registry')
    return result


def sqlite_copy(source,destination,table=None):
    with closing(sqlite3.connect(source.resolve().as_uri()+'?mode=ro',uri=True)) as db,closing(sqlite3.connect(destination)) as backup:
        db.backup(backup)
        if backup.execute('pragma integrity_check').fetchall()!=[('ok',)]:raise ValueError('Invalid SQLite snapshot')
        if table:
            if any(state not in TERMINAL for state, in backup.execute('select state from '+table)):raise ValueError('Unfinished management operations')


def export(root,destination):
    root=Path(root).resolve();paths=files(root)
    from user_registry import validate
    validate(json.loads(paths['var/lib/dkbox2/users/registry.json'].read_text()))
    if len(paths)>10000:raise ValueError('Too many files')
    manifest={'version':1,'files':[]};total=0
    with tempfile.TemporaryDirectory() as tmp:
        contents={}
        for i,(name,p) in enumerate(sorted(paths.items())):
            if p.stat().st_size>LIMIT:raise ValueError('Archive limit exceeded')
            with p.open('rb') as source:header=source.read(16)
            if name in DATABASES and header!=b'SQLite format 3\x00':raise ValueError('Invalid management database')
            if header==b'SQLite format 3\x00':
                target=Path(tmp)/str(i);sqlite_copy(p,target,DATABASES.get(name));data=target.read_bytes()
            else:data=p.read_bytes()
            if name.startswith('etc/dkbox-xray/') and name.endswith('-client.json'):
                value=json.loads(data)
                if value.get('address') and not value.get('dial_ipv4'):
                    from node_config import explicit_profile_address
                    value=explicit_profile_address(value,json.loads((root/'opt/dkbox2/config/node.json').read_text()))
                    data=json.dumps(value,ensure_ascii=False).encode()
            total+=len(data)
            if total>LIMIT:raise ValueError('Archive limit exceeded')
            contents[name]=data;manifest['files'].append({'path':name,'sha256':hashlib.sha256(data).hexdigest(),'size':len(data)})
        # Absence on legacy coordinators means legacy rendering, not the
        # destination's fresh-install native DNS mode.
        base='etc/dkbox2/client-dns-base.json'
        if base not in contents:
            data=b'{"mode":"legacy"}';contents[base]=data;total+=len(data)
            manifest['files'].append({'path':base,'sha256':hashlib.sha256(data).hexdigest(),'size':len(data)})
        # Exclusive create: never overwrite an existing recovery archive.
        fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        try:
            with os.fdopen(fd,'wb') as out:
                with tarfile.open(fileobj=out,mode='w') as archive:
                    for name,data in [*contents.items(),('manifest.json',json.dumps(manifest,sort_keys=True).encode())]:
                        info=tarfile.TarInfo(name);info.mode=0o600;info.size=len(data);archive.addfile(info,io.BytesIO(data))
                out.flush();os.fsync(out.fileno())
        except BaseException:
            Path(destination).unlink(missing_ok=True);raise
    return {'files':len(contents),'bytes':total,'sha256':hashlib.sha256(Path(destination).read_bytes()).hexdigest()}
