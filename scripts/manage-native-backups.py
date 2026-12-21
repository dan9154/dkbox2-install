#!/usr/bin/env python3
"""Private native configuration snapshots; no 3x-ui database dependency.

Archives contain secrets and remain root-only. Verification never extracts an
archive. Component restore currently uses the checked DNS transaction only.
"""
import argparse
from contextlib import ExitStack, closing
import hashlib
import io
import json
import os
from pathlib import Path,PurePosixPath
import re
import sqlite3
import tarfile
import tempfile
import time
import uuid

BASE=Path('/var/backups/dkbox2')
USERS=Path('/var/lib/dkbox2/users')
UNITS=Path('/etc/systemd/system')
LAMPAC_LOCK=Path('/run/dkbox2-lampac.lock')
GUARD_STATE=Path('/var/lib/dkbox-guard')
DATABASES=(Path('/var/lib/dkbox2/management/operations.sqlite'),Path('/var/lib/dkbox2/management/jobs.sqlite'),
           Path('/var/lib/dkbox2-ingress-observation/observed.db'),
           Path('/var/lib/dkbox2-ingress-observation/history.db'))
SOURCES=('/etc/dkbox-xray','/etc/dkbox2','/etc/dkbox2-dns','/etc/nginx','/etc/letsencrypt',
         '/etc/dkbox-guard','/etc/fail2ban','/etc/ssh','/root/.ssh/authorized_keys',
         '/opt/dkbox2/config/node.json','/var/lib/dkbox2/users',
         '/opt/lampac/init.conf','/opt/lampac/users.json','/opt/lampac/passwd',
         '/opt/lampac/data/ts/config.db','/opt/lampac/data/ts/accs.db',
         '/var/lib/torrserver-standalone','/var/lib/dkbox2-dns/rules',
         '/var/lib/dkbox-guard/rule-settings.json','/var/lib/dkbox2/dns-devices/registry.json',
         '/var/lib/dkbox2/subscriber-dns','/var/lib/dkbox2/subscriber-dns-node',
         '/var/lib/dkbox2/user-access',
         '/var/lib/dkbox2/chain-management','/var/lib/dkbox2/chain-entry',
         '/var/lib/dkbox2/dns-enrollment','/var/lib/dkbox2/dns-enrollment-node',
         '/var/lib/dkbox2/warp-slots','/var/lib/dkbox2/warp-interhop-tests',
         '/var/lib/dkbox-warp-tests','/etc/wireguard',
         '/var/lib/dkbox2/relay-exit','/var/lib/dkbox2/relay-management','/var/lib/dkbox2/connection-transactions',
         '/etc/dkbox2-mtproto','/var/lib/dkbox2/mtproto-transactions','/var/lib/dkbox2/mtproto-install.json',
         '/var/lib/dkbox2-mtproto','/var/lib/dkbox2/mtproto-ingress',
         '/etc/dkbox2-torrserver','/var/lib/dkbox2-torrserver/accs.db',
         '/var/lib/dkbox2/torrserver-transactions','/var/lib/dkbox2/services/torrserver-install.json')


def archive_path(identifier):
    if not isinstance(identifier,str) or not re.fullmatch('[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}',identifier):raise ValueError('Invalid backup ID')
    return BASE/(identifier+'.tar.gz')


def verify(path):
    expected=path.with_suffix(path.suffix+'.sha256').read_text().strip()
    digest=hashlib.sha256()
    with path.open('rb') as f:
        for data in iter(lambda:f.read(1024*1024),b''):digest.update(data)
    if digest.hexdigest()!=expected:raise ValueError('Backup checksum mismatch')
    with tarfile.open(path,'r:gz') as archive:
        seen=set();count=0
        for member in archive:
            name=PurePosixPath(member.name)
            if name.is_absolute() or '..' in name.parts or member.name in seen or member.isdev() or member.isfifo():raise ValueError('Unsafe archive member')
            seen.add(member.name)
            if member.isfile():
                with archive.extractfile(member) as f:
                    while f.read(1024*1024):pass
                count+=1
        if 'manifest.json' not in seen:raise ValueError('Snapshot manifest missing')
    return {'verified':True,'files':count,'bytes':path.stat().st_size}


def create():
    import fcntl
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700);BASE.chmod(0o700)
    identifier=time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+'-'+uuid.uuid4().hex[:8]
    target=archive_path(identifier);temporary=target.with_suffix('.partial')
    with ExitStack() as stack:
        import native_transaction as tx
        tx.BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
        locks=[BASE/'.lock']
        users=USERS
        if users.is_dir():locks.append(users/'.lock')
        locks.extend([tx.BASE/'.lock',LAMPAC_LOCK])
        if GUARD_STATE.is_dir():locks.append(GUARD_STATE/'mutation.lock')
        for path in locks:
            lock=stack.enter_context(path.open('a'));fcntl.flock(lock,fcntl.LOCK_EX)
        # All files are archived without dereferencing links. Existing SSH keys
        # are copied, never replaced or removed by backup/verification.
        with tarfile.open(temporary,'w:gz',dereference=False) as archive:
            included=[]
            if Path('/etc/dkbox2-torrserver/registry.json').is_file():
                import torrserver_native as ts
                data=ts.encoded(ts.health())
                info=tarfile.TarInfo('dkbox-runtime/torrserver-settings.json');info.mode=0o600;info.size=len(data)
                archive.addfile(info,io.BytesIO(data));included.append('TorrServer settings API snapshot (not its running database)')
            for name in SOURCES:
                path=Path(name)
                if path.exists():archive.add(path,arcname=path.as_posix().lstrip('/'));included.append(name)
            for item in UNITS.iterdir():
                if item.name.startswith(('dkbox','lampac','torrserver')) and not item.is_symlink() and (item.is_file() or item.is_dir() and item.name.endswith('.d')):
                    archive.add(item,arcname=item.as_posix().lstrip('/'))
            databases=[]
            with tempfile.TemporaryDirectory(dir=BASE,prefix='.sqlite-snapshot-') as stage:
                for index,database in enumerate(DATABASES):
                    if not database.is_file():continue
                    snapshot=Path(stage)/(str(index)+'.sqlite');deadline=time.monotonic()+60
                    def progress(status,remaining,total):
                        if time.monotonic()>deadline:raise TimeoutError('SQLite snapshot deadline exceeded')
                    # Copy committed WAL contents through SQLite, never by copying
                    # a busy database file without its WAL or checkpointing it.
                    with closing(sqlite3.connect(database.resolve().as_uri()+'?mode=ro',uri=True)) as source,closing(sqlite3.connect(snapshot)) as destination:
                        source.backup(destination,pages=1000,progress=progress,sleep=.1)
                        if destination.execute('pragma integrity_check').fetchall()!=[('ok',)]:raise ValueError('SQLite snapshot integrity check failed')
                    snapshot.chmod(0o600)
                    archive.add(snapshot,arcname=database.as_posix().lstrip('/'));databases.append(str(database))
            manifest=json.dumps({'version':1,'created':time.time(),'sources':included,'sqlite_databases':databases,'secrets':True,'restore_ssh_automatically':False,'restore_jobs_automatically':False}).encode()
            info=tarfile.TarInfo('manifest.json');info.size=len(manifest);info.mode=0o600;archive.addfile(info,io.BytesIO(manifest))
        temporary.chmod(0o600);os.replace(temporary,target)
        digest=hashlib.sha256()
        with target.open('rb') as f:
            for data in iter(lambda:f.read(1024*1024),b''):digest.update(data)
        checksum=target.with_suffix(target.suffix+'.sha256');checksum.write_text(digest.hexdigest());checksum.chmod(0o600)
        return {'id':identifier,'private_archive':True,**verify(target)}


def restore_dns(identifier):
    path=archive_path(identifier);verify(path)
    with tarfile.open(path,'r:gz') as archive:
        member=archive.getmember('etc/dkbox2-dns/config.json')
        if not member.isfile() or member.size>4*1024*1024:raise ValueError('Invalid DNS configuration member')
        candidate=json.load(archive.extractfile(member))
    import native_transaction as tx
    current=Path(tx.TARGETS['dns'][0]).read_bytes()
    return tx.apply('dns',candidate,tx.digest(current))


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['list','create','verify','restore-dns']);p.add_argument('--id');a=p.parse_args()
    if os.geteuid()!=0:raise PermissionError('root required')
    os.umask(0o077)
    if a.action=='list':result=[{'id':p.name[:-7],'bytes':p.stat().st_size,'created':p.stat().st_mtime} for p in sorted(BASE.glob('*.tar.gz'),reverse=True)]
    elif a.action=='create':result=create()
    elif a.action=='verify':result=verify(archive_path(a.id))
    else:result=restore_dns(a.id)
    print(json.dumps(result,ensure_ascii=False))


if __name__=='__main__':main()
