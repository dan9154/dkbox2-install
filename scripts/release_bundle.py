"""Verify a signed source-only release into a new staging directory.

No installation, service restarts or configuration migration. The trusted key
must be supplied by the already trusted launcher, never by the downloaded bundle.
"""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile
import tempfile

MAX_ARCHIVE=32*1024*1024
MAX_TOTAL=64*1024*1024
MAX_FILE=8*1024*1024
MAX_MANIFEST=1024*1024
ALLOWED_ROOTS={'scripts','config','templates','vendor','third_party'}
FORBIDDEN={'node.json','private-routing-policy.json','private-android-bypass-packages.json'}


def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def checked_path(name):
    if not isinstance(name,str) or not name or '\\' in name or ':' in name:raise ValueError('Unsafe release path')
    p=PurePosixPath(name)
    if p.is_absolute() or any(x in ('.','..','') for x in name.split('/')):raise ValueError('Unsafe release path')
    if p.parts[0] not in ALLOWED_ROOTS and name not in ('LICENSE','README.md'):raise ValueError('Unapproved release root')
    if any(x.startswith('.') for x in p.parts) or p.name in FORBIDDEN:raise ValueError('Private release path')
    return p


def unique_object(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError('Duplicate metadata key')
        result[k]=v
    return result


def metadata(raw):
    if len(raw)>MAX_MANIFEST:raise ValueError('Oversized manifest')
    m=json.loads(raw,object_pairs_hook=unique_object)
    if set(m)!={'schema','sequence','version','archive_sha256','files'} or m['schema']!=1:raise ValueError('Unsupported release schema')
    if type(m['sequence']) is not int or m['sequence']<1:raise ValueError('Invalid release sequence')
    if not isinstance(m['version'],str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?',m['version']):raise ValueError('Invalid release version')
    if not re.fullmatch('[a-f0-9]{64}',m['archive_sha256']):raise ValueError('Invalid archive digest')
    if not isinstance(m['files'],list) or not 1<=len(m['files'])<=4000:raise ValueError('Invalid file count')
    seen=set()
    for row in m['files']:
        if not isinstance(row,dict) or set(row)!={'path','sha256'}:raise ValueError('Invalid file entry')
        checked_path(row['path'])
        if row['path'] in seen or not re.fullmatch('[a-f0-9]{64}',row['sha256']):raise ValueError('Duplicate path or invalid digest')
        seen.add(row['path'])
    return m


def stage(archive, manifest, signature, trusted_key, output, minimum_sequence=0):
    archive,manifest,signature,trusted_key,output=map(Path,(archive,manifest,signature,trusted_key,output))
    if output.exists() or output.is_symlink():raise ValueError('Destination must be new')
    if archive.stat().st_size>MAX_ARCHIVE or manifest.stat().st_size>MAX_MANIFEST or signature.stat().st_size!=64:raise ValueError('Invalid release size')
    # Snapshot all untrusted inputs first: validation and extraction use the same
    # bytes even if a caller replaces the downloaded paths concurrently.
    with tempfile.TemporaryDirectory(prefix='dkbox-release-verify-') as td:
        td=Path(td)
        for src,name,limit in ((archive,'bundle',MAX_ARCHIVE),(manifest,'manifest',MAX_MANIFEST),(signature,'signature',64)):
            with src.open('rb') as f:raw=f.read(limit+1)
            if len(raw)>limit:raise ValueError('Release changed size')
            (td/name).write_bytes(raw)
        subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',str(trusted_key),'-rawin','-in',str(td/'manifest'),'-sigfile',str(td/'signature')],check=True,capture_output=True,timeout=15)
        m=metadata((td/'manifest').read_bytes())
        if m['sequence']<=minimum_sequence:raise ValueError('Stale release sequence')
        if sha(td/'bundle')!=m['archive_sha256']:raise ValueError('Archive digest mismatch')
        expected={r['path']:r['sha256'] for r in m['files']};seen=set();total=0
        stage_dir=td/'stage';stage_dir.mkdir(mode=0o700)
        with tarfile.open(td/'bundle','r:gz') as package:
            for entry in package:
                checked_path(entry.name)
                if not entry.isfile() or entry.name in seen or entry.name not in expected:raise ValueError('Unexpected archive member')
                total+=entry.size
                if entry.size<0 or entry.size>MAX_FILE or total>MAX_TOTAL:raise ValueError('Archive size limit')
                with package.extractfile(entry) as f:data=f.read(MAX_FILE+1)
                if len(data)!=entry.size or hashlib.sha256(data).hexdigest()!=expected[entry.name]:raise ValueError('Member digest mismatch')
                dest=stage_dir/entry.name;dest.parent.mkdir(parents=True,exist_ok=True)
                dest.write_bytes(data);dest.chmod(0o755 if dest.suffix=='.sh' else 0o644);seen.add(entry.name)
        if seen!=set(expected):raise ValueError('Incomplete release')
        # No untrusted tar metadata, symlinks, ownership or setuid bits applied.
        output.mkdir(mode=0o700)
        try:shutil.copytree(stage_dir,output,dirs_exist_ok=True)
        except BaseException:
            shutil.rmtree(output);raise
    return {'version':m['version'],'sequence':m['sequence'],'files':len(seen),'signature_verified':True}
