"""Transactional DKBOX runtime updater; recovery uses only the Python stdlib.

No package-provided shell hooks, database migrations, or VPN configuration writes.
Independent service binaries retain their own update procedures.
"""
import ast
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
import uuid


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def atomic(path, raw, mode=0o600, uid=None, gid=None):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp = tempfile.mkstemp(prefix='.update-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        os.chmod(temp, mode)
        if uid is not None: os.chown(temp, uid, gid)
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if os.path.exists(temp): os.unlink(temp)


def dump(path, value):
    atomic(path, (json.dumps(value, ensure_ascii=False, indent=2)+'\n').encode())


class Updater:
    def __init__(self, prefix=Path('/'), services=None):
        self.prefix = Path(prefix).resolve()
        self.root = self.path('/opt/dkbox2')
        self.base = self.path('/var/lib/dkbox2/runtime-updates')
        self.receipt = self.base/'installed.json'
        self.services = services or Services()

    def path(self, name):
        return self.prefix / str(name).lstrip('/')

    def safe(self, name):
        if not name.startswith('/') or '..' in Path(name).parts:
            raise ValueError('Unsafe destination')
        allowed = ('/opt/dkbox2/', '/usr/local/lib/dkbox-guard/', '/etc/systemd/system/')
        if not name.startswith(allowed) and name not in ('/usr/local/bin/dkbox-guard', '/usr/local/bin/dkbox2'):
            raise ValueError('Unapproved destination')
        path = self.path(name)
        parent = self.prefix
        for part in path.relative_to(self.prefix).parts:
            parent = parent/part
            if parent.is_symlink(): raise ValueError('Symlink destination: '+name)
        return path

    @contextmanager
    def lock(self):
        import fcntl
        lock = self.path('/var/lib/dkbox2/transactions/.lock')
        lock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with lock.open('a') as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            yield

    def state(self, identifier):
        if not re.fullmatch('[a-f0-9]{32}', identifier): raise ValueError('Invalid operation')
        return self.base/identifier

    def read(self, identifier):
        return json.loads((self.state(identifier)/'state.json').read_text())

    def save(self, identifier, state):
        dump(self.state(identifier)/'state.json', state)

    def stages(self):
        return sorted([json.loads(p.read_text()) for p in self.base.glob('*/state.json')],key=lambda s:s['created'])

    def idle(self):
        if any(s['state'] in ('applying','awaiting_acceptance','rolling_back','recovery_needed') for s in self.stages()):
            raise ValueError('Предыдущее обновление требует подтверждения или восстановления')

    def sources(self, directory, manifest):
        return {r['path']: r['sha256'] for r in manifest['files']}

    def external(self, tree, files):
        """Fixed destinations; map exact source copies, never import an installer."""
        mapping = {}
        for target in self.path('/usr/local/lib/dkbox-guard').glob('*.py'):
            name = 'dkbox-tui.py' if target.name == 'dkbox-guard-ui.py' else target.name
            source = 'vendor/dkbox-guard/scripts/'+name
            if source not in files: raise ValueError('Unowned Guard file: '+target.name)
            mapping['/usr/local/lib/dkbox-guard/'+target.name] = source
        launcher = 'vendor/dkbox-guard/templates/bin/dkbox-guard'
        if self.path('/usr/local/bin/dkbox-guard').exists():
            if launcher not in files: raise ValueError('Guard launcher missing in baseline')
            mapping['/usr/local/bin/dkbox-guard'] = launcher
        for target in self.path('/etc/systemd/system').glob('dkbox*'):
            if target.suffix not in ('.service', '.timer') or target.is_symlink(): continue
            candidates = ['templates/'+target.name, 'vendor/dkbox-guard/templates/systemd/'+target.name]
            match = next((p for p in candidates if p in files and
                          (files[p] == sha(target) or
                           ((self.root/p).is_file() and sha(self.root/p)==sha(target)))), None)
            if match: mapping['/etc/systemd/system/'+target.name] = match
            # Rendered units are configuration: retained and fingerprinted below.
        return mapping

    def protected(self):
        candidates = [self.path('/root/.ssh/authorized_keys'), self.root/'config/node.json',
                      self.path('/usr/local/bin/dkbox2')]
        candidates.extend(p for p in (self.root/'config').glob('*.json')
                          if not p.name.endswith(('.example.json','.defaults.json')))
        candidates.extend(self.path('/var/lib/dkbox2/users').glob('*.json'))
        for base in self.path('/etc').glob('dkbox*'):
            if base.is_dir(): candidates.extend(p for p in base.rglob('*') if p.is_file() and not p.is_symlink())
        candidates.extend(p for p in self.path('/etc/nginx').rglob('*') if p.is_file() and not p.is_symlink())
        # These exact files are live Fail2Ban/Guard lease state, not operator
        # configuration. They are never updater targets or rollback contents.
        # Freezing their hashes would make legitimate bans break acceptance.
        lease_state = {'etc/nginx/dkbox-web-guard/'+name for name in
                       ('blocked.json','blocked.map','managed.json','expiry-history.json','pending.json','blocked.lock')}
        return {str(p.relative_to(self.prefix)): sha(p) for p in candidates
                if p.is_file() and str(p.relative_to(self.prefix)) not in lease_state}

    def protected_matches(self, state):
        # Verify the recorded set, independent of discovery changes in a newer
        # updater. This also lets the previous recovery engine restore a release.
        return all(not Path(name).is_absolute() and '..' not in Path(name).parts
                   and self.path(name).is_file() and sha(self.path(name))==digest
                   for name,digest in state['protected'].items())

    def enrol(self, tree, manifest, allow_local=False):
        """Explicit adoption after verifying a signed baseline; never overwrites it."""
        with self.lock():
            self.idle()
            if self.receipt.exists(): raise ValueError('Installation already registered')
            files = self.sources(tree, manifest)
            mapping = {'/opt/dkbox2/'+name:name for name in files}
            mapping.update(self.external(tree, files))
            entries, differences = {}, []
            for dest, source in mapping.items():
                path = self.safe(dest)
                if not path.is_file():
                    if allow_local and not path.exists():
                        differences.append('missing: '+dest)
                        continue
                    raise ValueError('Baseline file missing: '+dest)
                digest = sha(path)
                if digest != files[source]: differences.append(dest)
                entries[dest] = {'source':source, 'sha256':digest}
            if differences and not allow_local:
                raise ValueError('Local baseline changes require explicit adoption: '+', '.join(differences))
            receipt = {'schema':1, 'version':manifest['version'], 'sequence':manifest['sequence'] if not differences else 0,
                       'files':entries, 'adopted_local_changes':differences}
            dump(self.receipt, receipt)
            return {'version':receipt['version'], 'owned_files':len(entries), 'local_changes':differences}

    def prepare(self, tree, manifest):
        with self.lock():
            self.idle()
            receipt = json.loads(self.receipt.read_text())
            if manifest['sequence'] <= receipt['sequence']: raise ValueError('Release sequence must increase')
            sources = self.sources(tree, manifest)
            for source, digest in sources.items():
                path = Path(tree)/source
                if not path.is_file() or path.is_symlink() or sha(path) != digest: raise ValueError('Candidate changed')
                if path.suffix == '.py': compile(path.read_bytes(), source, 'exec')
            entries = {'/opt/dkbox2/'+name:{'source':name,'sha256':digest} for name,digest in sources.items()}
            for dest, old in receipt['files'].items():
                # Installed configuration is not a distributable default. Keep
                # operator app bypasses/source locks and never remove settings.
                if dest.startswith('/opt/dkbox2/config/') and dest.endswith('.json') and not dest.endswith(('.example.json','.defaults.json')):
                    entries[dest]=dict(old, preserved_configuration=True)
                    continue
                if not dest.startswith('/opt/dkbox2/') and old['source'] in sources:
                    entries[dest] = {'source':old['source'],'sha256':sources[old['source']]}
            changes = []
            for dest in sorted(receipt['files'].keys() | entries.keys()):
                path = self.safe(dest)
                old, new = receipt['files'].get(dest), entries.get(dest)
                current = sha(path) if path.is_file() else None
                if current != (old or {}).get('sha256') or (path.exists() and not path.is_file()):
                    raise ValueError('Local change or unowned collision: '+dest)
                if old and new and old['sha256'] == new['sha256']: continue
                st = path.stat() if path.exists() else None
                changes.append({'path':dest,'before':current,'after':(new or {}).get('sha256'),
                                'source':(new or {}).get('source'),
                                'mode':stat.S_IMODE(st.st_mode) if st else (0o755 if dest.endswith('.sh') else 0o644),
                                'uid':st.st_uid if st else os.geteuid(),'gid':st.st_gid if st else os.getegid()})
            identifier = uuid.uuid4().hex; folder = self.state(identifier)
            folder.mkdir(parents=True, mode=0o700)
            shutil.copytree(tree, folder/'candidate')
            atomic(folder/'receipt.before', self.receipt.read_bytes())
            state = {'id':identifier, 'state':'prepared','version':manifest['version'],
                     'sequence':manifest['sequence'], 'created':time.time(), 'changes':changes,
                     'new_receipt':{'schema':1,'version':manifest['version'],'sequence':manifest['sequence'],'files':entries},
                     'protected':self.protected(), 'receipt_sha256':sha(self.receipt)}
            self.save(identifier,state)
            return state

    def apply(self, identifier, timeout=600):
        with self.lock():
            self.idle(); state = self.read(identifier); folder = self.state(identifier)
            self.services.armed()
            self.services.idle()
            if state['state'] != 'prepared' or not 30 <= timeout <= 1800: raise ValueError('Invalid apply state/deadline')
            if sha(self.receipt) != state['receipt_sha256'] or not self.protected_matches(state):
                raise ValueError('Installation changed since preview')
            for row in state['changes']:
                path = self.safe(row['path'])
                if (sha(path) if path.is_file() else None) != row['before']: raise ValueError('Changed target')
                if row['after'] and sha(folder/'candidate'/row['source']) != row['after']: raise ValueError('Damaged candidate')
                if row['before']: atomic(folder/'backup'/row['path'].lstrip('/'), path.read_bytes())
            self.services.validate()
            state['services'] = self.services.capture()
            state.update(state='applying',deadline=time.time()+timeout)
            self.save(identifier,state)  # Durable journal BEFORE first live write.
            try:
                self.services.pause(state['services'])
                for row in state['changes']:
                    path = self.safe(row['path'])
                    if row['after']:
                        if not path.parent.exists(): path.parent.mkdir(parents=True,mode=0o755)
                        atomic(path,(folder/'candidate'/row['source']).read_bytes(),row['mode'],row['uid'],row['gid'])
                    elif path.exists(): path.unlink()
                self.services.activate(state['services'])
                self.services.validate()
                if not self.protected_matches(state): raise ValueError('Protected configuration changed')
                state.update(state='awaiting_acceptance',applied=time.time()); self.save(identifier,state)
            except BaseException:
                self._rollback(identifier)
                raise
            return state

    def _rollback(self, identifier):
        state = self.read(identifier); folder = self.state(identifier)
        if state['state'] in ('rolled_back','committed','prepared'): return state
        # Check ALL targets/backups before any restore. Never overwrite third-party changes.
        try:
            for row in state['changes']:
                path = self.safe(row['path'])
                current = sha(path) if path.is_file() else None
                if current not in (row['before'],row['after']): raise ValueError('External file change prevents rollback')
                if row['before'] and sha(folder/'backup'/row['path'].lstrip('/')) != row['before']:
                    raise ValueError('Damaged backup')
            state['state']='rolling_back'; self.save(identifier,state)
            for row in reversed(state['changes']):
                path = self.safe(row['path'])
                if row['before']:
                    atomic(path,(folder/'backup'/row['path'].lstrip('/')).read_bytes(),row['mode'],row['uid'],row['gid'])
                elif path.exists(): path.unlink()
            self.services.activate(state['services']); self.services.validate()
            if not self.protected_matches(state): raise ValueError('Protected configuration drift needs review')
            state.update(state='rolled_back',restored=time.time()); self.save(identifier,state)
        except BaseException as error:
            state.update(state='recovery_needed',error=type(error).__name__); self.save(identifier,state)
            raise
        return state

    def rollback(self, identifier):
        with self.lock(): return self._rollback(identifier)

    def accept(self, identifier, external_tested=False):
        with self.lock():
            state = self.read(identifier)
            if not external_tested or state['state']!='awaiting_acceptance' or time.time()>=state['deadline']:
                raise ValueError('External acceptance required before deadline')
            if not self.protected_matches(state) or sha(self.receipt)!=state['receipt_sha256']:
                raise ValueError('Installation changed')
            for dest,row in state['new_receipt']['files'].items():
                if sha(self.safe(dest))!=row['sha256']: raise ValueError('Installed release changed')
            for row in state['changes']:
                if row['after'] is None and self.safe(row['path']).exists():
                    raise ValueError('Removed file reappeared')
            self.services.validate()
            # State committed first: interrupted receipt write can be completed by recovery.
            state.update(state='committed',accepted=time.time()); self.save(identifier,state)
            dump(self.receipt,state['new_receipt'])
            self.services.sync_recovery()
            return state

    def recover(self):
        result=[]
        with self.lock():
            states = sorted(self.stages(), key=lambda s:s['created'])
            for state in states:
                if state['state'] in ('applying','awaiting_acceptance','rolling_back') and state['deadline']<=time.time():
                    try: result.append(self._rollback(state['id'])['state'])
                    except Exception: result.append('recovery_needed')
            # Complete only the latest committed receipt, never downgrade after later adoption.
            committed=[s for s in states if s['state']=='committed']
            if committed:
                latest=max(committed,key=lambda s:s['sequence'])
                current=json.loads(self.receipt.read_text())
                if current['sequence']<latest['sequence']:
                    dump(self.receipt,latest['new_receipt'])
                    self.services.sync_recovery()
            if any(s['state']=='recovery_needed' for s in self.stages()) and 'recovery_needed' not in result:
                result.append('recovery_needed')
        return result


class Services:
    def sync_recovery(self):
        source=Path('/opt/dkbox2/scripts/runtime_update.py')
        target=Path('/usr/local/lib/dkbox2-updater/runtime_update.py')
        receipt=json.loads(Path('/var/lib/dkbox2/runtime-updates/installed.json').read_text())
        expected=receipt['files'].get('/opt/dkbox2/scripts/runtime_update.py',{}).get('sha256')
        if expected is None or not source.is_file() or sha(source)!=expected:
            raise ValueError('Recovery engine must match accepted signed runtime')
        if source.is_file() and (not target.exists() or sha(source)!=sha(target)):
            atomic(target,source.read_bytes())

    def idle(self):
        from native_core_update import ensure_idle
        ensure_idle()

    def armed(self):
        self.run('systemctl','is-active','--quiet','dkbox2-runtime-update-recovery.timer')

    def run(self,*args):
        return subprocess.run(args,check=True,capture_output=True,text=True,timeout=90,
                              env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current')).stdout

    def validate(self):
        if Path('/etc/dkbox-xray/server.json').exists():
            self.run('/usr/local/lib/dkbox-xray/xray','run','-test','-c','/etc/dkbox-xray/server.json')
            self.run('systemctl','is-active','--quiet','dkbox-xray')
        if Path('/etc/nginx/nginx.conf').exists(): self.run('nginx','-t')

    def capture(self):
        result={'timers':[],'services':[]}
        raw=self.run('systemctl','list-units','--state=active','--no-legend','--plain','--no-pager')
        for line in raw.splitlines():
            name=line.split()[0]
            if not re.fullmatch(r'dkbox[a-zA-Z0-9_.@-]+\.(service|timer)',name): continue
            if name.startswith('dkbox2-runtime-update'): continue
            if name.endswith('.timer'): result['timers'].append(name)
            else:
                command=self.run('systemctl','show',name,'--property=ExecStart','--value')
                if '/opt/dkbox2/' in command or '/usr/local/lib/dkbox-guard/' in command:
                    if self.run('systemctl','show',name,'--property=Type','--value').strip()=='oneshot':
                        raise ValueError('Фоновая задача выполняется; повторите после завершения: '+name)
                    result['services'].append(name)
        return result

    def pause(self,state):
        for name in state['timers']: self.run('systemctl','stop',name)
        # A newly started managed job must finish before changing its modules.
        current=self.capture()
        if set(current['services'])-set(state['services']):raise ValueError('Service set changed during preparation')
        for name in state['services']:self.run('systemctl','stop',name)

    def activate(self,state):
        self.run('systemctl','daemon-reload')
        for name in state['services']:
            self.run('systemctl','restart',name)
            self.run('systemctl','is-active','--quiet',name)
        for name in state['timers']: self.run('systemctl','start',name)


def main():
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['status','enrol','prepare','apply','accept','rollback','recover'])
    parser.add_argument('--package',type=Path)
    parser.add_argument('--allow-local-baseline',action='store_true')
    parser.add_argument('--external-tested',action='store_true')
    parser.add_argument('--id')
    parser.add_argument('--timeout',type=int,default=600)
    args=parser.parse_args()
    if os.geteuid()!=0: raise PermissionError('root required')
    os.umask(0o077)
    updater=Updater()
    if args.action in ('enrol','prepare'):
        import release_bundle
        with tempfile.TemporaryDirectory(prefix='dkbox-package-') as tmp:
            package=args.package
            manifest_path=Path(tmp)/'release.json'
            with (package/'release.json').open('rb') as stream:
                manifest_path.write_bytes(stream.read(release_bundle.MAX_MANIFEST+1))
            release_bundle.stage(package/'dkbox2.tar.gz',manifest_path,package/'release.sig',
                                 Path('/etc/dkbox2-update/release.pub'),Path(tmp)/'tree')
            manifest=release_bundle.metadata(manifest_path.read_bytes())
            result=(updater.enrol(Path(tmp)/'tree',manifest,args.allow_local_baseline) if args.action=='enrol'
                    else updater.prepare(Path(tmp)/'tree',manifest))
    elif args.action=='status':
        result={'installed':json.loads(updater.receipt.read_text())['version'] if updater.receipt.exists() else None,
                'sequence':json.loads(updater.receipt.read_text())['sequence'] if updater.receipt.exists() else 0,
                'operations':[{k:s.get(k) for k in ('id','state','version','deadline','error')} for s in updater.stages()]}
    elif args.action=='recover': result=updater.recover()
    elif args.action=='apply': result=updater.apply(args.id,args.timeout)
    elif args.action=='accept': result=updater.accept(args.id,args.external_tested)
    else: result=updater.rollback(args.id)
    # Paths and hashes only; never output backed-up contents.
    print(json.dumps(result,ensure_ascii=False))
    if args.action=='recover' and 'recovery_needed' in result:raise SystemExit(1)


if __name__=='__main__': main()
