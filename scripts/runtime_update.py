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


class WarpUpgrade:
    """Fixed migration only. Recovery must also work outside the runtime tree."""
    old = 'dkbox-warp-egress.service'
    timer = 'dkbox-warp-tests-recovery.timer'
    auto = 'dkbox2-warp-slot-auto.service'
    health = 'dkbox2-warp-slots-health.timer'

    def __init__(self, updater, state):
        self.u, self.state = updater, state
        self.folder = updater.state(state['id'])
        self.legacy = updater.path('/var/lib/dkbox-warp-tests')
        self.slots = updater.path('/var/lib/dkbox2/warp-slots')
        self.cfg = self.slots/'auto/config.json'
        self.mode = self.cfg.parent/'default-mode'
        self.engine = updater.path('/usr/local/lib/dkbox2-updater/runtime_update.py')

    def system(self, *args):
        return self.u.services.run('systemctl', *args)

    @contextmanager
    def locked(self):
        import fcntl
        with (self.slots/'.lock').open('a') as first, (self.legacy/'recovery.lock').open('a') as second:
            for stream in (first,second):
                end=time.monotonic()+15
                while True:
                    try:
                        fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic()>=end: raise TimeoutError('WARP занят')
                        time.sleep(.2)
            yield

    def plan(self):
        import warp_auto, warp_slots, warp_management, warp_dns_chain
        if warp_auto.shared(): raise ValueError('Конфликт общего WARP и AUTO')
        legacy=json.loads((self.legacy/'warp-egress.json').read_bytes())
        expected=dict(tag='warp-egress',listen='127.0.0.1',port=19492,protocol='socks',
                      settings=dict(auth='noauth',udp=True))
        if legacy.get('inbounds')!=[expected] or legacy.get('routing',{}).get('rules')!=[
                dict(type='field',inboundTag=['warp-egress'],outboundTag='warp')]:
            raise ValueError('Нестандартные маршруты общего WARP')
        if json.loads(self.cfg.read_bytes())!=warp_auto.build():
            raise ValueError('Нестандартный AUTO. Перенос остановлен')
        for unit in (self.old,self.timer,self.auto,self.health):
            for check in ('is-enabled','is-active'): self.system(check,'--quiet',unit)
        for receipt in (self.legacy/'operations').glob('*/result.json'):
            info=json.loads(receipt.read_bytes())
            if info.get('pending') or info.get('slots_pending'): raise ValueError('Незавершённая операция WARP')
        if (self.slots/'pending-dns').exists(): raise ValueError('Выполняется настройка DNS')
        status=warp_management.status()
        mode=status.get('outer_mode')
        if status.get('unit')!='dkbox-warp-egress' or mode not in ('auto',*warp_auto.SOURCES):
            raise ValueError('Не удалось однозначно определить режим WARP')
        if self.mode.exists() and warp_auto.node_mode()!=mode: raise ValueError('Конфликт настроек WARP')
        providers=warp_dns_chain.states()
        if set(providers)!=set(warp_auto.SOURCES) or len(set(providers.values()))!=1:
            raise ValueError('Проверьте DNS выходов WARP')
        if set(providers.values())!={'fleet'} and not (
                set(providers.values())=={'slots-cloudflare'} and status.get('dns_provider')=='cloudflare'):
            raise ValueError('Нельзя автоматически заменить выбранный DNS')
        for family in ('auto',*warp_auto.SOURCES):
            if not warp_slots.probe(family): raise ValueError('Недоступен WARP '+family)
        if not warp_slots.status('auto').get('healthy'): raise ValueError('AUTO не прошёл проверку')
        candidate=self.folder/'auto.candidate'
        atomic(candidate,json.dumps(warp_auto.node_config()).encode())
        warp_slots.run([warp_slots.XRAY,'run','-test','-c',str(candidate)])
        return mode,candidate.read_bytes()

    def verify(self):
        import warp_auto, warp_dns_chain
        from chain_probe import udp_dns
        row=self.state['warp']
        if sha(self.cfg)!=row['after'] or warp_auto.node_mode()!=row['mode']:
            raise ValueError('Изменились настройки WARP')
        for unit in (self.old,self.timer):
            if self.system('show','-p','ActiveState','--value',unit).strip()!='inactive':
                raise ValueError('Старая служба WARP всё ещё активна')
            if self.system('show','-p','UnitFileState','--value',unit).strip()!='disabled':
                raise ValueError('Старая служба WARP не отключена')
        self.system('is-active','--quiet',self.auto)
        for family,port in [('node',19492),('auto',19680)]:
            if not warp_dns_chain.verify(family) or not udp_dns(port):
                raise ValueError('WARP не прошёл проверку HTTPS и UDP')

    def start_auto(self):
        import warp_auto
        self.system('restart',self.auto)
        for _ in range(40):
            try:
                warp_auto.tick()
                return
            except (OSError, RuntimeError, subprocess.SubprocessError): time.sleep(.15)
        raise RuntimeError('Не удалось запустить AUTO')

    def apply(self):
        if 'warp' in self.state:
            with self.locked(): self.verify()
            return
        if not (self.legacy/'warp-egress.json').is_file(): return
        if self.u.prefix!=Path('/') and isinstance(self.u.services,Services):
            raise ValueError('WARP requires an isolated service adapter')
        if self.system('show','-p','ActiveState','--value',self.old).strip()!='active':
            if self.system('show','-p','UnitFileState','--value',self.old).strip() in ('disabled','masked',''):
                return
            raise ValueError('Старая служба WARP недоступна')
        if self.slots.is_symlink() or self.cfg.parent.is_symlink() or self.legacy.is_symlink():
            raise ValueError('Небезопасный каталог WARP')
        if self.cfg.is_symlink() or self.mode.is_symlink() or self.engine.is_symlink():
            raise ValueError('Недопустимая ссылка WARP')
        if not self.cfg.exists():
            raise ValueError('Для замены старого WARP необходимы настроенные выходы и AUTO')
        with self.locked():
            old=self.cfg.read_bytes()
            plan=self.plan()
            if plan is None: return
            mode,proposed=plan
            source=self.u.root/'scripts/runtime_update.py'
            expected=self.state['new_receipt']['files']['/opt/dkbox2/scripts/runtime_update.py']['sha256']
            if sha(source)!=expected: raise ValueError('Изменён модуль восстановления')
            engine=self.engine.read_bytes()
            previous=json.loads(self.u.receipt.read_bytes())['files'].get('/opt/dkbox2/scripts/runtime_update.py',{})
            if sha(self.engine) not in (expected,previous.get('sha256')):
                raise ValueError('Неизвестная версия механизма восстановления')
            self.u.services.armed()
            atomic(self.folder/'auto.before',old)
            atomic(self.folder/'engine.before',engine)
            if self.cfg.read_bytes()!=old: raise ValueError('Настройки AUTO изменились')
            self.state['warp']=dict(before=sha(self.folder/'auto.before'),after=hashlib.sha256(proposed).hexdigest(),
                engine=sha(self.folder/'engine.before'),mode=mode,create_mode=not self.mode.exists() and mode!='auto',
                phase='prepared')
            self.u.save(self.state['id'],self.state)
            # Old versions only load the new updater at acceptance. Arm the
            # independent rescue timer with this transaction format first.
            if sha(self.engine)!=expected: atomic(self.engine,source.read_bytes())
            if sha(self.engine)!=expected: raise RuntimeError('Не готово восстановление WARP')
            if self.cfg.read_bytes()!=old or time.time()>=self.state['deadline']:
                raise ValueError('Состояние WARP изменилось или истёк срок операции')
            self.system('disable','--now',self.timer)
            self.system('disable','--now',self.old)
            if self.state['warp']['create_mode']: atomic(self.mode,mode.encode())
            atomic(self.cfg,proposed)
            self.start_auto()
            self.verify()
            self.state['warp']['phase']='verified'
            self.u.save(self.state['id'],self.state)

    def restore(self):
        row=self.state['warp']
        with self.locked():
            if sha(self.folder/'auto.before')!=row['before'] or sha(self.cfg) not in (row['before'],row['after']):
                raise ValueError('Нельзя безопасно восстановить AUTO')
            if self.mode.is_symlink() or self.cfg.is_symlink():
                raise ValueError('Небезопасная ссылка WARP')
            if row['create_mode'] and self.mode.exists():
                if self.mode.read_bytes()!=row['mode'].encode(): raise ValueError('Режим WARP изменён')
                self.mode.unlink()
            atomic(self.cfg,(self.folder/'auto.before').read_bytes())
            try:
                self.system('restart',self.auto)
            finally:
                self.system('enable','--now',self.old,self.timer)
            self.system('is-active','--quiet',self.old,self.timer,self.auto)

    def finish_restore(self):
        row=self.state['warp']
        # Trigger the installed watcher now. AUTO starts blocked on restart.
        self.system('start','dkbox2-warp-slots-health.service')
        for unit in (self.auto,self.old,self.timer):
            self.system('is-enabled','--quiet',unit)
            self.system('is-active','--quiet',unit)
        for port in (19492,19680):
            for attempt in range(10):
                try:
                    trace=self.u.services.run('curl','--noproxy','','-fsS','--max-time','4',
                        '--proxy','socks5h://127.0.0.1:'+str(port),'https://1.1.1.1/cdn-cgi/trace')
                    if set(trace.splitlines()) & {'warp=on','warp=plus'}: break
                except subprocess.SubprocessError: pass
                time.sleep(1)
            else: raise RuntimeError('Восстановление WARP не подтверждено')
        if sha(self.cfg)!=row['before'] or sha(self.folder/'engine.before')!=row['engine']:
            raise ValueError('Повреждена копия WARP')
        if sha(self.engine) not in (row['engine'],self.state['new_receipt']['files']['/opt/dkbox2/scripts/runtime_update.py']['sha256']):
            raise ValueError('Внешнее изменение механизма восстановления')
        atomic(self.engine,(self.folder/'engine.before').read_bytes())
        row['phase']='restored'


class ClusterUpgrade:
    """The detached executable is pinned by a file in the signed archive.

    Keep both paths in the normal change journal so even an older recovery
    timer can undo a half-written pair. Never replace a custom installation.
    """
    meta = '/opt/dkbox2/config/cluster-release.defaults.json'
    unit = 'dkbox2-subscription-replica.service'
    targets = ('/opt/dkbox2/bin/dkbox-device-adapter', '/opt/dkbox2/bin/dkbox-cluster')
    asset = 'dkbox-cluster-linux-amd64'

    def __init__(self, updater, state):
        self.u, self.state = updater, state
        self.folder = updater.state(state['id'])

    def metadata(self, file, receipt):
        if sha(file) != receipt['files'][self.meta]['sha256']:
            raise ValueError('Изменились сведения об адаптере подписок')
        info = json.loads(file.read_bytes())
        if (info['asset'] != self.asset or type(info['size']) is not int
                or not 20 <= info['size'] <= 64*1024*1024
                or not re.fullmatch('[a-f0-9]{64}', info['sha256'])):
            raise ValueError('Некорректные данные адаптера подписок')
        return info

    def fetch(self, info, package):
        name = self.asset
        size = info['size']
        # The old installer discards its temporary download directory.
        # Offline upgrades can pre-position the identical, hash-pinned file.
        local = self.u.path('/var/lib/dkbox2/runtime-updates/assets')/info['sha256']
        if package is not None and (package/name).exists():
            local = package/name
        if local.exists():
            if local.is_symlink() or not local.is_file() or local.stat().st_size != size:
                raise ValueError('Неверный файл адаптера')
            data = local.read_bytes()
        else:
            import urllib.request
            repo = json.loads(self.u.path('/etc/dkbox2-update/source.json').read_bytes())['repository']
            version = self.state['version']
            if (not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repo)
                    or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?',version)):
                raise ValueError('Недопустимый источник адаптера')
            url = f'https://github.com/{repo}/releases/download/v{version}/{name}'
            with urllib.request.urlopen(url,timeout=30) as stream:
                data = stream.read(size+1)
        if (len(data)!=size or hashlib.sha256(data).hexdigest()!=info['sha256']
                or data[:6]!=b'\x7fELF\x02\x01' or data[18:20]!=b'\x3e\x00'):
            raise ValueError('Адаптер не совпадает с подписанным выпуском')
        return data

    def plan(self, package=None, legacy=False):
        s = self.state
        targets = [self.u.safe(name) for name in self.targets]
        if not any(p.exists() for p in targets) and not self.u.path('/etc/dkbox2/cluster-console.json').exists():
            return []
        if not all(p.is_file() and os.access(p,os.X_OK) for p in targets):
            raise ValueError('Неполная установка адаптера')
        if sha(self.folder/'receipt.before') != s['receipt_sha256']:
            raise ValueError('Изменена исходная запись установки')
        before = json.loads((self.folder/'receipt.before').read_bytes())
        old = self.u.safe(self.meta)
        if legacy and any(row['path']==self.meta for row in s['changes']):
            old = self.folder/'backup'/self.meta.lstrip('/')
        prior = self.metadata(old,before)
        info = self.metadata(self.folder/'candidate/config/cluster-release.defaults.json',s['new_receipt'])
        initial = {name:sha(path) for name,path in zip(self.targets,targets)}
        if set(initial.values()) == {info['sha256']}:
            return []
        # A reviewed legacy installation can have two independent builds. The
        # exact per-path pair must be pinned in the pre-update receipt, never
        # inferred from the live files during apply or supplied by the release.
        approved = before.get('reviewed_rc11_pair')
        split = (before.get('version') == '0.1.4-rc.11' and before.get('sequence') == 22
                 and approved == initial and len(set(initial.values())) == 2)
        if set(initial.values()) != {prior['sha256']} and not split:
            raise ValueError('Обнаружена локальная версия адаптера. Автозамена отменена')
        source = self.asset
        data = self.fetch(info,package)
        atomic(self.folder/'candidate'/source,data)
        rows = []
        for name,path in zip(self.targets,targets):
            st = path.stat()
            rows.append(dict(path=name,before=initial[name],after=info['sha256'],
                             mode=stat.S_IMODE(st.st_mode),uid=st.st_uid,gid=st.st_gid,source=source))
        return rows

    def check(self, restoring=False):
        rows = [r for r in self.state['changes'] if r['path'] in self.targets]
        if not rows:return
        expected = {r['path']:r['before' if restoring else 'after'] for r in rows}
        if (set(expected)!=set(self.targets) or
                (not restoring and len(set(expected.values()))!=1) or
                any(sha(self.u.safe(name))!=expected[name] for name in self.targets)):
            raise ValueError('Версии обработчиков подписок различаются')
        self.u.services.adapter(expected[self.targets[0]])

    def accept(self):
        s = self.state
        if not s.get('adapter_planned'):
            # Older updaters enter the new code for the first time on accept.
            rows = self.plan(legacy=True)
            if rows:
                if self.unit not in s['services']['services']:
                    raise ValueError('Служба адаптера не была запущена')
                for row in rows:
                    backup = self.folder/'backup'/row['path'].lstrip('/')
                    atomic(backup,self.u.safe(row['path']).read_bytes())
                    if sha(backup)!=row['before']: raise ValueError('Адаптер изменён')
                s['changes'].extend(rows)
                s['adapter_planned']=True
                self.u.save(s['id'],s)
                if time.time()>=s['deadline']:raise TimeoutError('Истёк срок операции')
                data = (self.folder/'candidate'/self.asset).read_bytes()
                if hashlib.sha256(data).hexdigest()!=rows[0]['after']:raise ValueError('Адаптер изменён')
                for row in rows:
                    path = self.u.safe(row['path'])
                    if sha(path)!=row['before']:raise ValueError('Адаптер изменён')
                    atomic(path,data,row['mode'],row['uid'],row['gid'])
                self.u.services.run('systemctl','restart',self.unit)
        self.check()


class Updater:
    rotation_source = 'templates/dkbox2-logrotate-order.conf'
    rotation_dest = '/etc/systemd/system/logrotate.service.d/dkbox2-logrotate-order.conf'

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
        if self.rotation_source in files and self.safe(self.rotation_dest).exists():
            mapping[self.rotation_dest] = self.rotation_source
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

    def prepare(self, tree, manifest, package=None):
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
            state['changes'].extend(ClusterUpgrade(self,state).plan(package))
            state['adapter_planned']=True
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
            self.preserve_bridge(state)
            if (any(r['path'] in ClusterUpgrade.targets for r in state['changes'])
                    and ClusterUpgrade.unit not in state['services']['services']):
                raise ValueError('Служба адаптера не была запущена')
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
                self.check_bridge(state)
                ClusterUpgrade(self,state).check()
                self.services.validate()
                if not self.protected_matches(state): raise ValueError('Protected configuration changed')
                WarpUpgrade(self,state).apply()
                state.update(state='awaiting_acceptance',applied=time.time()); self.save(identifier,state)
            except BaseException:
                self._rollback(identifier)
                raise
            return state

    def preserve_bridge(self, state):
        # This loopback forwarder only loads stdlib and its own file. Its ACL
        # is consulted per connection. Never generalise to other Python units.
        unit = 'dkbox2-warp-links.service'
        script = '/opt/dkbox2/scripts/warp_link_bridge.py'
        fragment = '/etc/systemd/system/'+unit
        services = state['services']
        if unit not in services['services']:
            return
        if any(c['path'] in (script, fragment) for c in state['changes']):
            return
        expected = state['new_receipt']['files'].get(script,{}).get('sha256')
        path, definition = self.safe(script), self.path(fragment)
        if not expected or path.is_symlink() or sha(path)!=expected or definition.is_symlink():
            raise ValueError('Не подтверждён файл моста WARP')
        tree = ast.parse(path.read_bytes())
        constants = [a.value for a in tree.body if isinstance(a,ast.Assign)
                     and any(isinstance(x,ast.Name) and x.id=='SERVICE' for x in a.targets)]
        if len(constants)!=1 or definition.read_text()!=ast.literal_eval(constants[0]):
            raise ValueError('Изменена служба моста WARP')
        # Older recovery engines restart only the list under services.
        services['bridge'] = self.services.bridge_identity()
        services['services'].remove(unit)

    def check_bridge(self, state):
        kept = state['services'].get('bridge')
        if kept and self.services.bridge_identity()!=kept:
            raise ValueError('Мост WARP перезапустился во время обновления')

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
            if 'warp' in state: WarpUpgrade(self,state).restore()
            for row in reversed(state['changes']):
                path = self.safe(row['path'])
                if row['before']:
                    atomic(path,(folder/'backup'/row['path'].lstrip('/')).read_bytes(),row['mode'],row['uid'],row['gid'])
                elif path.exists(): path.unlink()
            self.services.activate(state['services']); self.services.validate()
            ClusterUpgrade(self,state).check(restoring=True)
            if not self.protected_matches(state): raise ValueError('Protected configuration drift needs review')
            if 'warp' in state: WarpUpgrade(self,state).finish_restore()
            state.update(state='rolled_back',restored=time.time()); self.save(identifier,state)
        except BaseException as error:
            state.update(state='recovery_needed',error=type(error).__name__); self.save(identifier,state)
            raise
        return state

    def rollback(self, identifier):
        with self.lock(): return self._rollback(identifier)

    def install_rotation_order(self, state=None):
        """Install the same drop-in on fresh hosts and at upgrade acceptance."""
        source, dest = self.rotation_source, self.rotation_dest
        if state is not None:
            files = state['new_receipt']['files']
            signed = files.get('/opt/dkbox2/'+source)
            if not signed or dest in files:
                return
        target = self.safe(dest)
        digest = sha(self.root/source)
        if state is not None and digest != signed['sha256']:
            raise ValueError('Rotation template changed')
        if target.exists() and (not target.is_file() or sha(target) != digest):
            raise ValueError('Unowned logrotate drop-in: '+dest)
        if not target.exists():
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            if state is not None:
                state['changes'].append(dict(path=dest,before=None,after=digest,source=source,
                                             mode=0o644,uid=0,gid=0))
                self.save(state['id'],state)
            atomic(target,(self.root/source).read_bytes(),0o644)
        if sha(target) != digest:
            raise ValueError('Installed rotation order differs from template')
        if state is not None:
            files[dest] = dict(source=source,sha256=digest)
            self.save(state['id'],state)
        self.services.run('systemctl','daemon-reload')

    def install_quick_unit(self, state):
        # Older updaters only copied units already present in the receipt.
        # Accept runs the new engine, so journal the additional file here.
        unit='dkbox2-warp-quick.service'
        dest='/etc/systemd/system/'+unit
        files=state['new_receipt']['files']
        source='templates/'+unit
        signed=files.get('/opt/dkbox2/'+source)
        if not signed or dest in files or '/etc/systemd/system/dkbox2-warp-reserve-health.service' not in files:
            return
        target=self.safe(dest)
        if target.exists():
            raise ValueError('Unowned systemd unit: '+dest)
        digest=signed['sha256']
        state['changes'].append(dict(path=dest,before=None,after=digest,source=source,
                                     mode=0o644,uid=0,gid=0))
        files[dest]=dict(source=source,sha256=digest)
        self.save(state['id'],state)
        atomic(target,(self.root/source).read_bytes(),0o644)
        if sha(target)!=digest: raise ValueError('Installed unit differs from signed template')
        self.services.run('systemctl','daemon-reload')

    def adopt_slot_timer(self, state):
        """Journal only the exact pre-template timer generated by warp_slots."""
        unit='dkbox2-warp-slots-health.timer'
        dest='/etc/systemd/system/'+unit
        files=state['new_receipt']['files']
        source='templates/'+unit
        signed=files.get('/opt/dkbox2/'+source)
        if not signed or dest in files:return
        target=self.path(dest)
        if target.is_symlink() or not target.is_file():return
        target=self.safe(dest)
        data=target.read_bytes()
        original=hashlib.sha256(data).hexdigest()
        digest=signed['sha256']
        if original==digest:
            files[dest]=dict(source=source,sha256=digest)
            return
        if original!='99d20952226a6d21bff54fd8a3c05d2631cb5ac111f1b78c1abe782900f775f8':
            return  # Operator-managed timer.
        st=target.stat()
        atomic(self.state(state['id'])/'backup'/dest.lstrip('/'),data)
        state['changes'].append(dict(path=dest,before=original,after=digest,source=source,
                                     mode=stat.S_IMODE(st.st_mode),uid=st.st_uid,gid=st.st_gid))
        files[dest]=dict(source=source,sha256=digest)
        self.save(state['id'],state)
        if sha(target)!=original or sha(self.root/source)!=digest:
            raise ValueError('WARP timer changed during upgrade')
        atomic(target,(self.root/source).read_bytes(),stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
        if sha(target)!=digest:raise ValueError('WARP timer verification failed')
        self.services.run('systemctl','daemon-reload')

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
            try:
                # The previous public updater runs apply() from its old process.
                # accept() is the first invocation of the newly installed code.
                WarpUpgrade(self,state).apply()
                ClusterUpgrade(self,state).accept()
                self.install_quick_unit(state)
                self.adopt_slot_timer(state)
                self.install_rotation_order(state)
                self.check_bridge(state)
                if time.time()>=state['deadline']: raise TimeoutError('Истекло время проверки обновления')
                if not self.protected_matches(state): raise ValueError('Изменились защищённые настройки')
            except BaseException:
                self._rollback(identifier)
                raise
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
    def adapter(self, expected):
        import urllib.request
        unit = ClusterUpgrade.unit
        cfg = json.loads(Path('/etc/dkbox2/cluster-console.json').read_bytes())
        key = Path('/etc/dkbox2/cluster-health.key').read_text().strip()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        request = urllib.request.Request('http://127.0.0.1:2098/_dkbox/replica-health',
                                         headers={'Authorization':'Bearer '+key})
        for attempt in range(10):
            try:
                pid = int(self.run('systemctl','show',unit,'-p','MainPID','--value'))
                if pid>1 and sha(Path('/proc')/str(pid)/'exe')==expected:
                    with opener.open(request,timeout=2) as response:
                        if json.load(response)['node']==cfg['node']:
                            return
            except (OSError,ValueError,KeyError,subprocess.SubprocessError):
                pass
            time.sleep(.5)
        raise RuntimeError('Адаптер подписок не подтвердил версию и готовность')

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

    def completed_timer(self,name):
        # A systemd-run rollback timer vanishes on stop. A previous updater
        # may already have journalled it as if it were a permanent unit.
        match=re.fullmatch(r'dkbox2-(connection|config)-([0-9a-f]{32})\.timer',name)
        if not match:return False
        kind,token=match.groups()
        folder='connection-transactions' if kind=='connection' else 'transactions'
        path=Path('/var/lib/dkbox2')/folder/token/'state.json'
        if json.loads(path.read_bytes())['state'] not in ('committed','rolled_back'):
            raise ValueError('Изменение ожидает подтверждения или отката: '+name)
        return True

    def capture(self):
        result={'timers':[],'services':[]}
        raw=self.run('systemctl','list-units','--state=active','--no-legend','--plain','--no-pager')
        for line in raw.splitlines():
            name=line.split()[0]
            if not re.fullmatch(r'dkbox[a-zA-Z0-9_.@-]+\.(service|timer)',name): continue
            if name.startswith('dkbox2-runtime-update'): continue
            if name.endswith('.timer'):
                if self.completed_timer(name):continue
                if self.run('systemctl','show',name,'--property=Transient','--value').strip()!='no':
                    raise ValueError('Дождитесь завершения временной задачи: '+name)
                result['timers'].append(name)
            else:
                command=self.run('systemctl','show',name,'--property=ExecStart','--value')
                if '/opt/dkbox2/' in command or '/usr/local/lib/dkbox-guard/' in command:
                    if self.run('systemctl','show',name,'--property=Type','--value').strip()=='oneshot':
                        raise ValueError('Фоновая задача выполняется; повторите после завершения: '+name)
                    result['services'].append(name)
        return result

    def bridge_identity(self):
        name='dkbox2-warp-links.service'
        fields='FragmentPath,DropInPaths,NeedDaemonReload,ActiveState,MainPID,InvocationID'
        raw=self.run('systemctl','show',name,'-p',fields)
        props=dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
        if (props.get('FragmentPath')!='/etc/systemd/system/'+name or props.get('DropInPaths')!=''
                or props.get('NeedDaemonReload')!='no' or props.get('ActiveState')!='active'
                or int(props.get('MainPID','0'))<=1 or not props.get('InvocationID')):
            raise ValueError('Проверьте состояние и настройки моста WARP')
        return [props['MainPID'],props['InvocationID']]

    def pause(self,state):
        for name in state['timers']: self.run('systemctl','stop',name)
        # A newly started managed job must finish before changing its modules.
        current=self.capture()
        extra=set(current['services'])-set(state['services'])
        if state.get('bridge'):
            if 'dkbox2-warp-links.service' not in extra or self.bridge_identity()!=state['bridge']:
                raise ValueError('Состояние моста WARP изменилось')
            extra.remove('dkbox2-warp-links.service')
        if extra:raise ValueError('Service set changed during preparation')
        for name in state['services']:self.run('systemctl','stop',name)

    def activate(self,state):
        self.run('systemctl','daemon-reload')
        for name in state['services']:
            self.run('systemctl','restart',name)
            self.run('systemctl','is-active','--quiet',name)
        for name in state['timers']:
            if not self.completed_timer(name):self.run('systemctl','start',name)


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
                    else updater.prepare(Path(tmp)/'tree',manifest,package))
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
