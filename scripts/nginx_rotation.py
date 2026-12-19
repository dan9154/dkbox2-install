"""One rotation owner per Nginx log on supported Ubuntu hosts."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

GUARD = 'dkbox-web-guard'
DNS = 'dkbox2-dns'
LOGS = {GUARD: ('dkbox-source', 'dkbox-scanners'), DNS: ('dkbox2-dns',)}
# Only replace exact installer outputs. Operator changes require review.
LEGACY = {
    GUARD: 'dd96a40fd47a3bffc4f3b3373476240eb2232733f676ed3a4eb2ae1d541b6d28',
    DNS: 'ac784253086ffd7cb10dcc8325c8c30c0ed6e4bca1400a08790bc8790504cf82',
}


def rule(name):
    # Both files sort before the package's nginx wildcard. Keep 7 private
    # rotations and let nginx continue owning access.log and error.log.
    paths = ' '.join('/var/log/nginx/'+stem+'.log' for stem in LOGS[name])
    return paths + """ {
 daily
 rotate 7
 ignoreduplicates
 missingok
 notifempty
 compress
 delaycompress
 create 0600 www-data root
 sharedscripts
 postrotate
 /usr/sbin/nginx -s reopen
 endscript
}
"""


def validate():
    result = subprocess.run(['/usr/sbin/logrotate', '--debug', '/etc/logrotate.conf'],
                            capture_output=True, text=True, timeout=30, env=dict(os.environ, LC_ALL='C'))
    if result.returncode or 'unknown option' in result.stderr or 'error:' in result.stderr:
        raise RuntimeError('Проверьте правила командой logrotate --debug /etc/logrotate.conf')


def write(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, suffix='.dpkg-new', delete=False) as f:
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)


def configure(*install, directory=Path('/etc/logrotate.d'), backups=Path('/var/backups')):
    changes = {}
    for name in LOGS:
        path = directory/name
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError(f'Нештатный путь {path}')
        if not path.exists() and name not in install:
            continue
        old = path.read_bytes() if path.exists() else None
        new = rule(name).encode()
        if old == new:
            continue
        if old is not None and hashlib.sha256(old).hexdigest() != LEGACY[name]:
            raise ValueError(f'Правила {path} изменены вручную. Нужна проверка')
        changes[path] = (old, new)
    backup = None
    if changes:
        backups.mkdir(parents=True, exist_ok=True)
        backup = Path(tempfile.mkdtemp(prefix='dkbox2-rotation-', dir=backups))
        for path, (old, _) in changes.items():
            if old is not None:
                shutil.copy2(path, backup/path.name)
    applied = []
    try:
        for path, (old, new) in changes.items():
            if path.is_symlink() or (path.read_bytes() if path.exists() else None) != old:
                raise RuntimeError(f'Правила {path} изменились во время установки')
            write(path, new, 0o644)
            applied.append(path)
        validate()
    except BaseException:
        for path in reversed(applied):
            old, new = changes[path]
            if path.is_symlink() or path.read_bytes() != new:
                raise RuntimeError(f'Проверьте изменения {path} и копию {backup}')
            if old is None:
                path.unlink()
            else:
                write(path, old, (backup/path.name).stat().st_mode & 0o777)
        raise
    return backup
