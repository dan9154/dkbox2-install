"""Add signed updater to an existing native installation without replacing it.

Only updater-owned new files are installed. Existing configuration, runtime,
receipts, trust and SSH are never replaced. Interrupted additive installation
is resumed from a durable hash ledger; conflicting changes fail closed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import release_bundle
from runtime_update import Updater, atomic, dump, sha


class System:
    def enable(self):
        for args in (['daemon-reload'], ['enable', '--now', 'dkbox2-runtime-update-recovery.timer'],
                     ['is-active', '--quiet', 'dkbox2-runtime-update-recovery.timer']):
            subprocess.run(['systemctl', *args], check=True, capture_output=True, timeout=30)


def safe(updater, absolute):
    p = updater.path(absolute)
    current = updater.prefix
    for part in p.relative_to(updater.prefix).parts:
        current /= part
        if current.is_symlink():
            raise ValueError('Symlink in updater path: ' + absolute)
    return p


def install(tree, manifest, trusted_key, repository, updater=None, system=None):
    """Caller has verified the signed tree; CLI always re-verifies the package."""
    u = updater or Updater()
    system = system or System()
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository):
        raise ValueError('Invalid repository')
    tree = Path(tree)
    key = Path(trusted_key).read_bytes()
    if (tree/'config/release-signing.pub').read_bytes() != key:
        raise ValueError('Package key differs from trusted bootstrap key')
    with u.lock():
        u.idle()
        if not safe(u, '/etc/dkbox2/management.json').is_file() or not safe(u, '/opt/dkbox2/scripts/management_ui.py').is_file():
            raise ValueError('Existing native DKBOX management installation required')
        for old in ('/etc/x-ui', '/usr/local/x-ui'):
            if u.path(old).exists():
                raise ValueError('Legacy 3x-ui installation requires a separate migration')
        if u.receipt.exists() and json.loads(u.receipt.read_text())['sequence'] > manifest['sequence']:
            raise ValueError('Bootstrap release older than installed runtime')
        # A complete immutable signed source tree keeps dependency resolution
        # independent of the old runtime. None of its service installers run.
        prefix = '/usr/local/lib/dkbox2-updater/bootstrap-' + manifest['archive_sha256']
        writes = {}
        for row in manifest['files']:
            raw = (tree/row['path']).read_bytes()
            if hashlib.sha256(raw).hexdigest() != row['sha256']:
                raise ValueError('Verified source changed')
            writes[prefix+'/'+row['path']] = (raw, 0o600)
        writes['/etc/dkbox2-update/release.pub'] = (key, 0o600)
        source = safe(u, '/etc/dkbox2-update/source.json')
        if source.exists():
            if json.loads(source.read_text()) != {'repository': repository}:
                raise ValueError('Existing update source differs; not replacing it')
        else:
            writes['/etc/dkbox2-update/source.json'] = ((json.dumps({'repository': repository})+'\n').encode(), 0o600)
        engine = '/usr/local/lib/dkbox2-updater/runtime_update.py'
        if not safe(u, engine).exists():
            writes[engine] = ((tree/'scripts/runtime_update.py').read_bytes(), 0o600)
        else:
            # Preserve accepted recovery. Do not silently adopt unrelated code.
            expected = (tree/'scripts/runtime_update.py').read_bytes()
            installed = u.root/'scripts/runtime_update.py'
            receipt = json.loads(u.receipt.read_text()) if u.receipt.exists() else {}
            rows = receipt.get('files', {})
            record = rows.get('/opt/dkbox2/scripts/runtime_update.py', {})
            if safe(u, engine).read_bytes() != expected and not (
                installed.is_file() and sha(safe(u, engine)) == sha(installed) == record.get('sha256')
            ):
                raise ValueError('Unknown existing recovery engine; refusing replacement')
        for suffix in ('service', 'timer'):
            name = 'dkbox2-runtime-update-recovery.'+suffix
            writes['/etc/systemd/system/'+name] = ((tree/'templates'/name).read_bytes(), 0o644)
        launcher = ('#!/bin/sh\n# DKBOX signed update bootstrap\n'
                    'if [ -f /opt/dkbox2/scripts/runtime_update_entry.py ]; then\n'
                    '  exec python3 /opt/dkbox2/scripts/runtime_update_entry.py "$@"\nfi\n'
                    'exec python3 '+prefix+'/scripts/runtime_update_entry.py "$@"\n').encode()
        target = '/usr/local/bin/dkbox2-update'
        # Once present, the launcher keeps its original fallback; its normal
        # target advances with accepted runtime packages. No command clobbering.
        if not safe(u, target).exists():
            writes[target] = (launcher, 0o755)
        else:
            marker = u.path('/var/lib/dkbox2/runtime-updates/onboarding-launcher.sha256')
            prior = u.path('/var/lib/dkbox2/runtime-updates/onboarding.json')
            pending = json.loads(prior.read_text()) if prior.is_file() else {}
            resumable = (pending.get('state') == 'installing' and
                         pending.get('archive') == manifest['archive_sha256'] and
                         pending.get('files', {}).get(target) == sha(safe(u, target)))
            if not resumable and (not marker.is_file() or marker.read_text().strip() != sha(safe(u, target))):
                raise ValueError('Existing dkbox2-update command is not owned by onboarding')
            writes[target] = (safe(u, target).read_bytes(), 0o755)
        ledger = safe(u, '/var/lib/dkbox2/runtime-updates/onboarding.json')
        if ledger.exists():
            previous = json.loads(ledger.read_text())
            if previous['state'] != 'installed' and previous['archive'] != manifest['archive_sha256']:
                raise ValueError('Resume interrupted onboarding with the same signed release')
        # Preflight every target before the first write. Resume never overwrites
        # data, including an independently changed partially installed file.
        for name, (raw, mode) in writes.items():
            p = safe(u, name)
            if p.exists() and (not p.is_file() or p.read_bytes() != raw):
                raise ValueError('Existing updater file differs: '+name)
        dump(ledger, {'state': 'installing', 'archive': manifest['archive_sha256'],
                      'files': {n: hashlib.sha256(v[0]).hexdigest() for n,v in writes.items()}})
        for name, (raw, mode) in writes.items():
            p = safe(u, name)
            if not p.exists():
                atomic(p, raw, mode)
        marker = safe(u, '/var/lib/dkbox2/runtime-updates/onboarding-launcher.sha256')
        if not marker.exists():
            atomic(marker, (sha(safe(u, target))+'\n').encode())
        system.enable()  # only the independent recovery timer; never VPN services
        dump(ledger, {'state': 'installed', 'archive': manifest['archive_sha256']})
    # Registration is separately atomic and retryable. If it fails, the updater
    # remains usable, with no runtime changes and no false release receipt.
    if not u.receipt.exists():
        u.enrol(tree, manifest, allow_local=True)
    return {'updater_installed': True, 'runtime_changed': False,
            'registered': u.receipt.exists(), 'command': 'dkbox2-update'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--package', required=True, type=Path)
    p.add_argument('--trusted-key', required=True, type=Path)
    p.add_argument('--repository', required=True)
    args = p.parse_args()
    if os.geteuid() != 0:
        raise PermissionError('root required')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='dkbox-onboard-') as name:
        tree = Path(name)/'tree'
        metadata_path = Path(name)/'release.json'
        with (args.package/'release.json').open('rb') as stream:
            metadata_path.write_bytes(stream.read(release_bundle.MAX_MANIFEST+1))
        release_bundle.stage(args.package/'dkbox2.tar.gz', metadata_path,
                             args.package/'release.sig', args.trusted_key, tree)
        # stage snapshots inputs internally; use metadata captured before staging
        # via a private copy so registration uses exactly that verified manifest.
        manifest = release_bundle.metadata(metadata_path.read_bytes())
        print(json.dumps(install(tree, manifest, args.trusted_key, args.repository)))


if __name__ == '__main__':
    main()
