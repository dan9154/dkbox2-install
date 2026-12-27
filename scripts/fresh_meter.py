"""Seed the primary ledger only for the fresh installer's six new profiles."""
import json
import os
from pathlib import Path
import subprocess

import ingress_meter as meter
from fresh_transports import TRANSPORTS
from ingress_seats import APPROVED, ROSTER
from live_rekey import requires_manifest

TIMER = 'dkbox2-ingress-sample.timer'
ENTRY = 'ingress_recorder.py'
BASE = APPROVED.parent


def manifest(node, profiles, config):
    labels = {'owner-' + t + '@dkbox' for t in ('raw', *TRANSPORTS)}
    inventory = meter.inventory(config)
    if len(profiles) != len(labels) or len(inventory['inputs']) != len(labels):
        raise ValueError('Expected only the fresh owner profiles')
    plan = {}
    for profile in profiles:
        proxy, = [o for o in profile['outbounds'] if o.get('protocol') == 'vless']
        peer, = proxy['settings']['vnext']
        user, = peer['users']
        if not user['id']:
            raise ValueError('Empty profile identity')
        plan[meter.digest(user['id'])] = meter.digest('owner')
    if set(meter.bind(config, plan)) != labels:
        raise ValueError('Fresh profile and listener mismatch')
    return dict(plan=plan, source=node + '-main',
                config=meter.digest(json.dumps(config, sort_keys=True)))


def launcher(root):
    # Keep mutable data outside the signed tree. Load the updated code on each tick.
    return f"""import sys, os, json
from pathlib import Path
sys.path[:0] = [{str(root)!r}, {str(root / 'scripts')!r}]
from scripts import ingress_recorder
import ingress_meter
os.umask(0o077)
if sys.argv[1:] not in ([], ['--warp-tests']):
    raise SystemExit('Unknown meter')
try:
    print(json.dumps(ingress_recorder.record(ingress_meter, Path(__file__).parent, bool(sys.argv[1:]))))
except Exception:
    raise SystemExit('Сбор пропущен. Проверьте карту входов и состояние Xray.') from None
"""


def control(*args):
    subprocess.run(['systemctl', *args], check=True, capture_output=True, timeout=40)


def bootstrap(node, profiles, backup, root, base=BASE, roster=ROSTER):
    if requires_manifest(base/'approved.json', roster):
        raise ValueError('Refusing to replace existing accounting state')
    epoch, config = meter.running()
    pin = manifest(node, profiles, config)
    install(pin, epoch, backup, root, base)


def install(pin, epoch, backup, root, base, before_publish=None):
    """Stage an initial reading, then publish only previously absent files."""
    work = backup/'meter'
    work.mkdir(mode=0o700)
    for name, body in [(ENTRY, launcher(root)), ('approved.json', json.dumps(pin))]:
        (work/name).write_text(body, encoding='utf-8')
        (work/name).chmod(0o600)
    result = subprocess.run(['/usr/bin/python3', '-IB', str(work/ENTRY)],
                            check=True, capture_output=True, timeout=30)
    if json.loads(result.stdout)['approved'] != len(pin['plan']) or meter.running()[0] != epoch:
        raise ValueError('Fresh meter baseline changed')
    if before_publish:
        before_publish(work)
    base.mkdir(mode=0o700, exist_ok=True)
    if base.is_symlink() or base.stat().st_uid != os.geteuid() or base.stat().st_mode & 0o077:
        raise ValueError('Unsafe meter directory')
    # Same filesystem, no replacement. Publish the approval last.
    for name in (ENTRY, 'observed.db', 'approved.json'):
        if name == 'observed.db':
            (work/'ledger-inode').write_text(str((work/name).stat().st_ino))
        os.link(work/name, base/name)
        if name == 'observed.db':
            (work/name).unlink()
    control('enable', '--now', TIMER)
    control('is-active', '--quiet', TIMER)


def rollback(backup, base=BASE):
    work = backup/'meter'
    def ours(name):
        path = base/name
        return (not path.is_symlink() and path.is_file() and (work/name).is_file()
                and path.samefile(work/name))
    if not ours(ENTRY):
        return
    if ours('approved.json'):
        control('disable', '--now', TIMER)
        control('stop', 'dkbox2-ingress-sample.service')
        (base/'approved.json').unlink()
    elif (base/'approved.json').exists():
        raise ValueError('Preserve changed accounting state')
    stamp = work/'ledger-inode'
    ledger = base/'observed.db'
    if (stamp.exists() and not ledger.is_symlink() and ledger.is_file()
            and ledger.stat().st_ino == int(stamp.read_text())):
        if ours('observed.db'):
            ledger.unlink()
        for suffix in ('', '-wal', '-shm'):
            name = 'observed.db' + suffix
            if (base/name).exists():
                (base/name).rename(work/name)
    (base/ENTRY).unlink()
