"""One-time accounting enrollment after a confirmed runtime upgrade.

Use the existing pinned handover channel. The ordinary sync never exports the
inventory. A separate bounded request is made only while a meter is missing.
"""
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import time

import fresh_meter as fresh
import ingress_meter as meter
import runtime_update as update

BASE = fresh.BASE
PENDING = Path('/var/lib/dkbox2/meter-enrollment')
TIMER = Path('/etc/systemd/system/timers.target.wants') / fresh.TIMER
HEX = re.compile('[0-9a-f]{64}')


def verified(up):
    up.idle()
    receipt = json.loads(up.receipt.read_bytes())
    for name in ('meter_enrollment', 'account_sync', 'fresh_meter', 'ingress_meter',
                 'ingress_usage', 'ingress_recorder', 'ingress_history'):
        check_file(up, receipt, '/opt/dkbox2/scripts/' + name + '.py')
    for ext in ('.timer', '.service'):
        check_file(up, receipt, '/etc/systemd/system/dkbox2-ingress-sample' + ext)
    return receipt


def check_file(up, receipt, name):
    if update.sha(up.safe(name)) != receipt['files'][name]['sha256']:
        raise ValueError('Unverified collector')


def stable(c, state):
    from cluster_election import probe
    current, journal, frozen = probe(c)
    if (frozen or journal.get('vote') or current != state or c['node'] not in state['members']
            or state['primary'] not in state['members'] or not 1 <= len(state['members']) <= 7):
        raise ValueError('Membership changing')


def profiles(rows):
    result = {}
    seen = set()
    for path, response in rows:
        if not HEX.fullmatch(path) or path in result:
            raise ValueError('Invalid subscription')
        ids = []
        for profile in json.loads(json.loads(response)['variants']['json']['body']):
            proxy, = [o for o in profile['outbounds'] if o.get('protocol') == 'vless']
            peer, = proxy['settings']['vnext']
            user, = peer['users']
            key = meter.digest(user['id'])
            if not user['id'] or key in seen:
                raise ValueError('Shared credential')
            seen.add(key)
            ids.append(key)
        result[path] = sorted(ids)
    if not seen:
        raise ValueError('No published credentials')
    return result


def identities(subs, owner, users, links):
    people = {meter.digest(owner['path']): meter.digest('owner')}
    for row in users:
        if row['enabled']:
            path, uid = meter.digest(row['path']), meter.digest(row['id'])
            if (not row['id'] or uid in people.values() or path in people
                    or links.get(path, {}).get('meter', uid) != uid):
                raise ValueError('Conflicting account')
            people[path] = uid
    if people.keys() != subs.keys():
        raise ValueError('Registry and subscriptions differ')
    return {key: people[path] for path, keys in subs.items() for key in keys}


def report(c, state):
    import account_sync
    import cluster_users
    verified(update.Updater())
    stable(c, state)
    with closing(sqlite3.connect(Path(c['database']).as_uri()+'?mode=ro', uri=True, timeout=1)) as db:
        subs = profiles(db.execute('SELECT path_hash,response FROM subscription_responses'))
    node = c['node']
    data = dict(node=node, snapshot=meter.digest(json.dumps([state, subs], sort_keys=True)),
                issued=meter.digest(json.dumps(sorted(k for row in subs.values() for k in row))),
                inventory=meter.inventory(meter.running()[1]))
    if node == state['primary']:
        data['subjects'] = identities(subs, cluster_users.owner_state(Path('/etc/dkbox-xray')),
                                      cluster_users.read_registry()['users'],
                                      (account_sync.policy() or {}).get('links', {}))
    stable(c, state)
    return data


def plan_for(node, state, reports, config):
    if set(state['members']) != reports.keys():
        raise ValueError('Incomplete round')
    inventory = {}
    for peer, data in reports.items():
        if data['node'] != peer or data['snapshot'] != reports[node]['snapshot']:
            raise ValueError('Different replicas')
        item = data['inventory']
        for field in ('inputs', 'transit'):
            values = item[field]
            if (not isinstance(values, list) or len(values) != len(set(values))
                    or not all(HEX.fullmatch(v) for v in values)):
                raise ValueError('Invalid inventory')
        inventory[peer] = item
    subjects = reports[state['primary']]['subjects']
    if (not subjects or meter.digest(json.dumps(sorted(subjects))) != reports[node]['issued']
            or any(not HEX.fullmatch(v) for v in subjects.values())):
        raise ValueError('Missing subjects')
    plans, issues = meter.plans(subjects, inventory)
    if any(issues.values()) or meter.inventory(config) != inventory[node]:
        raise ValueError('Missing, ambiguous or transit credential')
    plan = plans[node]
    labels = meter.bind(config, plan)
    for label, uid in labels.items():
        prefixes = ('owner-', 'managed-') if uid == meter.digest('owner') else ('user-'+uid[:24]+'-',)
        if not label.startswith(prefixes):
            raise ValueError('Unexpected label')
    return dict(plan=plan, source=node+'-main', config=meter.digest(json.dumps(config, sort_keys=True)))


def pristine(node, state, config):
    """Allow only sync data from other members, never traces of a local meter."""
    roster = fresh.ROSTER
    if (roster.is_symlink() or not roster.is_file() or roster.stat().st_mode & 0o077
            or json.loads(roster.read_bytes()) != 'cluster' or TIMER.is_symlink() or TIMER.exists()):
        return False
    if BASE.is_symlink():
        return False
    if not BASE.exists():
        return True
    if BASE.stat().st_uid != os.geteuid() or BASE.stat().st_mode & 0o077:
        return False
    files = {p.name for p in BASE.iterdir()}
    if not files or files - {'coverage.json', 'history.db', 'history.db-wal', 'history.db-shm'}:
        return False
    for name in files:
        p = BASE/name
        if p.is_symlink() or not p.is_file() or p.stat().st_uid != os.geteuid() or p.stat().st_mode & 0o077:
            return False
    if 'coverage.json' in files:
        from usage_coverage import validate
        obj = json.loads((BASE/'coverage.json').read_bytes())
        if (set(obj) != {'epoch','at','members','plan'} or obj['epoch'] != state['epoch']
                or obj['members'] != sorted(state['members']) or type(obj['at']) is not int
                or set(validate(obj['plan'])).intersection(meter.inventory(config)['inputs'])):
            return False
    if files - {'coverage.json'}:
        with closing(sqlite3.connect((BASE/'history.db').as_uri()+'?mode=ro', uri=True, timeout=1)) as db:
            origins = {n for n, in db.execute('SELECT node FROM meters')}
            if not origins or not origins <= set(state['members']) - {node}:
                return False
    return True


@contextmanager
def locked(up):
    import fcntl
    # The updater may itself be waiting for systemd. Retry on the next tick.
    with up.path('/var/lib/dkbox2/transactions/.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def install(pin, epoch, root, validate):
    import ingress_history
    def before_publish(work):
        with closing(sqlite3.connect(work/'observed.db')) as db:
            ingress_history.snapshot(db)
        validate()

    PENDING.mkdir(mode=0o700)
    try:
        fresh.install(pin, epoch, PENDING, root, BASE, before_publish)
        validate()
        (PENDING/'complete').touch(mode=0o600)
    except Exception:
        undo()
        raise


def undo():
    fresh.rollback(PENDING, BASE)
    PENDING.rename(PENDING.with_name(PENDING.name+'-aborted-'+str(time.time_ns())))


def enroll(c, state):
    from account_sync import MAX_BYTES
    from cluster_menu import remote_args
    up = update.Updater()
    if (PENDING/'complete').exists() or (not PENDING.exists() and (BASE/'approved.json').exists()):
        return None
    if not up.receipt.exists():
        return None
    node = c['node']
    with locked(up):
        receipt = verified(up)
        if not any(s['state'] == 'committed' and s['new_receipt'] == receipt for s in up.stages()):
            return None
        stable(c, state)
        if PENDING.exists():
            if PENDING.is_symlink() or (PENDING/'complete').exists():
                return None
            undo()
        if not pristine(node, state, meter.running()[1]):
            return 'preserved'
    reports = {}
    for peer in state['members']:
        if peer == node:
            continue
        cmd = remote_args(c, peer, 'handover')
        cmd[-1] = 'handover-account-snapshot'
        result = subprocess.run(cmd, input=b'meter-v1', capture_output=True, timeout=10, check=True)
        if len(result.stdout) > MAX_BYTES:
            raise ValueError('Oversize')
        reports[peer] = json.loads(result.stdout)
    with locked(up):
        if PENDING.exists() or verified(up) != receipt:
            return 'deferred'
        reports[node] = report(c, state)
        epoch, config = meter.running()
        if not pristine(node, state, config):
            return 'preserved'
        pin = plan_for(node, state, reports, config)
        def validate():
            if meter.running()[0] != epoch or report(c, state) != reports[node]:
                raise ValueError('Inputs changed')
        install(pin, epoch, up.root, validate)
        return 'enabled:' + str(len(pin['plan']))
