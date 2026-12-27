"""Planned retirement of the secondary of a pair. Never shrink on a timeout.

Only the local full retirement orchestrator may start this. Its durable
committing decision separates compensation from forward-only recovery.
"""
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time

import account_sync as accounts
import cluster_election as election
import cluster_menu as cluster
import native_transaction as files


@contextmanager
def transition(*, periodic=False):
    """Keep automatic publications and account pulls out of planned changes.

    The interactive preview never owns this lock. Active timer jobs drain
    before the final sync. A tick during a change defers until its next run.
    """
    import fcntl
    import node_retirement_full as full
    full.BASE.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(full.BASE/'.transition',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        if periodic:
            try:fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
                return
        else:
            fcntl.flock(fd,fcntl.LOCK_EX)
        yield True
    finally:
        os.close(fd)


def plan(target):
    if not cluster.CONFIG.exists() and not cluster.CONFIG.is_symlink():
        return None
    c = cluster.settings()
    state, log, frozen = election.probe(c)
    if target not in state['members']:
        return None
    if state['primary'] != c['node'] or target == c['node'] or len(state['members']) != 2:
        raise ValueError('Автоматический вывод из группы доступен только для второй ноды пары')
    check(c, state, log, frozen)
    return dict(term=election.term(state), policy=accounts.fingerprint(accounts.policy()))


def check(c, state, log, frozen):
    import cluster_users
    from device_limits import edit_marker
    from ingress_seats import ROSTER
    if (len(state['members']) != 2 or c['node'] not in state['members'] or
            election.enabled(c) or frozen or any(log.values()) or cluster_users.pending() or
            any(os.path.lexists(p) for p in (edit_marker(c), Path(c['database']).parent/'native-handover.pending'))):
        raise ValueError('Сначала завершите передачу роли, выборы или изменение лимитов')
    cfg = accounts.policy()
    if (not cfg or cfg['registrar'] != '@cluster' or sorted(cfg['voters']) != sorted(state['members']) or
            ROSTER.is_symlink() or ROSTER.exists() and json.loads(ROSTER.read_bytes()) != 'cluster'):
        raise ValueError('Состав группы устройств или IP не совпадает с кластером')
    return cfg


def seats(db, policy, epoch):
    rows = []
    for subject, body in db.execute('SELECT subject,ledger FROM device_ballots ORDER BY subject'):
        ledger = json.loads(body)
        if not 0 < ledger['Epoch'] <= epoch:
            raise ValueError('Неверное поколение журнала устройств')
        rows.append((subject, ledger))
    return election.digest([accounts.fingerprint(policy), rows])


@contextmanager
def policy_lock():
    # Same lock order as device_limits.execute: policy, then SQLite.
    import fcntl
    with (accounts.POLICY.parent/'device-policy.lock').open('a+b') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def held(node):
    """Reply over the authenticated target channel. Never export device IDs."""
    c = cluster.settings()
    with policy_lock(), election.tx(c) as (db, state, log, frozen, _):
        cfg = check(c, state, log, frozen)
        if node != c['node'] or node == state['primary']:
            raise ValueError('Неверная роль выводимой ноды')
        return dict(state=state, seats=seats(db, cfg, state['epoch']))


def proof(op, receipt):
    if (receipt.get('state') != 'held' or receipt.get('node') != op['node'] or
            receipt.get('id') != op['target']['id'] or not receipt.get('pair')):
        raise ValueError('Вторая нода не подтвердила остановку и сохранение мест')
    return receipt['pair']


def journal(db):
    db.execute("""CREATE TABLE IF NOT EXISTS pair_retirement(
        id TEXT PRIMARY KEY, phase TEXT NOT NULL, before_policy BLOB NOT NULL,
        after_policy BLOB NOT NULL, proof TEXT NOT NULL, prepared BLOB)""")


def write_policy(data):
    files.atomic(accounts.POLICY, data)
    fd = os.open(accounts.POLICY.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def compare(op, receipt):
    c = cluster.settings()
    remote = proof(op, receipt)
    with policy_lock(), election.tx(c) as (db, state, log, frozen, _):
        cfg = check(c, state, log, frozen)
        if (state['primary'] != c['node'] or election.term(state) != op['pair']['term'] or
                remote != dict(state=state, seats=seats(db, cfg, state['epoch']))):
            raise ValueError('Перед очисткой не совпали состав, копии подписок или занятые места')


@policy_lock()
def stage(op, receipt):
    c = cluster.settings()
    remote = proof(op, receipt)
    if plan(op['node']) != op['pair']:
        raise ValueError('Состав изменился после предпросмотра')
    with election.tx(c) as (db, state, log, frozen, _):
        cfg = check(c, state, log, frozen)
        before = accounts.POLICY.read_bytes()
        if (state['primary'] != c['node'] or election.term(state) != op['pair']['term'] or
                accounts.fingerprint(cfg) != op['pair']['policy'] or json.loads(before) != cfg or
                remote != dict(state=state, seats=seats(db, cfg, state['epoch']))):
            raise ValueError('Копии подписок или занятые места различаются. Повторите после сверки')
        journal(db)
        after = election.canonical(dict(cfg, voters=[c['node']]))
        db.execute("INSERT INTO pair_retirement VALUES(?, 'pending', ?, ?, ?, NULL)",
                   (op['id'], before, after, election.digest(remote)))
        db.execute('UPDATE cluster_state SET frozen=1 WHERE id=1')
    # A crash on either side of the rename is recoverable from the same DB.
    write_policy(after)


def pending(db, op, state, frozen):
    phase, before, after, expected, prepared = db.execute(
        'SELECT phase,before_policy,after_policy,proof,prepared FROM pair_retirement WHERE id=?',
        (op['id'],)).fetchone()
    if (phase != 'pending' or not frozen or election.term(state) != op['pair']['term'] or
            expected != election.digest(dict(state=state, seats=seats(db, json.loads(before), state['epoch'])))):
        raise ValueError('Состояние вывода изменилось. Нужна проверка журнала')
    return before, after, prepared


@policy_lock()
def rollback(op):
    c = cluster.settings()
    with election.tx(c) as (db, state, _, frozen, _):
        journal(db)
        row = db.execute('SELECT phase FROM pair_retirement WHERE id=?', (op['id'],)).fetchone()
        if not row or row[0] == 'rolled_back':
            return
        before, after, _ = pending(db, op, state, frozen)
        if accounts.POLICY.is_symlink() or accounts.POLICY.read_bytes() not in (before, after):
            raise ValueError('Настройки мест изменились вне мастера')
        write_policy(before)
        db.execute("UPDATE pair_retirement SET phase='rolled_back',prepared=NULL,before_policy=X'',after_policy=X'' WHERE id=?", (op['id'],))
        db.execute('UPDATE cluster_state SET frozen=0 WHERE id=1')


def hold_cleanup(op, batch):
    """Only the local, already verified cleanup may finish inside the freeze.

    Remote management writes stay fenced. Use the same CLI and file locks
    as the regular cleanup dispatcher, including its final HTTPS check.
    """
    c = cluster.settings()
    if (batch['id'] != op['batch'] or batch['node'] != op['node'] or
            batch['state'] != 'awaiting_acceptance' or set(batch['plans']) != {c['node']}):
        raise ValueError('Не подтверждён локальный план очистки')
    with election.tx(c) as (db, state, _, frozen, _):
        _, _, raw = pending(db, op, state, frozen)
        if not raw:
            raise ValueError('Нет новой копии подписок')
    request = dict(operation='hold', id=batch['plans'][c['node']]['operation'])
    result = subprocess.run(['python3', str(Path(__file__).with_name('node_retirement_cleanup.py')),
                             'control', json.dumps(request)], capture_output=True, timeout=390, check=True)
    if json.loads(result.stdout)['state'] != 'held':
        raise ValueError('Не удалось подтвердить очистку')


def prepare_snapshot(op):
    """Use the installed cluster binary to validate and encode the future bundle."""
    c = cluster.settings()
    state, _, frozen = election.probe(c)
    if not frozen or election.term(state) != op['pair']['term']:
        raise ValueError('Нет временной блокировки записи')
    new = dict(state, members=[c['node']], epoch=state['epoch']+1,
               revision=state['revision']+1, snapshot='')
    with tempfile.TemporaryDirectory(dir=Path(c['database']).parent) as tmp:
        path = str(Path(tmp)/'new.db')
        bundle = cluster.export_bundle(c)
        if not bundle['entries']:
            raise ValueError('Нет подписок для публикации')
        cluster.local(dict(c, database=path), 'init', dict(state=new, bundle=bundle))
        with closing(sqlite3.connect(path)) as staging:
            raw = staging.execute('SELECT snapshot FROM cluster_state WHERE id=1').fetchone()[0]
    with election.tx(c) as (db, state, _, frozen, _):
        _, after, _ = pending(db, op, state, frozen)
        if accounts.POLICY.read_bytes() != after:
            raise ValueError('Изменились лимиты')
        db.execute('UPDATE pair_retirement SET prepared=? WHERE id=?', (raw, op['id']))


@policy_lock()
def commit(op):
    if op['state'] != 'committing' or not op.get('target_accepted'):
        raise ValueError('Нет подтверждения окончательного вывода')
    c = cluster.settings()
    with election.tx(c) as (db, state, _, frozen, _):
        row = db.execute('SELECT phase FROM pair_retirement WHERE id=?', (op['id'],)).fetchone()
        if row == ('committed',):
            return
        _, after, raw = pending(db, op, state, frozen)
        if not raw or accounts.POLICY.read_bytes() != after or accounts.POLICY.is_symlink():
            raise ValueError('Не подтверждены новые подписки и лимиты')
        snapshot = json.loads(raw)
        new = snapshot['state']
        if (new['members'] != [c['node']] or new['primary'] != c['node'] or
                new['epoch'] != state['epoch']+1 or new['revision'] != state['revision']+1):
            raise ValueError('Неверное поколение новой группы')
        entries = snapshot['bundle']['entries']
        if not entries:
            raise ValueError('Нет подписок для публикации')
        db.execute('DELETE FROM subscription_responses')
        db.executemany('INSERT INTO subscription_responses(path_hash,response) VALUES(?,?)',
            ((hashlib.sha256(path.encode()).hexdigest(), election.canonical(response)) for path,response in entries.items()))
        for uid, body in db.execute('SELECT subject,ledger FROM device_ballots').fetchall():
            ledger = json.loads(body)
            ledger['Epoch'] = new['epoch']
            db.execute('UPDATE device_ballots SET ledger=? WHERE subject=?', (election.canonical(ledger),uid))
        db.execute('UPDATE cluster_state SET snapshot=?,published_at=?,frozen=0 WHERE id=1', (raw,int(time.time())))
        db.execute("INSERT INTO operations VALUES(?,?,?,?,?)",
                   (op['id'],election.digest(new),'pair-retirement',new['revision'],time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())))
        db.execute("UPDATE pair_retirement SET phase='committed',prepared=NULL,before_policy=X'',after_policy=X'' WHERE id=?", (op['id'],))
