#!/usr/bin/env python3
"""Bounded, deduplicated minute aggregates; never an enforcement data source."""
import collections
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import time

NAME = 'statistics.sqlite3'
DAYS = 31
MAX_ROWS = 200000
MAX_SCAN = 200000
MAX_BYTES = 96 * 1024 * 1024


def connect(root, readonly=False):
    path = Path(root) / NAME
    if readonly:
        return sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=2)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=2)
    os.chmod(path, 0o600)
    db.execute('PRAGMA cache_size=-2048')
    db.execute('PRAGMA journal_mode=DELETE')
    db.execute('PRAGMA max_page_count=24576')
    db.executescript('''
      CREATE TABLE IF NOT EXISTS seen(source TEXT, key TEXT, stamp INTEGER, n INTEGER,
        PRIMARY KEY(source,key));
      CREATE INDEX IF NOT EXISTS seen_age ON seen(stamp);
      CREATE TABLE IF NOT EXISTS totals(bucket INTEGER, kind TEXT, address TEXT, n INTEGER,
        PRIMARY KEY(bucket,kind,address));
      CREATE TABLE IF NOT EXISTS ticks(stamp INTEGER PRIMARY KEY, healthy INTEGER);
      CREATE TABLE IF NOT EXISTS release_context(key TEXT PRIMARY KEY, stamp INTEGER, kind TEXT, n INTEGER);
      CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
    ''')
    return db


def meta(db, key, default=None):
    row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
    return json.loads(row[0]) if row else default


def put(db, key, value):
    db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (key, json.dumps(value)))


def rows(path):
    if not path.is_file():
        return
    read = 0
    with path.open('rb') as stream:
        for line in stream:
            read += len(line)
            if read > 64 * 1024 * 1024 or len(line) > 1024 * 1024:
                raise ValueError('Журнал превышает лимит чтения статистики')
            if line.strip():
                try:
                    yield json.loads(line)
                except ValueError:
                    yield {}


def update(engine, policy, root, healthy=True, now=None, history=None):
    """Re-reading/pruning/reformatting a journal never counts a record twice.

    Duplicate identical rows retain their multiplicity. Seen hashes live as long
    as aggregates, so removing raw logs cannot erase totals or replay old rows.
    """
    started = time.monotonic()
    now = int(time.time() if now is None else now)
    cutoff = now - DAYS * 86400
    history = engine.fail2ban_history(720) if history is None else history
    db = connect(root)
    invalid = 0
    streams = [('events', rows(Path(root) / 'events.jsonl')),
               ('decisions', rows(Path(root) / 'decision-history.jsonl')),
               ('fail2ban', iter(history['events']))]
    try:
        with db:
            put(db, 'started_at', meta(db, 'started_at', now))
            lower = max(cutoff, meta(db, 'limited_since', cutoff))
            for source, stream in streams:
                occurrences = collections.Counter()
                for row in stream:
                    try:
                        stamp = int(engine.parse_timestamp(row['timestamp']).timestamp())
                        if not lower <= stamp <= now:
                            continue
                        kind = None
                        if source == 'events':
                            kind = ('ssh' if row.get('kind') == 'auth' and row.get('outcome') == 'failed'
                                    else 'web' if engine.web_probe_category(row) else None)
                        elif source == 'fail2ban':
                            if row.get('module') not in ('sshd', engine.WEB_JAIL):
                                continue
                            kind = {'ban': 'ban', 'unban': 'released_unknown'}.get(row.get('decision'))
                        elif row.get('enforcement') == 'applied':
                            if row.get('decision') in ('temporary-ban', 'permanent-ban'):
                                kind = 'ban'
                            elif row.get('decision') == 'automatic-unban' and row.get('reason') == 'expired':
                                kind = 'expired'
                        if not kind:
                            continue
                        address = str(ipaddress.ip_network(row.get('remote_ip') or row.get('target'), strict=False))
                        identity = {k:v for k,v in row.items() if k != 'release_context'}
                        key = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                        occurrences[key] += 1
                        if len(occurrences) > MAX_SCAN:
                            raise RuntimeError('Слишком много записей для одного цикла статистики')
                        old = db.execute('SELECT n FROM seen WHERE source=? AND key=?', (source, key)).fetchone()
                        old = old[0] if old else 0
                        context = row.get('release_context')
                        if source == 'fail2ban' and kind == 'released_unknown' and context in {'service-stop','executor-error'}:
                            db.execute('INSERT OR REPLACE INTO release_context VALUES (?,?,?,?)',
                                       (key, stamp, context, max(old, occurrences[key])))
                        if occurrences[key] <= old:
                            continue
                        db.execute('INSERT OR REPLACE INTO seen VALUES (?,?,?,?)', (source,key,stamp,occurrences[key]))
                        db.execute('INSERT INTO totals VALUES (?,?,?,1) ON CONFLICT(bucket,kind,address) '
                                   'DO UPDATE SET n=n+1', (stamp // 60 * 60, kind, address))
                    except (ValueError, KeyError, TypeError):
                        invalid += 1
            db.execute('INSERT OR REPLACE INTO ticks VALUES (?,?)', (now, int(healthy and not invalid)))
            for table, column in [('seen','stamp'), ('totals','bucket'), ('ticks','stamp'), ('release_context','stamp')]:
                db.execute(f'DELETE FROM {table} WHERE {column}<?', (cutoff,))
            # Bound row growth; dropping oldest days explicitly shortens coverage.
            while (db.execute('SELECT count(*) FROM seen').fetchone()[0] > MAX_ROWS
                   or db.execute('SELECT count(*) FROM totals').fetchone()[0] > MAX_ROWS):
                oldest = db.execute('SELECT min(bucket) FROM totals').fetchone()[0]
                if oldest is None:
                    break
                lower = (oldest // 86400 + 1) * 86400
                db.execute('DELETE FROM totals WHERE bucket<?', (lower,))
                db.execute('DELETE FROM seen WHERE stamp<?', (lower,))
                db.execute('DELETE FROM release_context WHERE stamp<?', (lower,))
                put(db, 'limited_since', lower)
            put(db, 'updated_at', now)
            put(db, 'invalid_records', invalid)
            put(db, 'executor_history_complete', history['complete'])
        # Reclaim disk periodically, not on every menu entry or collection tick.
        if now - meta(db, 'vacuum_at', 0) >= 86400:
            db.execute('VACUUM')
            with db:
                put(db, 'vacuum_at', now)
        return {'updated_at': now, 'bytes': (Path(root)/NAME).stat().st_size,
                'retention_days': DAYS, 'max_bytes': MAX_BYTES,
                'invalid_records': invalid, 'elapsed_ms': round((time.monotonic()-started)*1000)}
    finally:
        for _,stream in streams:
            if hasattr(stream,'close'): stream.close()
        db.close()


def report(engine, policy, root, hours, now=None):
    now = int(time.time() if now is None else now)
    # Whole minute buckets, documented resolution; no summation of daily unique IP counts.
    lower = (now - hours * 3600) // 60 * 60
    db = connect(root, True)
    try:
        db.execute('BEGIN')
        protected = engine.networks([*policy['trusted']['allow_cidrs'], *policy['trusted']['management_cidrs'],
                                     *policy['inline_lists']['allow_cidrs']])
        addresses = {'ssh': set(), 'web': set()}
        totals = collections.Counter()
        for kind,address,n in db.execute('SELECT kind,address,sum(n) FROM totals WHERE bucket>=? AND bucket<=? '
                                          'GROUP BY kind,address', (lower,now)):
            if kind in addresses:
                ip = ipaddress.ip_network(address).network_address
                if engine.contains(ip, protected):
                    continue
                addresses[kind].add(address)
            totals[kind] += n
        start = meta(db, 'started_at', now)
        limited = meta(db, 'limited_since', 0)
        previous = max(lower, start, limited)
        gaps = 0
        intervals = []
        for stamp,healthy in db.execute('SELECT stamp,healthy FROM ticks WHERE stamp>=? AND stamp<=? ORDER BY stamp', (previous,now)):
            if stamp - previous > 180 or not healthy:
                gaps += 1
                intervals.append((previous, stamp))
            previous = stamp
        if now - previous > 180:
            gaps += 1
            intervals.append((previous, now))
        updated = meta(db, 'updated_at', 0)
        contexts = collections.Counter()
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='release_context'").fetchone():
            for kind,n in db.execute('SELECT kind,sum(n) FROM release_context WHERE stamp>=? AND stamp<=? GROUP BY kind', (lower,now)):
                contexts[kind] = n

        return {'counts': {k:len(v) for k,v in addresses.items()},
                'events': {k:totals[k] for k in addresses}, 'scope': 'persistent-aggregates',
                'journal_present': True, 'invalid_records': meta(db,'invalid_records',0),
                'collection_continuity_verified': start <= lower and limited <= lower and not gaps,
                'coverage_started_at': engine.iso(engine.datetime.fromtimestamp(max(start,limited),engine.timezone.utc)),
                'gap_intervals': [{'from':engine.iso(engine.datetime.fromtimestamp(a,engine.timezone.utc)), 'to':engine.iso(engine.datetime.fromtimestamp(b,engine.timezone.utc))} for a,b in intervals[-3:]],
                'gaps': gaps, 'resolution_seconds': 60, 'updated_at': updated,
                'new_bans': totals['ban'], 'expired_confirmed': totals['expired'],
                'released_unknown': max(0, totals['released_unknown'] - sum(contexts.values())),
                'release_log_records': totals['released_unknown'],
                'release_during_stop': contexts['service-stop'],
                'release_executor_errors': contexts['executor-error'],
                'history_complete': meta(db,'executor_history_complete',False),
                'storage_bytes': (Path(root)/NAME).stat().st_size, 'retention_days': DAYS,
                'fresh': 0 <= now-updated <= 180}
    finally:
        db.close()
