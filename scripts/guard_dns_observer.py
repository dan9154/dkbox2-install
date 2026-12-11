#!/usr/bin/env python3
"""Observe DoH and DoT requests against Guard IP lists; never create a ban."""

import argparse
from bisect import bisect_right
from collections import Counter
from contextlib import closing
import datetime
import ipaddress
import json
import os
from pathlib import Path
import sqlite3


LOG = Path('/var/log/nginx/dkbox2-dns.log')
STATE = Path('/var/lib/dkbox2-dns/guard-observer.sqlite')
SNAPSHOT = Path('/var/lib/dkbox2-dns/guard-observer.json')
GUARD = Path('/var/lib/dkbox-guard')
POLICY = Path('/etc/dkbox-guard/policy.json')
DOT_RECORDS = Path('/var/lib/dkbox2-dns/guard-dot-records.sqlite')
FIELDS = ('requests', 'denied_key', 'rate_limited', 'other_4xx', 'server_errors',
          'client_closed', 'threat_ip', 'government_ip', 'manual_deny_ip',
          'list_unclassified', 'malformed')


def index(cidrs):
    groups = {4: [], 6: []}
    for raw in cidrs:
        net = ipaddress.ip_network(raw, strict=False)
        groups[net.version].append((int(net.network_address), int(net.broadcast_address)))
    result = {}
    for version, ranges in groups.items():
        merged = []
        for start, end in sorted(ranges):
            if merged and start <= merged[-1][1] + 1:
                merged[-1] = merged[-1][0], max(end, merged[-1][1])
            else:
                merged.append((start, end))
        result[version] = ([start for start, _ in merged], [end for _, end in merged])
    return result


def contains(address, networks):
    starts, ends = networks[address.version]
    position = bisect_right(starts, int(address)) - 1
    return position >= 0 and int(address) <= ends[position]


def guard_lists(root=GUARD, policy_path=POLICY):
    groups, transaction = guard_cidrs(root, policy_path)
    return {name: index(cidrs) for name, cidrs in groups.items()}, transaction


def guard_cidrs(root=GUARD, policy_path=POLICY):
    current = json.loads((root / 'lists/current.json').read_text())
    transaction = current['transaction']
    if not isinstance(transaction, str) or Path(transaction).name != transaction:
        raise ValueError('Unsafe Guard list version')
    version = root / 'lists/versions' / transaction
    manifest = json.loads((version / 'manifest.json').read_text())
    groups = {'threat_feeds': [], 'government_networks': [], 'manual_deny': []}
    for source in manifest['sources']:
        module = source.get('module')
        if module not in ('threat_feeds', 'government_networks'):
            continue
        file = source['file']
        if not isinstance(file, str) or Path(file).name != file:
            raise ValueError('Unsafe Guard list file')
        groups[module].extend(line.strip() for line in (version / file).read_text().splitlines()
                              if line.strip() and not line.startswith('#'))
    policy = json.loads(policy_path.read_text())
    groups['manual_deny'].extend(policy.get('inline_lists', {}).get('deny_cidrs', []))
    return groups, transaction


def parse(line, lists):
    parts = line.split()
    if len(parts) == 5:
        stamp, raw_ip, _identity, raw_status, _duration = parts
    elif len(parts) == 4:  # Nginx emits an empty identity for an invalid key.
        stamp, raw_ip, raw_status, _duration = parts
    else:
        return None
    try:
        at = datetime.datetime.fromisoformat(stamp)
        address = ipaddress.ip_address(raw_ip)
        status = int(raw_status)
        if at.tzinfo is None or not 100 <= status <= 599:
            return None
    except ValueError:
        return None
    counts = Counter(requests=1)
    if status == 403:counts['denied_key'] += 1
    elif status == 429:counts['rate_limited'] += 1
    elif status == 499:counts['client_closed'] += 1
    elif 400 <= status < 500:counts['other_4xx'] += 1
    elif status >= 500:counts['server_errors'] += 1
    if lists is not None and not address.is_loopback:
        for name, field in (('threat_feeds', 'threat_ip'),
                            ('government_networks', 'government_ip'),
                            ('manual_deny', 'manual_deny_ip')):
            if contains(address, lists[name]):counts[field] += 1
    elif lists is None and not address.is_loopback:
        counts['list_unclassified'] += 1
    matched = tuple(name for name, field in (('threat', 'threat_ip'),
                     ('government', 'government_ip'), ('manual', 'manual_deny_ip'))
                     if counts[field])
    return at.astimezone(datetime.timezone.utc).strftime('%Y-%m-%dT%H:00:00Z'), counts, raw_ip, matched


def dot_matches(path, lists, since):
    if lists is None or not path.exists():
        return {'status': 'unavailable', 'counts': {}, 'sources': []}
    with closing(sqlite3.connect('file:' + str(path) + '?mode=ro', uri=True, timeout=5)) as db:
        table = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'qr_guard_dot_record_%_v2_records'").fetchone()
        if not table:
            return {'status': 'unavailable', 'counts': {}, 'sources': []}
        # Table name comes from SQLite's schema, never an external parameter.
        name = table[0]
        if not name.replace('_', '').isalnum():
            raise ValueError('Unsafe recorder table')
        rows = db.execute('SELECT client_ip,COUNT(*) FROM "' + name + '" WHERE created_at_ms>=? GROUP BY client_ip',
                          (int(since.timestamp() * 1000),)).fetchall()
    counts = Counter()
    sources = []
    for raw_ip, amount in rows:
        address = ipaddress.ip_address(raw_ip)
        categories = [short for short, full in (('threat', 'threat_feeds'),
                      ('government', 'government_networks'), ('manual', 'manual_deny'))
                      if contains(address, lists[full])]
        if categories:
            counts.update({category: amount for category in categories})
            sources.append({'ip': raw_ip, 'queries': amount, 'lists': categories})
    return {'status': 'ready', 'counts': dict(counts),
            'sources': sorted(sources, key=lambda row: -row['queries'])[:20]}


def collect(log=LOG, state=STATE, snapshot=SNAPSHOT, guard_root=GUARD,
            policy_path=POLICY, dot_records=DOT_RECORDS, sync_status='unknown'):
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    try:
        lists, version = guard_lists(guard_root, policy_path)
        list_status = 'ready'
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        lists, version, list_status = None, None, 'unavailable'
    state.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    with closing(sqlite3.connect(state, timeout=15)) as db, db:
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('CREATE TABLE IF NOT EXISTS cursor (id INTEGER PRIMARY KEY CHECK(id=1), device INTEGER, inode INTEGER, offset INTEGER)')
        db.execute('CREATE TABLE IF NOT EXISTS hourly (hour TEXT PRIMARY KEY, ' +
                   ', '.join(field + ' INTEGER NOT NULL DEFAULT 0' for field in FIELDS) + ')')
        db.execute('CREATE TABLE IF NOT EXISTS matched (hour TEXT NOT NULL, ip TEXT NOT NULL, category TEXT NOT NULL, requests INTEGER NOT NULL, PRIMARY KEY(hour,ip,category))')
        stat = log.stat()
        cursor = db.execute('SELECT device,inode,offset FROM cursor WHERE id=1').fetchone()
        # A new observer starts at the end of the current file. Historical logs
        # are not a complete series after rotations and must not inflate counts.
        offset = (cursor[2] if cursor and cursor[:2] == (stat.st_dev, stat.st_ino)
                  and cursor[2] <= stat.st_size else stat.st_size if cursor is None else 0)
        buckets = {}
        with log.open('rb') as stream:
            stream.seek(offset)
            data = stream.read(2_000_000)
            if data and not data.endswith(b'\n'):
                data, _, _partial = data.rpartition(b'\n')
                data += b'\n' if data else b''
            end = offset + len(data)
        for raw in data.splitlines():
            parsed = parse(raw.decode('utf-8', errors='replace'), lists)
            if parsed is None:
                hour = now[:13] + ':00:00Z'
                buckets.setdefault(hour, Counter())['malformed'] += 1
            else:
                hour, counts, source_ip, categories = parsed
                buckets.setdefault(hour, Counter()).update(counts)
                for category in categories:
                    db.execute('INSERT INTO matched(hour,ip,category,requests) VALUES(?,?,?,1) ON CONFLICT(hour,ip,category) DO UPDATE SET requests=requests+1',
                               (hour, source_ip, category))
        for hour, counts in buckets.items():
            db.execute('INSERT OR IGNORE INTO hourly(hour) VALUES(?)', (hour,))
            db.execute('UPDATE hourly SET ' + ', '.join(field + '=' + field + '+?' for field in FIELDS) +
                       ' WHERE hour=?', tuple(counts[field] for field in FIELDS) + (hour,))
        db.execute('INSERT OR REPLACE INTO cursor(id,device,inode,offset) VALUES(1,?,?,?)',
                   (stat.st_dev, stat.st_ino, end))
        cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=8)).strftime('%Y-%m-%dT%H:00:00Z')
        db.execute('DELETE FROM hourly WHERE hour<?', (cutoff,))
        db.execute('DELETE FROM matched WHERE hour<?', (cutoff,))
        since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=24)).strftime('%Y-%m-%dT%H:00:00Z')
        rows = db.execute('SELECT ' + ','.join('SUM(' + field + ')' for field in FIELDS) +
                          ' FROM hourly WHERE hour>=?', (since,)).fetchone()
        source_rows = db.execute('SELECT ip,category,SUM(requests) FROM matched WHERE hour>=? GROUP BY ip,category ORDER BY SUM(requests) DESC LIMIT 60',
                                 (since,)).fetchall()
    os.chmod(state, 0o600)
    result = {'checked_at': now, 'window': 'last_24h_since_observer_started',
              'list_status': list_status, 'list_version': version,
              'sync_status': sync_status,
              'counts': dict(zip(FIELDS, (value or 0 for value in rows)))}
    sources = {}
    for source_ip, category, amount in source_rows:
        row = sources.setdefault(source_ip, {'ip': source_ip, 'requests': 0, 'lists': []})
        row['requests'] = max(row['requests'], amount)
        row['lists'].append(category)
    result['doh_sources'] = sorted(sources.values(), key=lambda row: -row['requests'])[:20]
    try:
        since_time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=24)
        result['dot'] = dot_matches(dot_records, lists, since_time)
    except (OSError, sqlite3.Error, ValueError):
        result['dot'] = {'status': 'unavailable', 'counts': {}, 'sources': []}
    temp = snapshot.with_name(snapshot.name + '.tmp')
    temp.write_text(json.dumps(result, ensure_ascii=False))
    os.chmod(temp, 0o600)
    os.replace(temp, snapshot)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--log', type=Path, default=LOG)
    parser.add_argument('--state', type=Path, default=STATE)
    parser.add_argument('--snapshot', type=Path, default=SNAPSHOT)
    args = parser.parse_args()
    sync_status = 'ready'
    try:
        from guard_dns_sync import sync
        sync()
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        sync_status = 'error'
    result = collect(args.log, args.state, args.snapshot, sync_status=sync_status)
    print(json.dumps({k: v for k, v in result.items() if k != 'counts'}))
