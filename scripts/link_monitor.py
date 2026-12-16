#!/usr/bin/env python3
"""Read-only inter-node reachability history. No Xray or firewall mutations."""
import argparse
import concurrent.futures
from contextlib import closing
import datetime
import errno
import ipaddress
import json
import re
import socket
import sqlite3
import subprocess
import time
from pathlib import Path

CONFIG = Path('/etc/dkbox2/link-monitor.json')
DB = Path('/var/lib/dkbox2-link-monitor/history.sqlite')
RETENTION = 7 * 86400


def targets(config):
    result = config['targets']
    if not 0 <= len(result) <= 16:
        raise ValueError('Expected 0..16 targets')
    seen = set()
    for t in result:
        if not re.fullmatch(r'[a-z0-9-]{1,48}', t['id']) or t['id'] in seen:
            raise ValueError('Invalid or duplicate target ID')
        seen.add(t['id'])
        ipaddress.ip_address(t['ip'])
        if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]', t['host']):
            raise ValueError('Invalid TLS hostname')
    return result


def inventory_targets(inventory, source):
    nodes = inventory['nodes']
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= 9:
        raise ValueError('Invalid inventory size')
    names = [n['node'] for n in nodes]
    if source not in names or len(set(names)) != len(names):
        raise ValueError('Unknown source or duplicate node')
    result = []
    for n in nodes:
        if not re.fullmatch(r'[a-z][a-z0-9-]{0,20}', n['node']):
            raise ValueError('Invalid node name')
        for family in (4, 6):
            value = n.get('ipv'+str(family))
            if not value:
                continue
            if ipaddress.ip_address(value).version != family:
                raise ValueError('Wrong address family')
            if n['node'] != source:
                result.append({'id':n['node']+'-ipv'+str(family),'ip':value,'host':n['site']})
    return {'targets':targets({'targets':result})}


def probe(t):
    ip = ipaddress.ip_address(t['ip'])
    row = {'target': t['id'], 'ts': time.time(), 'state': 'tcp_error',
           'tcp_ms': None, 'tls_ms': None, 'http': None, 'error': None}
    start = time.monotonic()
    try:
        with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET) as s:
            s.settimeout(3)
            s.connect((str(ip), 443))
        row['tcp_ms'] = round((time.monotonic() - start) * 1000, 2)
    except OSError as e:
        row['error'] = type(e).__name__ + ':' + str(e.errno)
        if e.errno in (errno.ENETUNREACH, errno.EAFNOSUPPORT):
            row['state'] = 'no_route'
        return row
    address = '[' + str(ip) + ']' if ip.version == 6 else str(ip)
    try:
        p = subprocess.run(['curl', '-q', '--noproxy', '*', '-6' if ip.version == 6 else '-4',
                            '--resolve', t['host'] + ':443:' + address,
                            '--connect-timeout', '3', '--max-time', '6',
                            '--head', '--silent', '--output', '/dev/null',
                            '--write-out', '%{http_code} %{time_appconnect}',
                            'https://' + t['host'] + '/'], capture_output=True, timeout=8, text=True)
        code, elapsed = p.stdout.split()
        row['http'] = int(code)
        row['tls_ms'] = round(float(elapsed) * 1000, 2) or None
        row['error'] = 'curl:' + str(p.returncode) if p.returncode else None
        row['state'] = ('ok' if 200 <= int(code) < 400 else 'http_error') if not p.returncode else ('tls_error' if p.returncode in (35, 51, 60) else 'https_error')
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        row.update(state='probe_error', error=type(e).__name__)
    return row


def connect(path):
    db = sqlite3.connect(path, timeout=5)
    db.execute('PRAGMA journal_mode=WAL')
    db.executescript('''
        CREATE TABLE IF NOT EXISTS samples (target TEXT, ts REAL, state TEXT,
          tcp_ms REAL, tls_ms REAL, http INTEGER, error TEXT);
        CREATE INDEX IF NOT EXISTS samples_time ON samples(ts);
        CREATE INDEX IF NOT EXISTS samples_target ON samples(target,ts);
        CREATE TABLE IF NOT EXISTS events (target TEXT, ts REAL, previous TEXT, state TEXT);
        CREATE TABLE IF NOT EXISTS latest (target TEXT PRIMARY KEY, ts REAL, state TEXT,
          since REAL, failures INTEGER);
    ''')
    return db


def save(db, rows):
    events = []
    with db:
        for r in rows:
            previous = db.execute('SELECT state,since,failures,ts FROM latest WHERE target=?', (r['target'],)).fetchone()
            # A collection gap cannot establish uninterrupted uptime/downtime.
            gap = previous and r['ts'] - previous[3] > 90
            old = 'stale' if gap else previous[0] if previous else 'unknown'
            changed = old != r['state']
            since = r['ts'] if changed else previous[1]
            failures = (previous[2] if previous and not gap else 0) + 1 if r['state'] != 'ok' else 0
            db.execute('INSERT INTO samples VALUES (?,?,?,?,?,?,?)', tuple(r[k] for k in ('target','ts','state','tcp_ms','tls_ms','http','error')))
            if changed:
                event = (r['target'], r['ts'], old, r['state'])
                db.execute('INSERT INTO events VALUES (?,?,?,?)', event)
                events.append(event)
            db.execute('INSERT OR REPLACE INTO latest VALUES (?,?,?,?,?)', (r['target'],r['ts'],r['state'],since,failures))
        cutoff = time.time() - RETENTION
        db.execute('DELETE FROM samples WHERE ts < ?', (cutoff,))
        db.execute('DELETE FROM events WHERE ts < ?', (cutoff,))
    return events


def snapshot(path, now=None):
    now = time.time() if now is None else now
    if not path.exists():
        return {'targets': [], 'events': [], 'message': 'Измерений пока нет'}
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=5)) as db:
        rows = [dict(target=t, measured_at=ts, state='stale' if not 0 <= now-ts <= 90 else s,
                     last_state=s, since=since, failures=n, age_seconds=round(now-ts))
                for t,ts,s,since,n in db.execute('SELECT * FROM latest ORDER BY target')]
        for r in rows:
            sample = db.execute('SELECT tcp_ms,tls_ms,http FROM samples WHERE target=? ORDER BY ts DESC LIMIT 1', (r['target'],)).fetchone()
            r.update(dict(zip(('tcp_ms','tls_ms','http'),sample or (None,None,None))))
            r['samples_24h'],r['failed_24h'] = db.execute("SELECT count(*),coalesce(sum(state!='ok'),0) FROM samples WHERE target=? AND ts>=?", (r['target'],now-86400)).fetchone()
        events = [dict(target=t,ts=ts,previous=old,state=new) for t,ts,old,new in
                  db.execute('SELECT * FROM events ORDER BY ts DESC LIMIT 20')]
    if path.resolve() == DB.resolve() and CONFIG.exists():
        active={t['id'] for t in targets(json.loads(CONFIG.read_text()))}
        rows=[r for r in rows if r['target'] in active]
        events=[e for e in events if e['target'] in active]
        for missing in sorted(active-{r['target'] for r in rows}):
            rows.append(dict(target=missing,state='unknown',last_state='unknown',age_seconds=None,
                             failures=0,measured_at=None,tcp_ms=None,tls_ms=None,http=None,
                             samples_24h=0,failed_24h=0,since=None))
    return {'targets': rows, 'events': events}


LABELS = {'ok':'🟢 Доступен', 'stale':'⚪ Данные устарели', 'tcp_error':'🔴 Нет TCP-соединения',
          'no_route':'⚪ На исходной VPS нет маршрута этой семьи IP',
          'tls_error':'🔴 Ошибка TLS', 'http_error':'🔴 Ошибка HTTP',
          'https_error':'🔴 Нет ответа HTTPS', 'probe_error':'⚠️ Ошибка проверки', 'unknown':'Начало наблюдения'}


def stamp(ts):
    if ts is None:return 'Ожидание замера'
    return datetime.datetime.fromtimestamp(ts).astimezone().isoformat(timespec='seconds')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--status', action='store_true')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--config', type=Path, default=CONFIG)
    parser.add_argument('--db', type=Path, default=DB)
    args = parser.parse_args()
    if args.status:
        data = snapshot(args.db.resolve())
        if args.json:
            print(json.dumps(data, ensure_ascii=False))
            return
        print('🌐 Межсерверные пути · TCP и HTTPS на 443 · история 7 дней')
        print('Это доступность порта и TLS-сайта, не проверка VLESS или видео.')
        for r in data['targets']:
            print(f"{r['target']}: {LABELS[r['state']]} · {stamp(r['measured_at'])} · {r['age_seconds']} с назад · ошибок подряд: {r['failures']}")
            print(f"  TCP: {r['tcp_ms']} мс · TCP+TLS: {r['tls_ms']} мс · HTTP: {r['http']} · ошибок за 24 ч: {r['failed_24h']}/{r['samples_24h']}")
        print('\nПоследние изменения:')
        for e in data['events']:
            print(f"{stamp(e['ts'])} · {e['target']} · {LABELS[e['previous']]} → {LABELS[e['state']]}")
        if not data['targets']:
            print(data.get('message', 'Нет данных'))
        return
    checks = targets(json.loads(args.config.read_text()))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(probe, checks))
    db = connect(args.db)
    try:
        for event in save(db, rows):
            print(json.dumps(dict(zip(('target','ts','previous','state'),event))), flush=True)
    finally:
        db.close()


if __name__ == '__main__':
    main()
