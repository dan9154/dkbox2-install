"""Local Nginx auth_request guard; no passwords, URLs or account codes in state.

Only service-scoped bans. Successful credentials are checked by the real backend.
Anonymous challenges and backend/network errors do not count as bad passwords.
"""
import base64
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

DB = Path('/var/lib/dkbox2-media-guard/state.sqlite')
SERVICES = {'lampac': (9118, '/reqinfo'), 'embedded': (9118, '/ts/settings'), 'torrserver': (9086, '/settings')}
LABELS = {'lampac': 'Lampac', 'embedded': 'Встроенный TorrServer', 'torrserver': 'Отдельный TorrServer'}


class Store:
    def __init__(self, path=DB):
        self.path = path
        self.lock = threading.Lock()
        with self.connect() as c:
            c.executescript('''PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS attempts(service TEXT, ip TEXT, start REAL, count INTEGER,
                  until REAL, strikes INTEGER, updated REAL, PRIMARY KEY(service,ip));
                CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, at REAL, service TEXT, ip TEXT, kind TEXT, until REAL);
                CREATE TABLE IF NOT EXISTS totals(kind TEXT PRIMARY KEY, count INTEGER NOT NULL);
            ''')

    @contextmanager
    def connect(self):
        c = sqlite3.connect(self.path, timeout=3)
        c.row_factory = sqlite3.Row
        try:
            with c:yield c
        finally:c.close()

    def blocked(self, service, ip, now):
        with self.connect() as c:
            row = c.execute('SELECT until FROM attempts WHERE service=? AND ip=?', (service,ip)).fetchone()
            return max(0, int(row['until']-now)+1) if row and row['until']>now else 0

    def failure(self, service, ip, now):
        with self.lock, self.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            c.execute('DELETE FROM attempts WHERE updated<? AND until<?', (now-86400,now))
            row = c.execute('SELECT * FROM attempts WHERE service=? AND ip=?',(service,ip)).fetchone()
            if row and row['until']>now:return
            start = row['start'] if row and now-row['start']<60 else now
            count = row['count']+1 if row and now-row['start']<60 else 1
            strikes = row['strikes'] if row else 0
            until = 0
            if count>=8:
                strikes+=1;until=now+min(3600,60*4**min(strikes-1,3))
            # Bounded state and event history, even under rotating source IPs.
            if not row:
                c.execute('DELETE FROM attempts WHERE rowid IN (SELECT rowid FROM attempts ORDER BY updated LIMIT MAX(0,(SELECT COUNT(*) FROM attempts)-49999))')
            c.execute('INSERT OR REPLACE INTO attempts VALUES(?,?,?,?,?,?,?)',(service,ip,start,count,until,strikes,now))
            kind = 'blocked' if until else 'failed_login'
            c.execute('INSERT INTO events(at,service,ip,kind,until) VALUES(?,?,?,?,?)',(now,service,ip,kind,until))
            c.execute('INSERT INTO totals VALUES(?,1) ON CONFLICT(kind) DO UPDATE SET count=count+1',(kind,))
            c.execute('DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 10000)')

    def success(self, service, ip, now):
        with self.connect() as c:
            c.execute('UPDATE attempts SET count=0,start=?,updated=? WHERE service=? AND ip=? AND until<=?',(now,now,service,ip,now))

    def release(self, service, ip, now):
        if service not in SERVICES:raise ValueError('Неизвестный сервис')
        ip=str(ipaddress.ip_address(ip))
        with self.connect() as c:
            c.execute('UPDATE attempts SET until=0,count=0,start=?,updated=? WHERE service=? AND ip=?',(now,now,service,ip))
            c.execute('INSERT INTO events(at,service,ip,kind,until) VALUES(?,?,?,?,0)',(now,service,ip,'operator_release'))

    def report(self, now):
        with self.connect() as c:
            return {'at':now,'totals':dict(c.execute('SELECT kind,count FROM totals').fetchall()),
                'blocks':[dict(r) for r in c.execute('SELECT service,ip,until FROM attempts WHERE until>? ORDER BY until DESC LIMIT 100',(now,))],
                'events':[dict(r) for r in c.execute('SELECT at,service,ip,kind,until FROM events ORDER BY id DESC LIMIT 50')]}


def credential(service, uri, authorization='', cookie=''):
    if service!='lampac':
        if not authorization:return None
        if len(authorization)>4096:raise ValueError('Oversized credential')
        return authorization
    query=parse_qs(urlsplit(uri).query,keep_blank_values=True,max_num_fields=100)
    values=query.get('account_email')
    if values is not None:
        if len(values)!=1 or not values[0] or len(values[0])>512:raise ValueError('Invalid credential')
        return values[0]
    if len(cookie)>8192:raise ValueError('Oversized cookies')
    jar=SimpleCookie();jar.load(cookie)
    return jar['account_email'].value if 'account_email' in jar else None


def verify(service, value):
    port,path=SERVICES[service]
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
    try:
        if service=='lampac':
            conn.request('GET',path+'?'+urlencode({'account_email':value}))
        else:
            conn.request('POST',path,body=b'{"action":"get"}',headers={'Authorization':value,'Content-Type':'application/json'})
        r=conn.getresponse();data=r.read(65537)
        if len(data)>65536:raise OSError('Oversized backend response')
        if service=='lampac':
            if r.status!=200:raise OSError('Lampac verification unavailable')
            result=json.loads(data)
            if not isinstance(result,dict) or not ('user' in result or {'IsAnonymousRequest','user_uid'}<=result.keys()):
                raise OSError('Unknown Lampac authentication response')
            # Current Lampac omits `user` entirely for an unknown account.
            return bool(result.get('user'))
        if r.status==401:return False
        if r.status!=200:raise OSError('TorrServer verification unavailable')
        return True
    finally:conn.close()


class Gate:
    def __init__(self,store,verify_fn=verify):
        self.store=store;self.verify=verify_fn;self.cache={};self.lock=threading.Lock()

    def check(self,service,ip,value,now):
        ip=str(ipaddress.ip_address(ip))
        if service not in SERVICES:raise ValueError('Unknown service')
        key=(service,ip,hashlib.sha256(value.encode()).digest()) if value else None
        with self.lock:
            # Previously verified users behind the same NAT retain access. The
            # actual backend still authenticates every request after this gate.
            if key and self.cache.get(key,0)>now:
                self.cache[key]=now+30
                return 204
        if self.store.blocked(service,ip,now):return 403
        if value is None:return 204  # Initial Basic Auth challenge is normal.
        if not self.verify(service,value):
            self.store.failure(service,ip,now)
            return 403 if self.store.blocked(service,ip,now) else 204
        self.store.success(service,ip,now)
        with self.lock:
            if len(self.cache)>=4096:self.cache={k:t for k,t in self.cache.items() if t>now}
            if len(self.cache)>=4096:self.cache.pop(next(iter(self.cache)))
            self.cache[key]=now+30
        return 204


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)
    def do_GET(self):
        if not ipaddress.ip_address(self.client_address[0]).is_loopback:
            self.send_error(403);return
        if self.path=='/health':status=204
        elif self.path!='/check':status=404
        else:
            try:
                service=self.headers.get('X-DKBOX-Service','')
                value=credential(service,self.headers.get('X-DKBOX-URI',''),self.headers.get('Authorization',''),self.headers.get('Cookie',''))
                status=self.server.gate.check(service,self.headers.get('X-DKBOX-Client-IP',''),value,time.time())
            except (ValueError,TypeError):status=403
            except Exception:status=503  # No false ban for upstream/SQLite failure.
        self.send_response(status);self.send_header('Content-Length','0');self.end_headers()

    def log_message(self,*args):pass


class Server(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs);self.slots=threading.BoundedSemaphore(64)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,*args):
        try:super().process_request_thread(*args)
        finally:self.slots.release()


def main():
    os.umask(0o077)
    server=Server(('127.0.0.1',9019),Handler)
    server.gate=Gate(Store());server.serve_forever()


if __name__=='__main__':main()
