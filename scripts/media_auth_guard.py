"""Local Nginx auth_request guard; no passwords, URLs or account codes in state.

Only service-scoped bans. Successful credentials are checked by the real backend.
Anonymous challenges and backend/network errors do not count as bad passwords.
"""
import base64
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import hmac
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
WINDOW=300
THRESHOLD=3
BAN_SECONDS=(1800,86400,604800,2592000)
HISTORY_SECONDS=90*86400
REVISION='strict-v2'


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
                CREATE TABLE IF NOT EXISTS fingerprints(service TEXT, ip TEXT, digest TEXT, at REAL,
                  PRIMARY KEY(service,ip,digest));
                CREATE TABLE IF NOT EXISTS strikes(service TEXT, ip TEXT, count INTEGER, at REAL,
                  PRIMARY KEY(service,ip));
                CREATE TABLE IF NOT EXISTS verified(service TEXT, ip TEXT, digest TEXT, at REAL,
                  PRIMARY KEY(service,ip,digest));
                CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            ''')
            c.execute('INSERT OR IGNORE INTO metadata VALUES(?,?)',('fingerprint-key',os.urandom(32).hex()))
            self.secret=bytes.fromhex(c.execute('SELECT value FROM metadata WHERE key=?',('fingerprint-key',)).fetchone()[0])
            # Keep existing bans and recidivism during an in-place upgrade.
            if not c.execute('SELECT 1 FROM metadata WHERE key=?',('strict-v2-migrated',)).fetchone():
                c.execute('INSERT OR IGNORE INTO strikes SELECT service,ip,strikes,updated FROM attempts WHERE strikes>0')
                c.execute("INSERT OR IGNORE INTO metadata VALUES('strict-v2-migrated','yes')")

    def fingerprint(self,value):
        return hmac.new(self.secret,value.encode(),hashlib.sha256).hexdigest()

    def known(self,service,ip,digest,now):
        with self.connect() as c:
            return c.execute('SELECT 1 FROM verified WHERE service=? AND ip=? AND digest=? AND at>?',
                             (service,ip,digest,now-HISTORY_SECONDS)).fetchone() is not None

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

    def failure(self, service, ip, now, digest):
        if not isinstance(digest,str) or len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError('Expected a keyed credential fingerprint')
        with self.lock, self.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            c.execute('DELETE FROM attempts WHERE updated<? AND until<?', (now-HISTORY_SECONDS,now))
            c.execute('DELETE FROM fingerprints WHERE at<?',(now-WINDOW,))
            c.execute('DELETE FROM verified WHERE at<?',(now-HISTORY_SECONDS,))
            c.execute('DELETE FROM strikes WHERE at<?',(now-HISTORY_SECONDS,))
            row = c.execute('SELECT * FROM attempts WHERE service=? AND ip=?',(service,ip)).fetchone()
            if row and row['until']>now:return
            old=c.execute('SELECT 1 FROM fingerprints WHERE service=? AND ip=? AND digest=?',(service,ip,digest)).fetchone()
            if old:
                # Extend deduplication while a browser retries the same bad code.
                # URI, cookie/query placement and resource count are irrelevant.
                c.execute('UPDATE fingerprints SET at=? WHERE service=? AND ip=? AND digest=?',(now,service,ip,digest))
                return
            c.execute('INSERT INTO fingerprints VALUES(?,?,?,?)',(service,ip,digest,now))
            count,start=c.execute('SELECT COUNT(*),MIN(at) FROM fingerprints WHERE service=? AND ip=?',(service,ip)).fetchone()
            history=c.execute('SELECT count FROM strikes WHERE service=? AND ip=?',(service,ip)).fetchone()
            strikes = history['count'] if history else 0
            until = 0
            if count>=THRESHOLD:
                strikes+=1;until=now+BAN_SECONDS[min(strikes-1,len(BAN_SECONDS)-1)]
                c.execute('INSERT OR REPLACE INTO strikes VALUES(?,?,?,?)',(service,ip,strikes,now))
                c.execute('DELETE FROM fingerprints WHERE service=? AND ip=?',(service,ip))
            # Bounded state and event history, even under rotating source IPs.
            if not row:
                c.execute('DELETE FROM attempts WHERE rowid IN (SELECT rowid FROM attempts WHERE until<=? ORDER BY updated LIMIT MAX(0,(SELECT COUNT(*) FROM attempts)-49999))',(now,))
            c.execute('DELETE FROM fingerprints WHERE rowid IN (SELECT rowid FROM fingerprints ORDER BY at LIMIT MAX(0,(SELECT COUNT(*) FROM fingerprints)-150000))')
            c.execute('INSERT OR REPLACE INTO attempts VALUES(?,?,?,?,?,?,?)',(service,ip,start,count,until,strikes,now))
            kind = 'blocked' if until else 'failed_login'
            c.execute('INSERT INTO events(at,service,ip,kind,until) VALUES(?,?,?,?,?)',(now,service,ip,kind,until))
            c.execute('INSERT INTO totals VALUES(?,1) ON CONFLICT(kind) DO UPDATE SET count=count+1',(kind,))
            c.execute('DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 10000)')

    def success(self, service, ip, now, digest):
        with self.connect() as c:
            c.execute('INSERT OR REPLACE INTO verified VALUES(?,?,?,?)',(service,ip,digest,now))
            c.execute('DELETE FROM verified WHERE rowid IN (SELECT rowid FROM verified ORDER BY at LIMIT MAX(0,(SELECT COUNT(*) FROM verified)-50000))')

    def release(self, service, ip, now):
        if service not in SERVICES:raise ValueError('Неизвестный сервис')
        ip=str(ipaddress.ip_address(ip))
        with self.connect() as c:
            c.execute('UPDATE attempts SET until=0,count=0,start=?,updated=? WHERE service=? AND ip=?',(now,now,service,ip))
            c.execute('DELETE FROM fingerprints WHERE service=? AND ip=?',(service,ip))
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
        scheme,encoded=authorization.split(None,1)
        if scheme.lower()!='basic':raise ValueError('Basic authentication required')
        raw=base64.b64decode(encoded,validate=True)
        if b':' not in raw:raise ValueError('Invalid Basic credentials')
        return 'Basic '+base64.b64encode(raw).decode()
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
        digest=self.store.fingerprint(value) if value else None
        key=(service,ip,digest) if value else None
        with self.lock:
            # Previously verified users behind the same NAT retain access. The
            # actual backend still authenticates every request after this gate.
            if key and self.cache.get(key,0)>now:
                self.cache[key]=now+30
                return 204
        blocked=self.store.blocked(service,ip,now)
        if blocked and not (digest and self.store.known(service,ip,digest,now)):return 403
        if value is None:return 204  # Initial Basic Auth challenge is normal.
        if not self.verify(service,value):
            if not blocked:self.store.failure(service,ip,now,digest)
            return 403 if self.store.blocked(service,ip,now) else 204
        self.store.success(service,ip,now,digest)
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
        self.send_response(status);self.send_header('Content-Length','0')
        if self.path=='/health':self.send_header('X-DKBOX-Media-Policy',REVISION)
        self.end_headers()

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
    port=int(os.environ.get('DKBOX_MEDIA_PORT','9019'))
    if port not in (9019,9029):raise ValueError('Unsupported local guard port')
    server=Server(('127.0.0.1',port),Handler)
    server.gate=Gate(Store());server.serve_forever()


if __name__=='__main__':main()
