"""Read public Google Play, RuStore and GetApps search cards. No user account or device access."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import time
import unicodedata
from contextlib import closing
from urllib.parse import parse_qs, urlencode, urlsplit

CACHE = Path('/var/cache/dkbox2/play-search')
PACKAGE = re.compile(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+')
TTL = 86400


def clean(text):
    return ' '.join(''.join(c for c in text if not unicodedata.category(c).startswith('C')).split())[:96]


def valid(package):
    return len(package) <= 255 and PACKAGE.fullmatch(package)


class Cards(HTMLParser):
    # The featured card and the smaller grid cards have different markup.
    def __init__(self):
        super().__init__()
        self.rows = {}
        self.package = self.field = self.title = ''

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == 'a' and (values.get('href') or '').startswith('/store/apps/details?'):
            self.package = self.field = self.title = ''
            ids = parse_qs(urlsplit(values['href']).query).get('id', [])
            if len(ids) == 1 and valid(ids[0]):
                self.package = ids[0]
        if self.package and tag in ('span','div'):
            classes = (values.get('class') or '').split()
            if {'vWM94c','DdYX5'}.intersection(classes):
                self.field = 'title'
            elif {'LbQbAe','wMUdtb'}.intersection(classes):
                self.field = 'developer'

    def handle_endtag(self, tag):
        if tag in ('span','div'):
            self.field = ''

    def handle_data(self, text):
        if not self.field:
            return
        value = clean(text)
        if self.field == 'title':
            self.title = value
        elif self.title and value:
            self.rows.setdefault(self.package, [self.title, value])
            self.package = self.field = ''


def parse(page):
    parser = Cards()
    parser.feed(page)
    parser.close()
    return dict(list(parser.rows.items())[:24])


def download(url, warp=False):
    route = ['--noproxy','', '--socks5-hostname','127.0.0.1:19680'] if warp else ['--noproxy','*']
    result = subprocess.run(['curl','-q','-fsS','--connect-timeout','3','--max-time','7',
                             '--max-filesize','4194304',*route,url],
                            capture_output=True, timeout=9)
    if result.returncode:
        raise OSError('Store unavailable')
    return result.stdout.decode('utf-8')


def fetch(query, warp):
    url = 'https://play.google.com/store/search?' + urlencode(
        dict(q=query, c='apps', hl='ru', gl='US'))
    page = download(url, warp)
    rows = parse(page)
    if not rows and ('/store/apps/details?' in page or 'play.google.com' not in page):
        raise ValueError('Unrecognized Google Play response')
    return rows


def cache(key, rows=None):
    if rows is None and not (CACHE/'results.db').is_file():
        return 0, {}
    CACHE.mkdir(mode=0o700,parents=True,exist_ok=True)
    with closing(sqlite3.connect(CACHE/'results.db',timeout=.4)) as db, db:
        db.execute('CREATE TABLE IF NOT EXISTS searches (key TEXT PRIMARY KEY, ts INTEGER, body TEXT)')
        if rows is not None:
            db.execute('INSERT OR REPLACE INTO searches VALUES(?,?,?)',(key,int(time.time()),json.dumps(rows)))
            db.execute('DELETE FROM searches WHERE ts < ? OR key IN (SELECT key FROM searches ORDER BY ts DESC LIMIT -1 OFFSET 128)',(time.time()-7*TTL,))
            return
        row = db.execute('SELECT ts, body FROM searches WHERE key=?',(key,)).fetchone()
        if row and 0 <= time.time()-row[0] < 7*TTL:
            items = json.loads(row[1])
            return row[0], {p:[clean(t),clean(d)] for p,(t,d) in items.items() if valid(p)}
    return 0, {}


STORES = ('RuStore', 'GetApps', 'Google Play')


def cards(items, title, developer):
    rows = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        p, t, d = (item.get(k) for k in ('packageName', title, developer))
        if isinstance(p, str) and valid(p) and isinstance(t, str) and clean(t):
            rows.setdefault(p, [clean(t), clean(d) if isinstance(d, str) else 'издатель не указан'])
        if len(rows) == 24:
            break
    if items and not rows:
        raise ValueError('Unrecognized cards')
    return rows


def rustore(page):
    # Next may split the JSON stream between scripts. Decode only data frames.
    chunks = []
    for part in re.findall(r'self\.__next_f\.push\((.*?)\)</script>', page, re.S):
        frame = json.loads(part)
        if isinstance(frame, list) and len(frame)>1 and frame[0]==1 and isinstance(frame[1], str):
            chunks.append(frame[1])
    payload = ''.join(chunks).partition('"searchResult":')[2]
    data, _ = json.JSONDecoder().raw_decode(payload.lstrip())
    return cards(data['content'], 'appName', 'companyName')


def getapps(page):
    groups = json.loads(page)['list']
    items = [app for group in groups for app in (group.get('data') or {}).get('listApp', [])]
    if groups and not items:
        raise ValueError('Unrecognized GetApps response')
    return cards(items, 'displayName', 'publisherName')


def fetch_store(query, store, warp):
    if store == 'RuStore':
        return rustore(download('https://www.rustore.ru/catalog/search?'+urlencode(dict(query=query)), warp))
    if store == 'GetApps':
        return getapps(download('https://global.app.mi.com/intl/web/api/search?'+urlencode(
            dict(keyword=query, page=0, la='ru', lo='RU')), warp))
    return fetch(query, warp)


def search(query, store='Google Play'):
    if not query.strip() or len(query)>120 or '://' in query or '/' in query:
        return {}, 'invalid'
    prefix = "" if store=="Google Play" else store+"\0"
    key = hashlib.sha256((prefix+query.strip().casefold()).encode()).hexdigest()
    try:
        stamp, saved = cache(key)
    except (OSError, sqlite3.Error, ValueError, TypeError, AttributeError):
        stamp, saved = 0, {}
    if saved and time.time()-stamp < TTL:
        return saved, 'cached'
    try:
        node = json.loads(Path('/etc/dkbox2/management.json').read_bytes())['node']
    except (OSError, ValueError, TypeError, KeyError):
        node = ''
    prefer_warp = store=='Google Play' and str(node).lower().startswith('ru')
    for warp in (prefer_warp, not prefer_warp):
        try:
            rows = fetch_store(query, store, warp)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
            continue
        if rows:
            try:cache(key, rows)
            except (OSError, sqlite3.Error):pass
        return rows, 'live'
    return saved, 'offline'


def known_labels():
    dbfile = CACHE/'results.db'
    if not dbfile.is_file():
        return {}
    labels = {}
    try:
        with closing(sqlite3.connect(dbfile,timeout=.4)) as db:
            for body, in db.execute('SELECT body FROM searches WHERE ts >= ? ORDER BY ts DESC LIMIT 128',(time.time()-7*TTL,)):
                for p,(name,developer) in json.loads(body).items():
                    if valid(p):
                        labels.setdefault(p,clean(name)+' · '+clean(developer))
    except (OSError, sqlite3.Error, ValueError, TypeError, AttributeError):
        pass
    return labels

def search_all(query):
    rows, sources, status = {}, {}, {}
    with ThreadPoolExecutor(max_workers=len(STORES)) as pool:
        jobs = {store: pool.submit(search, query, store) for store in STORES}
        for store, job in jobs.items():
            items, state = job.result()
            status[store] = state if items or state!='live' else 'empty'
            for package, info in items.items():
                rows.setdefault(package, info)
                sources.setdefault(package, []).append(store)
    return rows, sources, status
