"""Read-only coverage of issued profiles. Never infer activity from assignment."""
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
import unicodedata
from contextlib import closing

HEX = re.compile('[0-9a-f]{64}')
BASE = Path('/var/lib/dkbox2-ingress-observation')
ERRORS = (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,sqlite3.Error)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def validate(plan):
    if (not isinstance(plan,dict) or len(plan)>8192 or
            not all(HEX.fullmatch(k) and HEX.fullmatch(v) for k,v in plan.items())):
        raise ValueError('Invalid plan')
    return plan


def local_map(base):
    """Reuse approved hashes only, never transmit raw client data."""
    plans={}
    for name in ('approved.json','warp-tests.json','auxiliary.json'):
        file=base/name
        if not file.exists():
            continue
        if file.is_symlink() or file.stat().st_size>2**21:
            raise ValueError('Unsafe plan')
        obj=json.loads(file.read_bytes())
        items=obj if name=='auxiliary.json' else {obj['source']:obj}
        for source,item in items.items():
            if source in plans:
                raise ValueError('Duplicate source')
            plans[source]=validate(item['plan'])
    if not plans:return {}
    # A configured mapping alone is not evidence that the periodic samples work.
    try:
        with closing(sqlite3.connect((base/'observed.db').as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
            stamps={(src,uid):stamp for src,uid,stamp in db.execute(
                'SELECT source,user_id,observed FROM ingress_cursor')}
    except sqlite3.Error as exc:
        # Coverage is optional. A busy ledger must not prevent device sync.
        raise ValueError('Measurement history unavailable') from exc
    now=int(time.time())
    result={}
    seen=set()
    for source,plan in plans.items():
        if seen & plan.keys():
            raise ValueError('Duplicate entry')
        seen.update(plan)
        missing=sum(not 0<=now-stamps.get((source,uid),0)<=900 for uid in set(plan.values()))
        if missing:
            logging.warning('Учёт трафика: у %d пользователей нет свежего замера за 15 минут. '
                            'Проверьте таймеры dkbox2-ingress-* и карту входов.',missing)
        result.update((key,uid) for key,uid in plan.items()
                      if 0<=now-stamps.get((source,uid),0)<=900)
    return validate(result)


def save(base,state,plans):
    if not plans or set(plans)!=set(state['members']):
        raise ValueError('Incomplete round')
    merged={}
    for plan in plans.values():
        if merged.keys() & validate(plan).keys():
            raise ValueError('Ambiguous entry')
        merged.update(plan)
    data=dict(epoch=state['epoch'],members=sorted(plans),at=int(time.time()),plan=merged)
    base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile('w',dir=base,delete=False) as f:
        json.dump(data,f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,base/'coverage.json')


def review(rows,uid,state,snapshot,now):
    if (not rows or snapshot['epoch']!=state['epoch'] or
            snapshot['members']!=sorted(state['members']) or not 0<=now-snapshot['at']<=1800):
        raise ValueError('Refresh required')
    expected=digest(uid)
    plan=snapshot['plan']
    seen=set()
    covered,missing=[],[]
    for row in rows:
        credential=row['outbounds'][0]['settings']['vnext'][0]['users'][0]['id']
        k=digest(credential)
        if k in seen or not credential or plan.get(k,expected)!=expected:
            raise ValueError('Inconsistent identity')
        seen.add(k)
        label=''.join(c for c in row['remarks'] if c.isprintable() and unicodedata.category(c)[0]!='C')[:180]
        if not label or credential in label:
            raise ValueError('Invalid display title')
        (covered if k in plan else missing).append(label)
    return covered,missing


def replica_owner(db, snapshot):
    """A replica's local bootstrap URL can differ from the shared owner URL.

    Only accept a unique response whose complete credential set is attested
    by the current owner inventory. Never guess from a title or a list size.
    """
    expected = {key for key, subject in validate(snapshot['plan']).items() if subject == digest('owner')}
    if not expected:
        raise ValueError('Missing owner inventory')
    found = None
    for raw, in db.execute('SELECT response FROM subscription_responses'):
        rows = json.loads(json.loads(raw)['variants']['json']['body'])
        keys = set()
        for row in rows:
            peer, = row['outbounds'][0]['settings']['vnext']
            client, = peer['users']
            keys.add(digest(client['id']))
        if keys & expected:
            if found is not None or len(keys) != len(rows) or keys != expected:
                raise ValueError('Ambiguous owner inventory')
            found = rows
    if found is None:
        raise ValueError('Owner response unavailable')
    return found


def inspect(uid):
    from cluster_menu import settings
    from cluster_election import probe
    from cluster_users import owner_state
    cfg=settings()
    state,_,frozen=probe(cfg)
    if frozen or cfg['node'] not in state['members']:
        raise ValueError('Transition')
    if uid=='owner':
        path=owner_state(Path('/etc/dkbox-xray'))['path']
    else:
        registry=json.loads(Path('/var/lib/dkbox2/users/registry.json').read_bytes())
        path,=[r['path'] for r in registry['users'] if r['enabled'] and r['id']==uid]
    snapshot=json.loads((BASE/'coverage.json').read_bytes())
    with closing(sqlite3.connect(Path(cfg['database']).as_uri()+'?mode=ro',uri=True,timeout=.5)) as db:
        match=db.execute('SELECT response FROM subscription_responses WHERE path_hash=?',(digest(path),)).fetchone()
        if match:
            rows=json.loads(json.loads(match[0])['variants']['json']['body'])
        elif uid=='owner' and cfg['node']!=state['primary']:
            rows=replica_owner(db,snapshot)
        else:
            raise ValueError('Subscription unavailable')
    return review(rows,uid,state,snapshot,time.time()),snapshot['at']


def show(ui,groups):
    while True:
        ui.title('📊 Какие подключения учитываются')
        ui.print('Одна строка в Incy — один вариант подключения.')
        ui.print('Смена варианта на том же устройстве с тем же HWID не занимает новое место.')
        ui.print('Счётчик учитывает трафик на входе в VPN. Повторно на выходе каскада его не складываем.')
        ui.print('Если счётчика нет, подключение всё равно можно выбрать. График расхода будет неполным.')
        ui.menu(f'1. Вне подсчёта расхода · {len(groups[1])}')
        ui.menu(f'2. В подсчёте расхода · {len(groups[0])}')
        ui.menu('0. Назад')
        choice=ui.prompt()
        if choice=='0':
            return
        if choice in ('1','2'):
            labels=groups[1 if choice=='1' else 0]
            if not labels:
                ui.prompt('Список пуст. Enter — назад ')
            else:
                ui.select_items('Вне подсчёта расхода' if choice=='1' else 'В подсчёте расхода',
                                [dict(id=str(n),label=t) for n,t in enumerate(labels,1)])
