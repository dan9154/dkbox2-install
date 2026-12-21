"""Meter only verified personal ingress. Never reset shared Xray counters."""
from contextlib import closing
from pathlib import Path
import sqlite3
import re
import uuid
from datetime import date

import ingress_meter as meter
import usage_view as usage

DB=Path('/var/lib/dkbox2-ip-seats/budgets.db')


def _ledger(db):
    # Identity belongs to the physical meter, not the node name or its IP.
    db.execute('CREATE TABLE IF NOT EXISTS meter_id(id INTEGER PRIMARY KEY, origin TEXT NOT NULL)')
    row=db.execute('SELECT origin FROM meter_id WHERE id=1').fetchone()
    if not row:
        db.execute('INSERT OR IGNORE INTO meter_id VALUES(1,?)',(uuid.uuid4().hex,))
        row=db.execute('SELECT origin FROM meter_id WHERE id=1').fetchone()
    db.execute('''CREATE TABLE IF NOT EXISTS meter_receipts(
        account TEXT, first TEXT, origin TEXT, n INTEGER NOT NULL,
        PRIMARY KEY(account,first,origin))''')
    return row[0]


def receipts(ctx,day):
    """Return only the current window, indexed by live subject after reissue."""
    DB.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with closing(sqlite3.connect(DB,timeout=2)) as db,db:
        origin=_ledger(db)
        known={}
        for uid,plan in ctx['budgets'].items():
            first=usage.window(plan,date.fromisoformat(day))[0].isoformat()
            counts=dict(db.execute('SELECT origin,n FROM meter_receipts WHERE account=? AND first=?',
                                   (ctx['accounts'][uid],first)))
            if counts:known[uid]=counts
    return dict(origin=origin,known=known)


def _check(origin,n):
    if (not isinstance(origin,str) or not re.fullmatch('[0-9a-f]{32}',origin)
            or type(n) is not int or not 0<=n<2**63):
        raise ValueError('Invalid usage receipt')


def merge(uid,packets):
    """Merge checkpoints by physical meter. The caller verifies completeness before charging."""
    combined={}
    live=set()
    for row in packets.values():
        origin=row['meter']['origin']
        n=row['totals'][uid]
        _check(origin,n)
        if origin in live:raise ValueError('Duplicate physical meter')
        live.add(origin)
        combined[origin]=max(n,combined.get(origin,0))
        for key,value in row['meter']['known'].get(uid,{}).items():
            _check(key,value)
            combined[key]=max(value,combined.get(key,0))
    return {k:v for k,v in combined.items() if v}


def remember(ctx,day,values):
    """Called only for authorised decisions. Never modify local byte counters."""
    if not values:return
    if usage.today_utc().isoformat()!=day:raise ValueError('Expired usage receipt')
    with closing(sqlite3.connect(DB,timeout=2)) as db,db:
        db.execute('BEGIN IMMEDIATE')
        _ledger(db)
        for uid,counts in values.items():
            first=usage.window(ctx['budgets'][uid],date.fromisoformat(day))[0].isoformat()
            for key,n in counts.items():
                _check(key,n)
                db.execute('''INSERT INTO meter_receipts VALUES(?,?,?,?)
                    ON CONFLICT(account,first,origin) DO UPDATE SET n=excluded.n
                    WHERE excluded.n>meter_receipts.n''',(ctx['accounts'][uid],first,key,n))


def record(db,day,epoch,samples):
    """Deduplicate rounds and keep old usage if the process or profile changes."""
    db.execute('CREATE TABLE IF NOT EXISTS baseline(uid TEXT,label TEXT,epoch TEXT,n INTEGER,PRIMARY KEY(uid,label))')
    db.execute('CREATE TABLE IF NOT EXISTS daily(uid TEXT,day TEXT,n INTEGER,PRIMARY KEY(uid,day))')
    for uid,label,n in samples:
        if type(n) is not int or n<0:raise ValueError('Bad counter')
        old=db.execute('SELECT epoch,n FROM baseline WHERE uid=? AND label=?',(uid,label)).fetchone()
        delta=n-old[1] if old and old[0]==epoch and n>=old[1] else 0
        db.execute('INSERT OR REPLACE INTO baseline VALUES(?,?,?,?)',(uid,label,epoch,n))
        db.execute('INSERT INTO daily VALUES(?,?,?) ON CONFLICT(uid,day) DO UPDATE SET n=n+excluded.n',(uid,day,delta))


def sample(budgets,labels,config,accounts=None):
    if not budgets:return {}
    if accounts is not None:
        # During reissue, old and new credentials can briefly coexist.
        # Read and advance each physical counter once, publish by active subject.
        mapped={}
        for uid,budget in budgets.items():
            account=accounts[uid]
            if mapped.setdefault(account,budget)!=budget:
                raise ValueError('Conflicting periods for one account')
        inputs={name:(accounts[u],entry) for name,(u,entry) in labels.items() if u in budgets}
        values=_sample(mapped,inputs,config)
        return {uid:values[accounts[uid]] for uid in budgets}
    return _sample(budgets,labels,config)


def _sample(budgets,labels,config):
    today=usage.today_utc()
    pairs={label:uid for label,(uid,_) in labels.items() if uid in budgets}
    samples=[]
    epoch=''
    if pairs:
        epoch,runtime=meter.running()
        if runtime!=config:raise ValueError('Unexpected running configuration')
        synthetic={label:meter.digest(label) for label in pairs}
        def verify(cfg,plan):
            if cfg!=config:raise ValueError('Entry changed')
            flags=cfg['policy']['levels']['0']
            if not all(flags.get(k) is True for k in ('statsUserUplink','statsUserDownlink')):
                raise ValueError('Byte counters disabled')
            return synthetic
        data=meter._collect(synthetic,meter.running,meter.ENDPOINT,verify)
        if meter.running()[0]!=epoch:raise ValueError('Core changed')
        reverse={v:pairs[k] for k,v in synthetic.items()}
        for row in data['clients']:
            label=row['userId']
            samples.append((reverse[label],label,row['uplinkBytes']+row['downlinkBytes']))
    if not samples and not DB.exists():
        return {uid:0 for uid in budgets}
    DB.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with closing(sqlite3.connect(DB,timeout=2)) as db,db:
        db.execute('BEGIN IMMEDIATE')
        record(db,today.isoformat(),epoch,samples)
        totals={}
        for uid,budget in budgets.items():
            first,_=usage.window(budget,today)
            totals[uid]=db.execute('SELECT COALESCE(SUM(n),0) FROM daily WHERE uid=? AND day BETWEEN ? AND ?',
                (uid,first.isoformat(),today.isoformat())).fetchone()[0]
        return totals
