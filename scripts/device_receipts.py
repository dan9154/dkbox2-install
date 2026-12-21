"""Merge last successful subscription responses. No device release or VPN sanctions."""
from contextlib import closing
import json
import re
from pathlib import Path
import sqlite3
import time

from account_sync import HEX, fingerprint, subjects


# These are client-supplied labels, never identity or access decisions.
PLATFORMS={'Android','Android TV','iOS','iPadOS','tvOS','macOS','Windows','Linux'}
MAX_AGE=30*86400


def safe_label(platform,version,model):
    return (isinstance(platform,str) and platform in PLATFORMS
            and isinstance(version,str) and isinstance(model,str)
            and (not version or re.fullmatch(r'[0-9]{1,4}(?:\.[0-9]{1,5}){0,3}',version))
            and (not model or (re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._(),+-]{0,47}',model)
                 and not re.search(r'[a-f0-9]{16}|[a-f0-9]{8}-[a-f0-9]{4}-|[0-9]{12}|[0-9]{1,3}(?:\.[0-9]{1,3}){3}',model,re.I))))


def labels(db,subject):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_last_label'").fetchone():
        return {}
    rows=db.execute("""SELECT device,platform,version,model FROM device_last_label
                      JOIN enrolled_devices USING(subject,device)
                      WHERE subject=? AND seen>=unixepoch()-?""",(subject,MAX_AGE))
    return {d:' · '.join(x for x in (m,(p+' '+v).strip()) if x)
            for d,p,v,m in rows if safe_label(p,v,m)}


def merge_labels(db,by_node,allowed,latest):
    db.execute("""CREATE TABLE IF NOT EXISTS device_last_label(
        subject TEXT NOT NULL,device TEXT NOT NULL,seen INTEGER NOT NULL,
        platform TEXT NOT NULL,version TEXT NOT NULL,model TEXT NOT NULL,
        PRIMARY KEY(subject,device))""")
    db.execute("""DELETE FROM device_last_label WHERE seen<unixepoch()-?
        OR NOT EXISTS(SELECT 1 FROM enrolled_devices e WHERE
        e.subject=device_last_label.subject AND e.device=device_last_label.device)""",(MAX_AGE,))
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_labels'").fetchone():
        db.execute("""DELETE FROM device_labels WHERE seen<unixepoch()-?
            OR NOT EXISTS(SELECT 1 FROM enrolled_devices e WHERE
            e.subject=device_labels.subject AND e.device=device_labels.device)""",(MAX_AGE,))
    cutoff=int(time.time())-MAX_AGE
    for data in by_node.values():
        hints=data.get('labels',[])
        if not isinstance(hints,list):continue
        for row in hints:
            if not isinstance(row,list) or len(row)!=6:continue
            u,d,t,p,v,m=row
            if (not isinstance(u,str) or not isinstance(d,str) or u not in allowed
                    or type(t) is not int or not cutoff<=t<=latest.get((u,d),0)
                    or not safe_label(p,v,m)):
                continue
            db.execute("""INSERT INTO device_last_label(subject,device,seen,platform,version,model)
                SELECT subject,device,?,?,?,? FROM enrolled_devices WHERE subject=? AND device=?
                ON CONFLICT(subject,device) DO UPDATE SET seen=excluded.seen,platform=excluded.platform,
                version=excluded.version,model=excluded.model WHERE device_last_label.seen<excluded.seen""",
                (t,p,v,m,u,d))


def export(c,cfg):
    if not cfg:
        return None
    with closing(sqlite3.connect(Path(c['database']).as_uri()+'?mode=ro',uri=True,timeout=.5)) as db:
        db.execute('BEGIN')
        allowed=subjects(db,cfg)
        rows=[list(r) for r in db.execute("""SELECT d.subject,d.device,d.last_served
                    FROM device_downloads d JOIN enrolled_devices e USING(subject,device)
                    WHERE d.last_served>0""") if r[0] in allowed]
        result=dict(policy=fingerprint(cfg),rows=rows)
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_labels'").fetchone():
            hints=db.execute("""SELECT subject,device,seen,platform,version,model FROM device_labels
                JOIN enrolled_devices USING(subject,device) WHERE seen>=unixepoch()-?""",(MAX_AGE,))
            result['labels']=[list(r) for r in hints if r[0] in allowed and safe_label(*r[3:])]
    return result


def collect(cfg,state,by_node):
    if not cfg or not by_node or set(by_node)!=set(state['members']):
        raise ValueError('Incomplete round')
    signature=fingerprint(cfg)
    now=int(time.time())
    latest={}
    for data in by_node.values():
        if not isinstance(data,dict) or data.get('policy')!=signature or not isinstance(data.get('rows'),list):
            raise ValueError('Different device policy')
        for uid,device,stamp in data['rows']:
            if (not HEX.fullmatch(uid) or not HEX.fullmatch(device) or type(stamp) is not int
                    or stamp<=0 or stamp>now+60):
                raise ValueError('Invalid receipt')
            latest[uid,device]=max(latest.get((uid,device),0),stamp)
    return latest


def merge(db,cfg,state,by_node):
    latest=collect(cfg,state,by_node)
    with db:
        db.execute('BEGIN IMMEDIATE')
        if db.execute('SELECT frozen FROM cluster_state WHERE id=1').fetchone()!=(0,):
            raise ValueError('Frozen')
        with db.blobopen('cluster_state','snapshot',1,readonly=True) as blob:
            raw=blob.read(4096)
        current=json.JSONDecoder().raw_decode(raw[9:].decode('utf8','ignore').lstrip())[0]
        if (not raw.startswith(b'{"state":') or current['epoch']!=state['epoch']
                or sorted(current['members'])!=sorted(by_node)):
            raise ValueError('Cluster changed')
        allowed=subjects(db,cfg)
        db.execute("""CREATE TABLE IF NOT EXISTS device_last_delivery(
            subject TEXT NOT NULL, device TEXT NOT NULL, last_served INTEGER NOT NULL,
            PRIMARY KEY(subject, device))""")
        merge_labels(db,by_node,allowed,latest)
        for (uid,device),stamp in latest.items():
            if uid not in allowed:
                continue
            db.execute("""INSERT INTO device_last_delivery(subject,device,last_served)
                 SELECT subject,device,? FROM enrolled_devices WHERE subject=? AND device=?
                 ON CONFLICT(subject,device) DO UPDATE SET last_served=excluded.last_served
                 WHERE last_served<excluded.last_served""",(stamp,uid,device))


def last_dates(db,subject):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_last_delivery'").fetchone():
        return {}
    return dict(db.execute("""SELECT a.device,a.last_served FROM device_last_delivery a
        JOIN enrolled_devices e USING(subject,device) WHERE a.subject=?""",(subject,)))


def read_round(c, state, cfg):
    """Fetch receipts on demand over the existing read-only account channel."""
    from concurrent.futures import ThreadPoolExecutor
    import subprocess
    from account_sync import MAX_BYTES, authority
    from cluster_menu import remote_args

    if c['node'] != authority(cfg,state) or c['node'] not in state['members']:
        raise ValueError('Not registrar')

    def read(node):
        if node==c['node']:
            return export(c,cfg)
        cmd=remote_args(c,node,'handover')
        cmd[-1]='handover-account-snapshot'
        result=subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,timeout=10,check=True)
        if len(result.stdout)>MAX_BYTES:
            raise ValueError('Oversize')
        packet=json.loads(result.stdout)
        if (packet['node']!=node or packet['epoch']!=state['epoch']
                or packet.get('roster_changed')):
            raise ValueError('Membership changed')
        return packet['deliveries']

    nodes=sorted(state['members'])
    with ThreadPoolExecutor(max_workers=3) as pool:
        return dict(zip(nodes,pool.map(read,nodes)))


def check_snapshot(c, link):
    """An incomplete round cannot distinguish one download from overlapping updates."""
    from account_sync import policy
    from cluster_election import probe
    from subscription_replica_export import confirmed_cluster_snapshot

    cfg=policy()
    state,_,frozen=probe(c)
    if not cfg or frozen or cfg['registrar']!='@cluster':
        raise ValueError('No verified registrar')
    rule=cfg['links'][link]
    if rule['mode']=='observe':
        raise ValueError('Not enrolled')
    uid=rule['subject']
    packets=read_round(c,state,cfg)
    latest=collect(cfg,state,packets)
    now=int(time.time())
    with closing(sqlite3.connect(Path(c['database']).as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
        db.execute('BEGIN')
        if not confirmed_cluster_snapshot(db,cfg,c['node']):
            raise ValueError('Unverified registrations')
        rows=db.execute("""SELECT device,agent,enrolled FROM enrolled_devices
                           WHERE subject=? ORDER BY enrolled,device""",(uid,)).fetchall()
        saved=last_dates(db,uid)
    current,_,busy=probe(c)
    if (busy or current['epoch']!=state['epoch'] or current['primary']!=state['primary']
            or sorted(current['members'])!=sorted(packets) or policy()!=cfg):
        raise ValueError('Cluster changed')
    if not rows or any(t>latest.get((uid,d),0) for d,t in saved.items()):
        raise ValueError('Missing receipts')
    dates={d:latest.get((uid,d),0) for d,_,_ in rows}
    return dict(scope=(link,fingerprint(cfg),state['epoch'],sorted(packets),rows),
                rows=rows,dates=dates,at=now)


def changed_places(before, after):
    """Return all possible places, never guess which update was intentional."""
    if before['scope']!=after['scope'] or not 0<=after['at']-before['at']<=300:
        raise ValueError('Session changed')
    matches=[]
    for number,(device,_,_) in enumerate(before['rows'],1):
        a,b=before['dates'][device],after['dates'][device]
        if b<a:
            raise ValueError('Receipt rolled back')
        if b>a:
            if not before['at']-2<=b<=after['at']+2:
                raise ValueError('Clock skew or stale event')
            matches.append((number,b))
    return matches
