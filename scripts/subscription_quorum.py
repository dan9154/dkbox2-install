"""One short-lived DNS writer per agreed change. No permanent leader.

Requires a fixed roster, authenticated peer identities and bounded call duration.
Grants survive process death. After reboot, wait out the previous lease.
"""
import hashlib
import json
import re
import sqlite3
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LEASE=100
FRESH=55
WINDOW=40
ROOT=Path('/var/lib/dkbox2/subscription-votes')


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def roster(c):
    return [e['node'] for e in c['endpoints']]


def identity(c):
    return digest([c['hostname'],c['zone'],c['records'],
                   [(e['node'],e['addresses']) for e in c['endpoints']],
                   c['failure_threshold'],c['recovery_threshold'],c['failback'],c['stale_policy']])


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


class Ballot:
    def __init__(self,c,root=ROOT,clock=now,boot=None):
        self.c=c
        self.clock=clock
        self.boot=boot or Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.group=identity(c)
        root.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.path=root/'leases.sqlite3'

    def db(self):
        db=sqlite3.connect(self.path,timeout=3)
        db.execute('create table if not exists vote(id integer primary key,boot text,idea text,at real,holder text,expires real)')
        db.execute('begin immediate')
        return db

    def publish(self,idea):
        db=self.db()
        try:
            row=db.execute('select boot,holder,expires from vote where id=1').fetchone()
            holder,expires=row[1:] if row and row[0]==self.boot else ('',0)
            db.execute('insert or replace into vote values(1,?,?,?,?,?)',
                       (self.boot,idea,self.clock(),holder,expires))
            db.commit()
        finally:db.close()

    def grant(self,sender,req):
        if sender not in roster(self.c) or req.get('group')!=self.group:return False
        idea=req.get('idea')
        if not isinstance(idea,str) or not re.fullmatch('[a-f0-9]{64}',idea):return False
        db=self.db()
        try:
            t=self.clock()
            row=db.execute('select boot,idea,at,expires from vote where id=1').fetchone()
            if not row or t<LEASE or row[:2]!=(self.boot,idea) or not 0<=t-row[2]<FRESH or row[3]>t:
                return False
            db.execute('update vote set holder=?,expires=? where id=1',(sender,t+LEASE))
            db.commit()
            return True
        finally:db.close()


def rpc(settings,peer,req):
    from cluster_menu import remote_args
    args=remote_args(settings,peer,'handover')
    args[-1]='handover-dns-vote'
    p=subprocess.run(args,input=json.dumps(req),capture_output=True,text=True,timeout=7,check=True)
    return json.loads(p.stdout)=={'node':peer,'grant':True}


def trial(c):
    b=Ballot(c,ROOT/'trial')
    b.group=digest(['trial',b.group])
    return b


def serve(sender,settings,state,stream):
    from subscription_failover import CONFIG,validate
    req=json.loads(stream.read(1025))
    testing=req.get('trial') is True
    path=ROOT/'trial.json' if testing else CONFIG
    c=validate(json.loads(path.read_text()))
    if (not c.get('quorum') or not c['automatic'] or c['observer']!=settings['node']
            or set(state['members'])!=set(roster(c))):
        raise ValueError('Inactive DNS group')
    voter=trial(c) if testing else Ballot(c)
    print(json.dumps({'node':settings['node'],'grant':voter.grant(sender,req)}))


def acquire(ballot,idea,ask):
    c=ballot.c
    start=ballot.clock()
    req={'group':ballot.group,'idea':idea}
    def vote(peer):
        try:
            if peer==c['observer']:return ballot.grant(peer,req)
            return ask(peer,req) is True
        except Exception:return False
    members=roster(c)
    with ThreadPoolExecutor(max_workers=8) as pool:
        count=sum(pool.map(vote,members))
    if count<=len(members)//2 or ballot.clock()-start>=WINDOW:return None
    return start+WINDOW


def elect(c,idea):
    from cluster_menu import settings,local
    cfg=settings()
    if cfg['node']!=c['observer'] or set(local(cfg,'status')['state']['members'])!=set(roster(c)):
        raise ValueError('Roster mismatch')
    b=Ballot(c)
    # Stagger contenders. Every voter independently probes every HTTPS endpoint.
    time.sleep(1.5*roster(c).index(c['observer']))
    return acquire(b,idea,lambda peer,req:rpc(cfg,peer,req))
