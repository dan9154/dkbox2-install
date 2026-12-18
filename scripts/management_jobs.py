"""Durable primary-node queue; retries reuse the exact remote operation token."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import time
import uuid

DB=Path('/var/lib/dkbox2/management/jobs.sqlite')
SSH=Path('/etc/dkbox2/peers/ssh_config')


def nodes():
    values=[]
    if SSH.exists():
        for line in SSH.read_text().splitlines():
            tokens=line.split('#',1)[0].split()
            if tokens and tokens[0].lower()=='host':values.extend(n[7:] for n in tokens[1:] if re.fullmatch('dkbox2-[a-z][a-z0-9-]{0,20}',n))
    return set(values)


def remote(node,request):
    if node not in nodes():raise ValueError('Node has no registered restricted channel')
    p=subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=10','-F',str(SSH),'dkbox2-'+node,'control'],input=json.dumps(request),text=True,capture_output=True,timeout=390)
    if p.returncode:raise RuntimeError('Delivery interrupted; inspect remote operation status')
    return json.loads(p.stdout)


@contextmanager
def database():
    DB.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    db=sqlite3.connect(DB,timeout=10);DB.chmod(0o600);db.row_factory=sqlite3.Row
    db.execute('pragma journal_mode=WAL')
    db.execute('create table if not exists jobs(id text primary key,node text,action text,params text,token text,created real,expires real,state text,result text)');db.commit()
    try:
        with db:yield db
    finally:db.close()


def prepare(node,action,params):
    from management_control import command
    _,mutation=command(action,params)
    if not mutation:raise ValueError('Read operations do not need a job')
    preview=remote(node,{'action':action,'params':params,'phase':'preview'})
    return record_preview(node,action,params,preview)


def record_preview(node,action,params,preview):
    """Use the already displayed plan; never prepare or execute a second one."""
    from management_control import command
    _,mutation=command(action,params)
    if not mutation:raise ValueError('Read operations do not need a job')
    if preview.get('action')!=action or preview.get('params')!=params:raise ValueError('Plan does not match the confirmed operation')
    token=preview.get('token')
    if not isinstance(token,str) or not re.fullmatch('[a-f0-9]{48}',token):raise RuntimeError('Remote node did not prepare a plan')
    if type(preview.get('expires_in')) is not int or not 1<=preview['expires_in']<=300:raise ValueError('Invalid plan lifetime')
    identifier=uuid.uuid4().hex;created=time.time()
    with database() as db:
        db.execute('begin immediate')
        assert_not_retiring(db,node)
        if db.execute('select 1 from jobs where node=? and token=?',(node,token)).fetchone():raise ValueError('This plan is already in the queue')
        db.execute('insert into jobs values(?,?,?,?,?,?,?,?,?)',(identifier,node,action,json.dumps(params),token,created,created+preview['expires_in'],'prepared',None))
    return {'id':identifier,'node':node,'action':action,'params':params,'expires_in':min(300,preview['expires_in']),'state':'prepared'}


def approve(identifier):
    with database() as db:
        db.execute('begin immediate');row=db.execute('select state,expires,node from jobs where id=?',(identifier,)).fetchone()
        if not row or row['state']!='prepared' or row['expires']<time.time():raise ValueError('Plan is not awaiting confirmation or expired')
        assert_not_retiring(db,row['node'])
        db.execute("update jobs set state='queued' where id=?",(identifier,))
    # Wake the worker after the commit. The periodic timer remains a fallback.
    if os.name == 'posix' and DB == Path('/var/lib/dkbox2/management/jobs.sqlite'):
        try:
            subprocess.run(['systemctl','start','--no-block','dkbox2-management-jobs.service'],
                           capture_output=True, timeout=3, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass


def cancel(identifier):
    with database() as db:
        db.execute('begin immediate')
        if db.execute("update jobs set state='cancelled' where id=? and state in ('prepared','queued')",(identifier,)).rowcount!=1:raise ValueError('Only unstarted jobs may be cancelled')


def _work():
    with database() as db:
        db.execute('begin immediate')
        if db.execute("select count(*) from jobs where state in ('running','unknown')").fetchone()[0]:return {'started':False,'reason':'Resolve the unfinished operation first'}
        row=db.execute("select * from jobs where state='queued' order by created limit 1").fetchone()
        if not row:return {'started':False}
        job=dict(row)
        assert_not_retiring(db,job['node'])
        if job['expires']<time.time():
            db.execute("update jobs set state='expired' where id=?",(job['id'],));return {'started':False,'expired':job['id']}
        db.execute("update jobs set state='running' where id=?",(job['id'],))
    try:
        result=remote(job['node'],{'action':job['action'],'params':json.loads(job['params']),'phase':'apply','token':job['token']})
        state='unknown' if result.get('exit_code')==-1 else 'succeeded' if result.get('ok') else 'failed'
    except Exception:
        state='unknown';result={'ok':False,'output':'Delivery interrupted; reconcile against remote audit before any further operation'}
    with database() as db:db.execute('update jobs set state=?,result=? where id=?',(state,json.dumps(result),job['id']))
    return {'id':job['id'],'state':state,'result':result}


def assert_not_retiring(db,node):
    if db.execute("select 1 from sqlite_master where name='node_retirement_rows'").fetchone():
        if db.execute("select 1 from node_retirement_rows where node=? and state='applied'",(node,)).fetchone():
            raise ValueError('Нода выводится из эксплуатации; новые задания запрещены')


def reconcile(identifier):
    with database() as db:
        row=db.execute('select * from jobs where id=?',(identifier,)).fetchone()
        if not row:raise ValueError('Unknown job')
        job=dict(row)
    if job['state'] not in ('running','unknown'):return {'id':identifier,'state':job['state']}
    observed=remote(job['node'],{'action':'operation-status','token':job['token']})
    if observed.get('state') in ('succeeded','failed','cancelled'):
        with database() as db:db.execute('update jobs set state=?,result=? where id=?',(observed['state'],json.dumps(observed['result']),identifier))
        return {'id':identifier,'state':observed['state'],'result':observed['result']}
    # Never redeliver automatically: a missing response does not prove failure.
    return {'id':identifier,'state':job['state'],'remote_state':observed.get('state'),'requires_review':True}


def cancel_delivery(identifier):
    """Cancel an uncertain delivery only when the node proves it never started.

    A status read alone races with a delayed SSH request. The node instead
    atomically consumes the prepared token; a delayed apply can no longer run.
    Running/unknown/missing operations remain blocked, never replayed.
    """
    with database() as db:
        row=db.execute('select * from jobs where id=?',(identifier,)).fetchone()
        if not row or row['state'] not in ('running','unknown'):raise ValueError('Only uncertain delivery can be reconciled this way')
        job=dict(row)
    remote(job['node'],{'action':'operation-cancel','token':job['token']})
    return reconcile(identifier)


def listing():
    with database() as db:return [dict(r) for r in db.execute('select id,node,action,created,state,result from jobs order by created desc limit 100')]


def work():
    from cluster_fence import access
    # Polling an empty queue is read-only. Never acquire a distributed
    # reservation or archive the whole registry for an idle timer tick.
    if DB.is_file():
        with database() as db:
            if not db.execute("select 1 from jobs where state in ('queued','running','unknown') limit 1").fetchone():
                return {'started':False}
    with access(coordinator=True):return _work()


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['work','list','reconcile','cancel-delivery']);p.add_argument('--id');a=p.parse_args()
    if os.geteuid()!=0:raise PermissionError('root required')
    if json.loads(Path('/etc/dkbox2/management.json').read_text()).get('role')!='primary':raise ValueError('Queue runs on the primary only')
    os.umask(0o077)
    result=work() if a.action=='work' else listing() if a.action=='list' else cancel_delivery(a.id) if a.action=='cancel-delivery' else reconcile(a.id)
    if a.action!='work' or result.get('started') is not False or 'reason' in result or 'expired' in result:
        print(json.dumps(result,ensure_ascii=False))


if __name__=='__main__':main()
