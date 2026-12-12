"""Resumable planned handover driver. No automatic election or forced promotion.

Participant adapters supply authenticated RPCs and native staging. This driver
does not manufacture readiness from a healthy subscription endpoint.
"""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from contextlib import closing
import uuid


class Journal:
    def __init__(self,path):
        p=Path(path)
        if not p.is_absolute() or p.is_symlink():raise ValueError('Private journal path required')
        p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        fd=os.open(p,os.O_CREAT|os.O_RDWR,0o600);os.close(fd);p.chmod(0o600)
        self.path=p
        with closing(sqlite3.connect(p)) as db:
            db.executescript('''pragma journal_mode=WAL; pragma synchronous=FULL;
            create table if not exists transfers(id text primary key, request text, phase text, certificate text);
            create table if not exists events(seq integer primary key,id text,phase text,at text default current_timestamp);
            create trigger if not exists events_no_update before update on events begin select raise(abort,'immutable'); end;
            create trigger if not exists events_no_delete before delete on events begin select raise(abort,'immutable'); end;''')
    def create(self,previous,target):
        if target==previous['primary'] or target not in previous['members']:raise ValueError('Invalid target')
        request={'previous':previous,'target':target};ident=uuid.uuid4().hex
        with closing(sqlite3.connect(self.path)) as db,db:
            if db.execute("select 1 from transfers where phase not in ('complete','aborted')").fetchone():raise ValueError('Resume unfinished transfer first')
            db.execute('insert into transfers values(?,?,?,null)',(ident,json.dumps(request,sort_keys=True),'created'))
            db.execute('insert into events(id,phase) values(?,?)',(ident,'created'))
        return ident
    def read(self,ident):
        with closing(sqlite3.connect(self.path)) as db:
            row=db.execute('select request,phase,certificate from transfers where id=?',(ident,)).fetchone()
        if row is None:raise ValueError('Unknown transfer')
        return json.loads(row[0]),row[1],json.loads(row[2]) if row[2] else None
    def save(self,ident,phase,certificate=None):
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('update transfers set phase=?,certificate=coalesce(?,certificate) where id=?',(phase,json.dumps(certificate,sort_keys=True) if certificate else None,ident))
            db.execute('insert into events(id,phase) values(?,?)',(ident,phase))


def resume(journal,ident,participants):
    """participants: pinned node -> adapter, never browser-supplied proofs.

    Adapter methods are idempotent and durable across their process restart:
    status, preflight, freeze, export_native, stage_native, decide, adopt,
    apply_native, ready, activate, cancel. Transport failures leave journal and
    fences in place. The caller serializes drivers using an exclusive lock.
    """
    request,phase,certificate=journal.read(ident);previous=request['previous'];target=request['target'];primary=previous['primary']
    if set(participants)!=set(previous['members']):raise ValueError('Exact participant set required')
    if phase=='complete':
        for n in [n for n in previous['members'] if n!=target]+[target]:participants[n].finish(certificate)
        return {'id':ident,'phase':'complete','primary':target}
    if phase in ('aborting','aborted'):raise ValueError('Transfer was aborted; do not activate')
    if certificate is None:
        # A lost decision reply is recovered through the SAME durable ID; never
        # recompute a transfer from the now changed coordinator state.
        if phase=='deciding':
            certificate=participants[primary].decision(ident)
            if certificate is None:raise ValueError('Decision unresolved; retry source before doing anything else')
        else:
            for n,p in participants.items():p.preflight(previous,target)
            journal.save(ident,'freezing')
            for p in participants.values():p.freeze(ident,previous)
            proofs={}
            for n,p in participants.items():
                s=p.status()
                if s['state']!=previous or not s['frozen'] or s['pending_operations']!=0 or not s['adapter_ready']:raise ValueError('Participant not ready')
                proofs[n]={'epoch':previous['epoch'],'revision':previous['revision'],'snapshot':previous['snapshot'],'fenced':True,'adapter_ready':True,'pending_operations':0}
            archive=participants[primary].export_native(ident)
            checksum=hashlib.sha256(archive).hexdigest()
            if participants[target].stage_native(ident,archive,checksum)!=checksum:raise ValueError('Native archive not confirmed')
            # Persist the exact proposed certificate BEFORE invoking decide, so
            # a crash cannot lose the request necessary to replay its decision.
            next_state={**previous,'members':list(previous['members']),'primary':target,'epoch':previous['epoch']+1}
            certificate={'id':ident,'previous':previous,'next':next_state,'proofs':proofs}
            journal.save(ident,'deciding',certificate)
    if phase!='activating':
        # decide() MUST return the persisted decision when the reply was lost.
        confirmed=participants[primary].decide(certificate)
        if confirmed!=certificate:raise ValueError('Coordinator decision differs')
        journal.save(ident,'decided',certificate)
        for p in participants.values():p.adopt(certificate)
        for n,p in participants.items():p.apply_native(certificate,import_archive=n==target)
        ready={}
        for n,p in participants.items():
            if p.ready(certificate) is not True:raise ValueError('Native runtime not ready')
            s=p.status()
            if s['state']!=certificate['next'] or not s['frozen']:raise ValueError('Decision not installed everywhere')
            ready[n]=s['state']
        journal.save(ident,'activating',certificate)
    else:
        # Some nodes may already be active after a lost reply. Re-check native
        # state and the exact decision, but do not require them to be frozen.
        ready={}
        for n,p in participants.items():
            if p.ready(certificate) is not True:raise ValueError('Runtime readiness lost')
            s=p.status()
            if s['state']!=certificate['next']:raise ValueError('State changed during activation')
            ready[n]=s['state']
    # The new writer is released LAST; no other participant can become primary.
    order=[n for n in previous['members'] if n!=target]+[target]
    for n in order:participants[n].activate(certificate,ready)
    for p in participants.values():
        s=p.status()
        if s['frozen'] or s['state']!=certificate['next']:raise ValueError('Activation not confirmed')
    journal.save(ident,'complete',certificate)
    for n in [n for n in previous['members'] if n!=target]+[target]:participants[n].finish(certificate)
    return {'id':ident,'phase':'complete','primary':target}


def abort(journal,ident,participants):
    request,phase,certificate=journal.read(ident)
    if phase in ('deciding','decided','activating','complete') or certificate is not None:raise ValueError('Decision possible or committed; resume, do not roll back')
    old=request['previous']
    if set(participants)!=set(old['members']):raise ValueError('Missing participant')
    for p in participants.values():
        if p.status()['state']!=old:raise ValueError('Decision exists; cannot abort')
    journal.save(ident,'aborting')
    for n in [n for n in old['members'] if n!=old['primary']]+[old['primary']]:
        s=participants[n].status()
        if s['frozen'] or s.get('native_pending')==ident:participants[n].cancel(ident,old)
    journal.save(ident,'aborted')
    return {'id':ident,'phase':'aborted'}
