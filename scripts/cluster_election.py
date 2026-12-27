"""Opt-in, crash-safe coordinator elections. No timed write leases.

A writer holds durable reservations on a strict majority. An interrupted write
can block election until recovery. Losing connectivity never expires a hold.
Only peer identities authenticated by the existing handover channel are used.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, closing, ExitStack
from pathlib import Path
import json
import os
import re
import sqlite3
import time
import uuid

import cluster_native as native
import cluster_standby as vault

POLICY=Path('/etc/dkbox2/coordinator-auto.json')
PAUSE=60
canonical=vault.canonical


def term(s):
    return [s['epoch'],s['primary'],s['members']]


def digest(item):
    return vault.sha(canonical(item))


def votes_needed(s):
    return len(s['members'])//2+1


def majority(s,peers):
    return len(set(peers)&set(s['members']))>=votes_needed(s)


def installation_mode(state,requested):
    size=len(state['members'])
    if size<1 or requested and size>7:raise ValueError('Недопустимый состав группы')
    if size==1:return 'Одна нода · локальное управление без выборов'
    if not requested or size==2:
        return 'Ручная передача роли · нужны все участники. При потере координатора автоматической смены нет'
    return f'Автовыбор · для общей записи нужны {votes_needed(state)} из {size}'


def decision(s,target,archive):
    if target not in s['members'] or target==s['primary'] or not re.fullmatch('[0-9a-f]{64}',archive):
        raise ValueError('Invalid successor')
    return dict(previous=s,next=dict(s,primary=target,epoch=s['epoch']+1),
                archive=archive,id=digest([s,target,archive])[:32])


def enabled(c):
    if not POLICY.exists() and not POLICY.is_symlink():return False
    if POLICY.is_symlink() or json.loads(POLICY.read_bytes())!=dict(version=1,node=c['node']):
        raise ValueError('Invalid election policy')
    return True


@contextmanager
def tx(c):
    with closing(sqlite3.connect(c['database'],timeout=5,isolation_level=None)) as db:
        db.execute('pragma synchronous=FULL')
        db.execute('begin immediate')
        db.execute('create table if not exists coordinator_journal(epoch integer primary key,data blob not null)')
        raw,frozen=db.execute('select snapshot,frozen from cluster_state where id=1').fetchone()
        bundle=json.loads(raw)
        s=bundle['state']
        row=db.execute('select data from coordinator_journal where epoch=?',(s['epoch'],)).fetchone()
        log=json.loads(row[0]) if row else dict(holds=[],vote=None,required=None,missing=None)
        yield db,s,log,bool(frozen),bundle
        encoded=canonical(log)
        if not row or row[0]!=encoded:
            db.execute('insert or replace into coordinator_journal values(?,?)',(s['epoch'],encoded))
        db.commit()


def safe_packet(c,s,log):
    path=Path(c['database']).parent/'standby/current'
    if not path.is_file():return None
    packet=json.loads(path.read_bytes())
    header=packet['archive']['header']
    if (packet['node']!=c['node'] or header['state']!=s or
            log['required'] not in (None,header['sha256'])):return None
    return packet


def terminal_key():
    # Ephemeral per-operation signature. Only the public commitment survives
    # a crash. Never persist or transfer the private signing key.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    private=Ed25519PrivateKey.generate()
    public=private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
    return private,public


def completion(private,public,s,required,archive):
    body=dict(protocol='dkbox2-close-v1',state=s,required=required,public=public,archive=archive)
    return dict(body,signature=private.sign(canonical(body)).hex())


def authentic(receipt,key,s,required):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        if not isinstance(receipt,dict) or not re.fullmatch('[a-f0-9]{64}',required):return False
        public=receipt['public']
        if digest(public)[:32]!=key:return False
        archive=receipt['archive']
        if not re.fullmatch('[a-f0-9]{64}',archive):return False
        body=dict(protocol='dkbox2-close-v1',state=s,required=required,public=public,archive=archive)
        if set(receipt)!=set(body)|{'signature'} or any(receipt[k]!=v for k,v in body.items()):return False
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
            bytes.fromhex(receipt['signature']),canonical(body))
        return True
    except (InvalidSignature,TypeError,ValueError,KeyError):return False


def remember(log,key,receipt):
    items=log.setdefault('closed',{})
    items[key]=receipt
    order=log.setdefault('order',[])
    if key not in order:order.append(key)
    while len(order)>16:items.pop(order.pop(0),None)


def reconcile(c,s,views):
    # A peer may carry the vanished writer's signed receipt. A response
    # cannot authorize a different operation, configuration or epoch.
    with tx(c) as (_,current,log,frozen,_):
        if frozen or current!=s or log['vote'] or len(log['holds'])!=1:return False
        key=log['holds'][0]
        if key not in log.get('recoverable',[]):return False
        folder=Path(c['database']).parent/'standby'
        for v in views.values():
            receipt=v.get('closed',{}).get(key)
            if not receipt or v['state']!=s:continue
            required=receipt['required']
            if not authentic(receipt,key,s,required):continue
            # The source can fail between durable staging and activation.
            # Only promote the exact local packet covered by its receipt.
            for name in ('current','pending'):
                path=folder/name
                if not path.is_file():continue
                packet=json.loads(path.read_bytes())
                header=packet['archive']['header']
                if (packet['node']!=c['node'] or header['state']!=s or
                        header['sha256']!=required or digest(packet['archive'])!=receipt['archive']):continue
                if name=='pending':
                    vault.commit(c['node'],s,s['primary'],receipt['archive'],folder)
                log.update(holds=[],required=required,recoverable=[],missing=None)
                remember(log,key,receipt)
                return True
        return False


def checkpoint(c,s,required,prepared):
    # Refresh standby on a completed change, not on every read-only menu.
    import cluster_menu as cm
    from orbit_recovery import rpc as transport
    current=cm.local(c,'status')
    state=current['state']
    if current['frozen'] or term(state)!=term(s):return None
    existing=safe_packet(c,state,{'required':required})
    if not existing:
        if Path(c['database']).parent/'standby'!=vault.STORE:return None
        vault.replicate(c,state,transport,prepared=prepared)
        existing=safe_packet(c,state,{'required':required})
    return (state,digest(existing['archive'])) if existing else None


def probe(c):
    # Go serializes State before Bundle. Only the liveness probe can use
    # the prefix. All decisions still read the entire snapshot under tx().
    with closing(sqlite3.connect(Path(c['database']).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('begin')
        frozen=db.execute('select frozen from cluster_state where id=1').fetchone()[0]
        if hasattr(db, 'blobopen'):
            # SQL substr() materializes the entire BLOB first. Keep both reads
            # inside the same read transaction, without retaining a BLOB handle.
            with db.blobopen('cluster_state', 'snapshot', 1, readonly=True) as blob:
                prefix=blob.read(4096)
        else:
            prefix=db.execute('select substr(snapshot,1,4096) from cluster_state where id=1').fetchone()[0]
        state=None
        if prefix.startswith(b'{"state":'):
            try:
                state=json.JSONDecoder().raw_decode(prefix[9:].decode('utf8','ignore'))[0]
            except ValueError:pass
        if state is None:
            state=json.loads(db.execute('select snapshot from cluster_state where id=1').fetchone()[0])['state']
        if not db.execute("select 1 from sqlite_master where type='table' and name='coordinator_journal'").fetchone():
            return state,{},True
        row=db.execute('select data from coordinator_journal where epoch=?',(state['epoch'],)).fetchone()
        return state,json.loads(row[0]) if row else {},bool(frozen)


def rpc(c,sender,q):
    if not enabled(c):raise ValueError('Automatic election disabled')
    if q['op']=='heartbeat':
        s,log,frozen=probe(c)
        if sender not in s['members'] or c['node'] not in s['members']:raise ValueError('Unknown peer')
        return dict(term=term(s),busy=bool(frozen or log.get('vote') or log.get('holds')))
    with tx(c) as (db,s,log,frozen,_):
        if sender not in s['members'] or c['node'] not in s['members']:raise ValueError('Unknown peer')
        op=q['op']
        if op=='status':
            archive=safe_packet(c,s,log)
            return dict(node=c['node'],state=s,closed=log.get('closed',{}),armed=bool(log.get('armed')),candidate=bool(log.get('candidate')),blocked=bool(frozen or log['holds']),
                        orphan=digest(log['holds']) if log['holds'] and sender==s['primary'] else None,
                        vote=log['vote'],archive=digest(archive['archive']) if archive else None,
                        committed=log.get('committed'))
        if frozen or q['term']!=term(s):raise ValueError('Old or frozen epoch')
        if op=='prepared':
            key=q['key']
            proof=q['receipt']
            if (sender!=s['primary'] or log['vote'] or key not in log.get('recoverable',[])
                    or not authentic(proof,key,s,proof['required'])):
                raise ValueError('Unverified checkpoint')
            if log.get('closed',{}).get(key,proof)!=proof:raise ValueError('Conflicting checkpoint')
            remember(log,key,proof)
            return True
        if op=='settle':
            # Only the current owner, under its exclusive local writers lock,
            # may clear the exact orphan set it observed. Never clear by age.
            if (sender!=s['primary'] or s!=q['state'] or log['vote'] or not log['holds']
                    or q['observed'].get(c['node'])!=digest(log['holds'])):
                raise ValueError('Reservation set changed')
            packet=safe_packet(c,s,dict(log,required=None))
            if (not packet or digest(packet['archive'])!=q['archive']
                    or packet['archive']['header']['sha256']!=q['required']):
                raise ValueError('Archive differs')
            log.update(holds=[],recoverable=[],required=q['required'],missing=None)
            return True
        if op in ('hold','release'):
            key=q['key']
            if sender!=s['primary'] or log['vote'] or not re.fullmatch('[0-9a-f]{32}',key):
                raise ValueError('Writer fenced')
            if op=='hold':
                if key in log.get('closed',{}):raise ValueError('Retired write key')
                if key not in log['holds']:
                    log['recoverable']=[key] if not log['holds'] else []
                    log['holds'].append(key)
                log['missing']=None
            elif key in log['holds']:
                receipt=q.get('receipt')
                if receipt and authentic(receipt,key,s,q.get('required')):
                    remember(log,key,receipt)
                log['holds'].remove(key)
                if key in log.get('recoverable',[]):log['recoverable'].remove(key)
                if q.get('required') is not None:log['required']=q['required']
            return True
        if op=='share':
            # A vote is cast by the local timer, never on a remote request.
            vote=log['vote']
            if not vote or vote['next']['primary']!=sender or q['id']!=vote['id'] or log['holds']:
                raise ValueError('No local decision')
            packet=safe_packet(c,s,log)
            if not packet or digest(packet['archive'])!=vote['archive']:raise ValueError('Archive changed')
            return packet
        raise ValueError('Invalid election operation')


def call(c,n,q):
    if n==c['node']:return rpc(c,n,q)
    import cluster_menu as cm
    import subprocess
    args=cm.remote_args(c,n,'handover')
    args[-1]='handover-coordinator'
    p=subprocess.run(args,input=canonical(q),capture_output=True,check=True,timeout=18)
    if len(p.stdout)>19*1024*1024:raise ValueError('Oversize')
    reply=json.loads(p.stdout)
    if reply['node']!=n:raise ValueError('Wrong voter')
    return reply['result']


def gather(c,members,q):
    def ask(n):
        try:return call(c,n,q)
        except Exception:return None
    with ThreadPoolExecutor(max_workers=7) as pool:
        return {n:r for n,r in zip(members,pool.map(ask,members)) if r is not None}


@contextmanager
def writer(c,s):
    if not enabled(c):
        yield
        return
    private,public=terminal_key()
    q=dict(op='hold',term=term(s),key=digest(public)[:32])
    granted=gather(c,s['members'],q)
    ok=c['node'] in granted and majority(s,granted)
    completed=False
    try:
        if not ok:raise ValueError('Запись закрыта. Нет подтверждения большинства или идёт смена координатора.')
        yield
        completed=True
    finally:
        required=receipt=None
        if ok and len(s['members'])>1:
            # A newer management edit must never be replaced by an old archive.
            try:required=vault.sha(vault.snapshot(s))
            except Exception:required='unconfirmed'
        if completed and required and required!='unconfirmed':
            try:
                def prepared(state,ident,checksum):
                    nonlocal receipt
                    if checksum!=required or term(state)!=term(s):raise ValueError('Snapshot changed')
                    receipt=completion(private,public,state,required,ident)
                    gather(c,s['members'],dict(q,op='prepared',receipt=receipt))
                current=checkpoint(c,s,required,prepared)
                if current and not receipt:receipt=completion(private,public,current[0],required,current[1])
            except Exception:
                # The hash still fences stale archives on a normal release.
                # An absent receipt cannot be used for emergency settlement.
                receipt=None
        gather(c,s['members'],dict(q,op='release',required=required,receipt=receipt))


def retire_superseded_vote(c,s,views):
    """Only retire a vote whose exact previous state can no longer win.

    Revisions within a term cannot decrease. Require a later identical
    checkpoint from a majority including both parties, not just a heartbeat.
    The local old archive remains ineligible until a fresh checkpoint arrives.
    """
    me=c['node']
    own=views.get(me,{})
    vote=own.get('vote')
    if not vote or own.get('state')!=s or own.get('blocked') or me==s['primary']:
        return False
    target=vote['next']['primary']
    if vote!=decision(s,target,vote['archive']):return False
    leader=views.get(s['primary'],{})
    newer=leader.get('state')
    if not newer or term(newer)!=term(s) or newer['revision']<=s['revision']:return False
    archive=leader.get('archive')
    if not archive:return False
    agreeing={n for n,v in views.items() if n in s['members'] and v.get('node')==n
              and v['state']==newer and v['armed'] and not v['blocked'] and not v['vote']
              and v['archive']==archive}
    if not {s['primary'],target}<=agreeing or not majority(s,agreeing):return False
    if any(v.get('committed')==vote or term(v['state'])!=term(s) for v in views.values()):return False
    with tx(c) as (_,current,log,frozen,_bundle):
        if (frozen or current!=s or log['vote']!=vote or log['holds'] or not log.get('armed')
                or log.get('installing') or (Path(c['database']).parent/'native-handover.pending').exists()):
            return False
        log.update(vote=None,missing=None,required='unconfirmed',
                   retired_vote=dict(id=vote['id'],revision=newer['revision'],witnesses=sorted(agreeing)))
        return True


def record_vote(c,views,healthy,boot,now):
    with tx(c) as (_,s,log,frozen,_bundle):
        if log['vote']:return log['vote']
        if frozen or log['holds'] or not healthy or s['primary'] in views or c['node']==s['primary']:
            log['missing']=None
            return
        packet=safe_packet(c,s,log)
        if not packet:
            log['missing']=None
            return
        archive=digest(packet['archive'])
        eligible=sorted(n for n,v in views.items() if v['state']==s and v['armed'] and not v['blocked']
                        and v['archive']==archive and n!=s['primary'])
        if c['node'] not in eligible or not majority(s,eligible):
            log['missing']=None
            return
        target=next((n for n in eligible if views[n]['candidate']),None)
        if not target:
            log['missing']=None
            return
        stamp=log['missing']
        if not stamp or stamp[:2]!=[boot,target] or not 0<=now-stamp[3]<=50:
            log['missing']=[boot,target,now,now]
            return
        stamp[3]=now
        if now-stamp[2]<PAUSE:return
        log['vote']=decision(s,target,archive)
        return log['vote']


def matching(views,d):
    return [n for n,v in views.items() if n in d['previous']['members'] and
            ((v['vote']==d and v['state']==d['previous'] and not v['blocked'])
             or v.get('committed')==d)]


def commit(c,d,views):
    # The caller obtained each response over a distinct pinned identity.
    old=d['previous'];new=d['next'];node=c['node']
    if d!=decision(old,new['primary'],d['archive']) or not majority(old,matching(views,d)):
        raise ValueError('Decision not confirmed')
    if node!=new['primary'] and views.get(new['primary'],{}).get('committed')!=d:
        raise ValueError('Wait for candidate')
    with tx(c) as (db,s,log,frozen,bundle):
        if s==new:return
        if node==new['primary'] and not log.get('candidate'):raise ValueError('Missing management channels')
        if s!=old or frozen or not log.get('armed') or log['holds'] or (node==new['primary'] and log['vote']!=d):
            raise ValueError('Local operation or state conflict')
        bundle['state']=new
        db.execute('update cluster_state set snapshot=?,frozen=1 where id=1',(canonical(bundle),))
        db.execute('insert into operations values(?,?,?,?,?)',(d['id'],digest(d),'coordinator-elected',
                   new['revision'],time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())))
        pending=dict(armed=True,candidate=log['candidate'],entries=log['entries'],holds=[],vote=None,missing=None,required=None,installing=d)
        db.execute('insert into coordinator_journal values(?,?)',(new['epoch'],canonical(pending)))


def finish(c,d,participant):
    target=c['node']==d['next']['primary']
    marker=Path(c['database']).parent/'native-handover.pending'
    if not marker.exists():native.atomic(marker,d['id'].encode())
    if marker.read_text()!=d['id']:raise ValueError('Different transfer')
    participant.apply_native(d,target)
    if not participant.ready(d):raise ValueError('Adapter not ready')
    with tx(c) as (db,s,log,frozen,_):
        if s!=d['next'] or log.get('installing')!=d or not frozen:raise ValueError('Stale activation')
        db.execute('update cluster_state set frozen=0 where id=1')
        log['committed']=log.pop('installing')
    participant.finish(d)

def candidate_data(c,d,views,p):
    voters=matching(views,d)
    q=dict(op='share',term=term(d['previous']),id=d['id'])
    packets=gather(c,voters,q)
    if not majority(d['previous'],packets):raise ValueError('Недостаточно частей архива')
    if any(n!=packet['node'] or digest(packet['archive'])!=d['archive'] for n,packet in packets.items()):
        raise ValueError('Wrong archive')
    raw=vault.restore(list(packets.values()),d['previous'])
    folder=native.directory(p.root,d['id'])
    archive=folder/'incoming.tar'
    native.atomic(archive,raw)
    native.prepare(p.root,d['id'],archive,c['node'])


def candidate_ready(c,p,s):
    if p.root==Path('/'):
        from management_jobs import nodes
        # A voter needs its console and handover keys. Only a potential
        # coordinator needs the full set of bounded service channels.
        if not set(s['members'])-{c['node']}<=nodes():return False
        p.channels(s,c['node'])
        for name in p.TIMERS:
            for ext in ('.timer','.service'):
                if not Path('/etc/systemd/system',name+ext).is_file():
                    raise ValueError('Не подготовлены службы управления')
    return True


def inventory(c,p,s):
    from cluster_transfer_rpc import Remote
    from cluster_users import Entry
    if p.root==Path('/'):
        import cluster_menu as cm
        import subprocess
        for n in set(s['members'])-{c['node']}:
            cmd=cm.remote_args(c,n,'console')
            cmd[-1]='console-check'
            result=subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,timeout=15,check=True)
            if json.loads(result.stdout)!=dict(node=n,purpose='console'):
                raise ValueError('Не подтверждена консоль участника')
    entries={}
    for n in s['members']:
        info=(Entry(p.root) if n==c['node'] else Remote(c,n)).user_inventory()
        if info['node']!=n or info['protocol']!=1 or not info['address'] or info['address'] in entries.values():
            raise ValueError('Не подтверждены адреса входов')
        entries[n]=info['address']
    return entries


def selected_entries(c,state,addresses):
    if not enabled(c):
        from cluster_rejoin import entries
        return entries(c,state)
    with tx(c) as (_,s,log,frozen,_bundle):
        if frozen or s!=state:raise ValueError('Управление изменилось')
        entries=log.get('entries')
        if not entries:return state['members']
        if set(entries)!=set(s['members']) or not addresses<=set(entries.values()):
            raise ValueError('Проверьте адреса входов перед изменением пользователей')
        return [n for n in state['members'] if entries[n] in addresses]


class PollChanged(ValueError):
    """No election work has started and the stale transaction must roll back."""


def poll_snapshot(c,p):
    # A replica may advance between the participant read and the SQLite
    # snapshot. Retry only these initial reads, never a recovery or vote.
    for attempt in range(2):
        s=p.go('status')['state']
        try:
            with tx(c) as (_,current,log,frozen,_bundle):
                if current!=s:raise PollChanged('Changed during poll')
                return s,log,frozen
        except PollChanged:
            if attempt:raise


def step(c,p,boot,now):
    """Run under the local exclusive write lock, with independently sampled voters."""
    node=c['node']
    s,log,frozen=poll_snapshot(c,p)
    pending=log.get('installing')
    done=log.get('committed')
    marker=Path(c['database']).parent/'native-handover.pending'
    if pending:
        finish(c,pending,p)
        return 'resumed'
    if marker.exists() and done and marker.read_text()==done['id']:
        p.finish(done)
        return 'timers-restored'
    if frozen or marker.exists():return 'planned-transfer'
    from device_limits import edit_marker,recover_edit
    if edit_marker(c).exists() or edit_marker(c).is_symlink():
        if log['vote'] or log.get('installing'):return 'limits-blocked'
        return recover_edit(c,s)
    views=gather(c,s['members'],dict(op='status'))
    if node not in views:return 'local-unavailable'
    if log['vote'] and not p.pending() and retire_superseded_vote(c,s,views):
        return 'stale-vote-retired'
    if log['holds'] and (s['primary'] not in views or node==s['primary']) and not p.pending() and reconcile(c,s,views):
        return 'receipt-recovered'
    orphan={n:v['orphan'] for n,v in views.items() if v.get('orphan')}
    if orphan and node==s['primary']:
        if not majority(s,[n for n,v in views.items() if v['state']==s and not v['vote']]) or p.pending():
            return 'recovery-blocked'
        # tick() owns writers.lock exclusively, so no live local writer
        # can have an outstanding reservation at this point.
        packet=safe_packet(c,s,dict(log,required=None))
        if not packet:return 'waiting-for-checkpoint'
        required=vault.sha(vault.snapshot(s,p.root))
        if packet['archive']['header']['sha256']!=required:return 'waiting-for-checkpoint'
        replies=gather(c,list(orphan),dict(op='settle',term=term(s),state=s,observed=orphan,
                                        archive=digest(packet['archive']),required=required))
        return 'recovered' if set(replies)==set(orphan) else 'recovery-blocked'
    if not log.get('armed'):
        if set(views)!=set(s['members']) or any(v['state']!=s or v['blocked'] for v in views.values()):
            return 'waiting-for-enrollment'
        if not p.status()['adapter_ready']:return 'waiting-for-adapter'
        if p.root==Path('/'):
            from candidate_peer import enroll
            enroll(c)
        entries=inventory(c,p,s)
        can_lead=candidate_ready(c,p,s)
        with tx(c) as (_,current,record,_,_bundle):
            if current!=s:raise ValueError('Changed during enrollment')
            record.update(armed=True,candidate=can_lead,entries=entries)
    # A returned former leader must obtain the same decision independently.
    for view in views.values():
        d=view.get('committed')
        if d and d['previous']==s and majority(s,matching(views,d)) and views.get(d['next']['primary'],{}).get('committed')==d:
            if p.pending():return 'pending-local-work'
            commit(c,d,views)
            native.atomic(marker,d['id'].encode())
            finish(c,d,p)
            return 'joined'
    health=p.status()
    ready=health['adapter_ready'] and not health['pending_operations'] and health['state']==s
    d=record_vote(c,views,ready,boot,now)
    if not d:return 'observing'
    if not ready or d['next']['primary']!=node:return 'voted'
    if node not in matching(views,d) or not majority(s,matching(views,d)):return 'waiting-for-votes'
    candidate_data(c,d,views,p)
    commit(c,d,views)
    native.atomic(marker,d['id'].encode())
    finish(c,d,p)
    return 'promoted'


def recent(c):
    with closing(sqlite3.connect(Path(c['database']).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        timestamp=db.execute('select published_at from cluster_state where id=1').fetchone()[0]
        return 0<=time.time()-timestamp<600


def availability(c,s):
    # Reachability is diagnostic only. Never count a heartbeat as a vote.
    replies=gather(c,s['members'],dict(op='heartbeat'))
    same=[n for n in s['members'] if replies.get(n,{}).get('term')==term(s)]
    lines=[f'На связи с той же ролью и составом: {len(same)} из {len(s["members"])}',
           f'Для общей записи нужно подтверждений: {votes_needed(s)}']
    missing=[n.upper() for n in s['members'] if n not in replies]
    other=[n.upper() for n in replies if n not in same]
    if missing:lines.append('Нет ответа: '+', '.join(missing))
    if other:lines.append('Другая версия управления: '+', '.join(other))
    if not majority(s,same):
        lines.append('Большинство не подтверждено. Общие изменения недоступны.')
        lines.append('Локальные службы и выдача сохранённых подписок проверяются отдельно.')
    elif s['primary'] not in same:
        lines.append('Координатор недоступен. Дождитесь решения участников.')
    else:lines.append('Координатор на связи. Право записи проверяется при каждой операции.')
    return lines


def summary(c,status):
    s=status['state']
    lines=['Координатор изменений · '+s['primary'].upper(),
           f"Версия {s['revision']} · подписок {status['subscriptions']}"]
    if status['frozen']:lines.append('Запись приостановлена')
    if not s.get('members'):return '\n'.join(lines+['Состав группы не подтверждён'])
    if not enabled(c):return '\n'.join(lines+[installation_mode(s,False)])
    lines.extend(availability(c,s))
    with tx(c) as (_,_,log,_,_bundle):
        if not log.get('armed'):lines.append('Ожидается сверка состава всех участников')
        elif log['vote']:lines.append('Голос за '+log['vote']['next']['primary'].upper()+' · запись закрыта')
        elif log['holds']:lines.append('Есть незавершённые операции записи')
        elif log['missing']:lines.append('Проверяется доступность координатора')
        else:lines.append('Автоматические выборы включены')
        if log.get('armed'):
            lines.append('Эта нода может принять управление' if log.get('candidate') else 'Эта нода голосует и открывает консоль координатора')
    return '\n'.join(lines)


def healthy_round(c):
    # The usual path must not hold writers.lock during network I/O.
    # A heartbeat never grants a vote, releases a reservation or permits a write.
    s,log,frozen=probe(c)
    if (frozen or not log.get('armed') or log['vote'] or log['missing']
            or log['holds'] or log.get('installing')):return False
    if (Path(c['database']).parent/'native-handover.pending').exists():return False
    from device_limits import edit_marker
    if edit_marker(c).exists() or edit_marker(c).is_symlink():return False
    owner=s['primary']
    if owner==c['node']:
        # Detect a returned former coordinator and orphaned remote holds.
        peers=[n for n in s['members'] if n!=owner]
        replies=gather(c,peers,dict(op='heartbeat'))
        return majority(s,[owner,*replies]) and all(
            r['term']==term(s) and not r['busy'] for r in replies.values())
    replies=gather(c,[owner],dict(op='heartbeat'))
    return owner in replies and replies[owner]['term']==term(s)


def tick(c):
    from cluster_transfer_rpc import local_participant
    from cluster_fence import access,WriterBusy
    if not enabled(c):raise ValueError('Not enrolled')
    if healthy_round(c):return 'observing'
    with ExitStack() as stack:
        try:
            stack.enter_context(access(exclusive=True))
        except WriterBusy:
            # A local publication may still hold durable reservations.
            # Let the timer retry without ever treating this as a heartbeat.
            return 'deferred-writer-busy'
        return step(c,local_participant(c,c['node']),Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                    time.clock_gettime(time.CLOCK_BOOTTIME))


def install(c):
    import cluster_menu as cm
    import subprocess
    state=cm.local(c,'status')
    members=state['state']['members']
    if state['frozen'] or not 3<=len(members)<=7 or c['node'] not in members:
        raise ValueError('Для автоматической смены нужны 3–7 участников с подтверждённым составом')
    directory=Path('/etc/systemd/system')
    name='dkbox2-coordinator-election'
    service="""[Unit]
Description=DKBOX coordinator quorum
After=network-online.target
[Service]
Type=oneshot
TimeoutStartSec=240
UMask=0077
ExecStart=/usr/bin/python3 /opt/dkbox2/scripts/cluster_election.py tick
"""
    timer="""[Unit]
Description=DKBOX coordinator poll
[Timer]
OnBootSec=45s
OnUnitInactiveSec=15s
AccuracySec=1s
[Install]
WantedBy=timers.target
"""
    for suffix,data in [('service',service),('timer',timer)]:
        native.atomic(directory/(name+'.'+suffix),data.encode())
    native.atomic(POLICY,canonical(dict(version=1,node=c['node'])))
    subprocess.run(['systemctl','daemon-reload'],check=True)
    subprocess.run(['systemctl','enable','--now',name+'.timer'],check=True)


if __name__=='__main__':
    import sys
    import cluster_menu
    if os.geteuid()!=0 or os.getenv('SSH_ORIGINAL_COMMAND'):raise SystemExit('Local administrator required')
    if sys.argv[1:]==['install']:install(cluster_menu.settings())
    elif sys.argv[1:]==['tick']:print(tick(cluster_menu.settings()))
    else:raise SystemExit('Expected tick or install')
