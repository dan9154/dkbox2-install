"""Preflight and temporary write fences for replacing a fixed HWID registrar.

No live policy is written. Migration must fence legacy enrolments everywhere
and repeat this check before activating the same baseline on every voter.
"""
from account_sync import APPS, HEX, confirmed, fingerprint, subjects


def snapshot(c, db, state, policy):
    if (policy['registrar']=='@cluster' or c['node'] not in state['members']
            or policy['registrar'] not in state['members']):
        raise ValueError('Expected fixed registrar')
    limits=subjects(db,policy)
    if not limits or any(
            row['mode']=='observe' or row['subject'] not in limits
            or not db.execute('SELECT 1 FROM subscription_responses WHERE path_hash=?',(link,)).fetchone()
            for link,row in policy['links'].items()):
        raise ValueError('Unverified subscription')
    rows=confirmed(db,policy)['rows']
    return dict(node=c['node'],epoch=state['epoch'],members=sorted(state['members']),
                primary=state['primary'],policy=fingerprint(policy),rows=rows)


def prepare(policy,samples):
    """From independently authenticated responses, never a union of caches."""
    origin=policy['registrar']
    if origin=='@cluster' or origin not in samples:
        raise ValueError('Fixed registrar unavailable')
    master=samples[origin]
    roster=master['members']
    if sorted(samples)!=roster or not 1<=len(roster)<=7:
        raise ValueError('Missing voter')
    limits={r['subject']:r['limit'] for r in policy['links'].values()}
    seed={uid:[] for uid in limits}
    identities=set()
    for uid,device,agent,stamp in sorted(master['rows']):
        if (uid not in seed or not HEX.fullmatch(device) or agent not in APPS
                or type(stamp) is not int or stamp<=0 or (uid,device) in identities
                or len(seed[uid])>=limits[uid]):
            raise ValueError('Invalid registration')
        identities.add((uid,device))
        seed[uid].append(dict(ID=device,Agent=agent,At=stamp))
    for node,row in samples.items():
        if (row['node']!=node or row['policy']!=fingerprint(policy)
                or row['epoch']!=master['epoch'] or row['members']!=roster
                or row['primary']!=master['primary'] or row['primary'] not in roster):
            raise ValueError('Policy or cluster mismatch')
        if {(uid,d) for uid,d,_,_ in row['rows']}!=identities:
            raise ValueError('Caches differ from the registrar')
    return dict(policy,registrar='@cluster',voters=roster,baseline=seed)

# Narrow migration lock. Existing IDs and unrelated subscription updates keep
# working. Enforce at SQLite level so even an old process cannot race the copy.
LOCKS = ('dkbox_fence_registration', 'dkbox_fence_new_ballot')


def fence(db):
    if not db.in_transaction:
        raise ValueError('Begin a write transaction first')
    db.execute('CREATE TABLE IF NOT EXISTS device_ballots(subject TEXT PRIMARY KEY, ledger BLOB NOT NULL)')
    if db.execute('SELECT 1 FROM device_ballots LIMIT 1').fetchone():
        raise ValueError('Previous ballots require reconciliation')
    db.execute("""CREATE TRIGGER dkbox_fence_registration BEFORE INSERT ON enrolled_devices
        WHEN NOT EXISTS (SELECT 1 FROM enrolled_devices WHERE subject=NEW.subject AND device=NEW.device)
        BEGIN SELECT RAISE(ABORT,'Device migration in progress'); END""")
    # Block writes that allocate a new identity, even before quorum or caching.
    db.execute("""CREATE TRIGGER dkbox_fence_new_ballot BEFORE INSERT ON device_ballots
        WHEN EXISTS (SELECT 1 FROM json_each(NEW.ledger,'$.Slots') slot
                     WHERE NOT EXISTS (SELECT 1 FROM enrolled_devices
                         WHERE subject=NEW.subject AND device=json_extract(slot.value,'$.ID')))
        BEGIN SELECT RAISE(ABORT,'Device migration in progress'); END""")


def unfreeze(db,expected):
    """Release only after validating the exact original per-person enrolments."""
    if not db.in_transaction:
        raise ValueError('Begin a write transaction first')
    for uid, devices in expected.items():
        current={row[0] for row in db.execute('SELECT device FROM enrolled_devices WHERE subject=?',(uid,))}
        if current!={d['ID'] for d in devices}:
            raise ValueError('Enrolments changed')
    if not expected:
        raise ValueError('Missing baseline')
    for name in LOCKS:
        db.execute('DROP TRIGGER '+name)


def lease_snapshot(db, cfg, node, uid, *, frozen_required=False):
    """Match the actual local ballot against its reporting copy before conversion.

    No fresh clock is inferred from old receipts. Return private state only to
    the trusted caller. Never log the snapshot.
    """
    import json
    from account_sync import authority
    if cfg['registrar']!='@cluster' or node not in cfg['voters'] or not HEX.fullmatch(uid):
        raise ValueError('Not a cluster registration')
    links=[k for k,r in cfg['links'].items() if r['subject']==uid]
    if not links or cfg.get('app_bindings',{}).get(uid):
        raise ValueError('Missing account or existing application bindings')
    rule=cfg['links'][links[0]]
    if any(cfg['links'][k]!=rule or not db.execute(
            'SELECT 1 FROM subscription_responses WHERE path_hash=?',(k,)).fetchone() for k in links):
        raise ValueError('Link changed')
    raw,frozen=db.execute('SELECT substr(snapshot,1,4096),frozen FROM cluster_state WHERE id=1').fetchone()
    if frozen!=int(frozen_required) or not raw.startswith(b'{"state":'):
        raise ValueError('Election or missing state')
    state=json.JSONDecoder().raw_decode(raw[9:].decode('utf8','ignore').lstrip())[0]
    primary=authority(cfg,state)
    found=db.execute('SELECT ledger FROM device_ballots WHERE subject=?',(uid,)).fetchone()
    if not found:raise ValueError('No verified vote')
    vote=json.loads(found[0])
    slots=vote['Slots']
    rows=db.execute('SELECT device,agent,enrolled FROM enrolled_devices WHERE subject=?',(uid,)).fetchall()
    if (vote['Epoch']!=state['epoch'] or not isinstance(slots,list)
            or not 1<=rule['limit']<=128 or len(slots)>rule['limit']
            or len({s['ID'] for s in slots})!=len(slots)
            or any(not HEX.fullmatch(s['ID']) or s['Agent'] not in APPS
                   or type(s['At']) is not int or s['At']<=0 for s in slots)
            or sorted(rows)!=sorted((s['ID'],s['Agent'],s['At']) for s in slots)):
        raise ValueError('Unconfirmed devices')
    base=cfg['baseline'][uid]
    if rule['mode']=='lease':
        if (base or type(vote.get('Serial')) is not int or vote['Serial']<=0
                or len(vote.get('Seen',[]))!=len(slots)
                or any(type(t) is not int or t<s['At'] for s,t in zip(slots,vote.get('Seen',[])))):
            raise ValueError('Invalid timed roster')
    elif (rule['mode'] not in ('transition','strict') or slots[:len(base)]!=base
          or vote.get('Serial') or vote.get('Seen')):
        raise ValueError('Unexpected permanent policy')
    return dict(uid=uid,policy=fingerprint(cfg),primary=primary,vote=vote)


def lease_plan(cfg,samples,now,days):
    """Prepare a timed policy or pin the CURRENT roster again (days=None).

    Require agreement by every voter for maintenance, not just quorum. This
    is not a switch for running services. Freeze all writers before applying.
    """
    from copy import deepcopy
    if (not samples or set(samples)!=set(cfg['voters']) or type(now) is not int or now<=0
            or days is not None and (type(days) is not int or not 1<=days<=365)):
        raise ValueError('Missing voters or invalid duration')
    prior=next(iter(samples.values()))
    if prior['policy']!=fingerprint(cfg) or any(row!=prior for row in samples.values()):
        raise ValueError('Disagreement between nodes')
    uid=prior['uid']
    new=deepcopy(cfg)
    vote=deepcopy(prior['vote'])
    slots=vote['Slots']
    if any(s['At']>now for s in slots) or any(t>now for t in vote.get('Seen',[])):
        raise ValueError('Registration clock ahead')
    for rule in new['links'].values():
        if rule['subject']!=uid:continue
        if days is None:
            if rule['mode']!='lease':raise ValueError('Not a timed roster')
            # Never reopen unidentified downloads after expiry.
            rule['mode']='strict'
            rule.pop('idle_days')
        else:
            if rule['mode'] not in ('transition','strict'):raise ValueError('Not permanent')
            rule.update(mode='lease',idle_days=days)
    if days is None:
        new['baseline'][uid]=deepcopy(slots)
        vote=dict(Epoch=vote['Epoch'],Slots=slots)
    else:
        new['baseline'][uid]=[]
        # Every imported registration gets a full initial period, even if
        # there are no historical receipts. Keep the original creation date.
        vote.update(Serial=1,Seen=[now]*len(slots))
    return dict(before=deepcopy(prior),policy=new,vote=vote)


def stage_lease_copy(db,cfg,node,plan):
    """Rehearse only on an isolated SQLite memory copy, never a service DB."""
    if not db.in_transaction or any(row[2] for row in db.execute('PRAGMA database_list')):
        raise ValueError('Requires a private memory transaction')
    return _stage_lease(db,cfg,node,plan,False)


def stage_frozen_lease(db,cfg,node,plan):
    """Stage a single voter under the existing cluster write fence.

    Caller owns BEGIN IMMEDIATE and the deployment of the matching policy on
    all voters before thaw. Never touch other subjects or VPN credentials.
    """
    if not db.in_transaction:raise ValueError('Missing transaction')
    return _stage_lease(db,cfg,node,plan,True)


def _stage_lease(db,cfg,node,plan,frozen):
    import json
    uid=plan['before']['uid']
    if lease_snapshot(db,cfg,node,uid,frozen_required=frozen)!=plan['before']:
        raise ValueError('State changed after review')
    with_lease=next(r for r in plan['policy']['links'].values() if r['subject']==uid)
    votes=plan['vote']
    if with_lease['mode']=='lease':
        if not votes['Slots']:raise ValueError('Empty roster does not need migration')
        when=votes['Seen'][0]
        if frozen and abs(db.execute('SELECT unixepoch()').fetchone()[0]-when)>60:
            raise ValueError('Clock skew or stale migration')
        days=with_lease['idle_days']
    else:
        when=db.execute('SELECT unixepoch()').fetchone()[0]
        days=None
    # Rebuild the proposed delta. Reject edits to an unrelated subject,
    # timestamps, a user limit, the voter set or the target policy.
    if plan!=lease_plan(cfg,dict.fromkeys(cfg['voters'],plan['before']),when,days):
        raise ValueError('Invalid policy change')
    db.execute('UPDATE device_ballots SET ledger=? WHERE subject=?',
               (json.dumps(votes).encode(),uid))
    return lease_snapshot(db,plan['policy'],node,uid,frozen_required=frozen)
