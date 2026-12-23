"""Bounded cluster operations for the subscription admission policy.

No VPN credentials, device IDs or clear subscription paths cross the RPC.
A change never discards registrations, even when the limit is disabled.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from copy import deepcopy
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import uuid

import account_sync as sync
from cluster_menu import settings, remote_args

DEFAULT_IDLE_DAYS=7
COMMAND='handover-device-limit'
ERRORS=(ValueError,TypeError,KeyError,OSError,sqlite3.Error,subprocess.SubprocessError)


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


def ip_limit(rule):
    if not rule:return 0
    return rule.get('ip_limit',rule['limit'] if rule['mode']!='observe' else 0)


def network_policy(cfg,link,limit,network):
    if network is None:return cfg
    if not isinstance(network,dict) or set(network)-{'ip_dual'}!={'ip','meter','budget'}:
        raise ValueError('Bad network options')
    ip=network['ip']
    if type(ip) is not int or not 0<=ip<=128 or not sync.HEX.fullmatch(network['meter']):
        raise ValueError('Bad address limit')
    dual=network.get('ip_dual',False)
    if type(dual) is not bool or dual and not ip:raise ValueError('Invalid IPv6 control')
    budget=network['budget']
    if budget is not None:
        from usage_view import validate
        if not isinstance(budget,dict) or set(budget)!={'bytes','days','period','start','stop'} or type(budget['stop']) is not bool:
            raise ValueError('Bad traffic policy')
        validate(budget)
    if link not in cfg['links']:
        if not ip and not budget:return cfg
        uid=digest('device-limit:'+link)
        if uid in cfg['baseline']:raise ValueError('Conflicting subject')
        cfg['baseline'][uid]=[]
        cfg['links'][link]=dict(subject=uid,limit=1,mode='observe')
    uid=cfg['links'][link]['subject']
    for sibling in cfg['links'].values():
        if sibling['subject']==uid:
            if sibling.get('meter',network['meter'])!=network['meter']:
                raise ValueError('Meter mismatch')
            sibling.update(ip_limit=ip,meter=network['meter'],budget=budget)
            if dual:sibling['ip_dual']=True
            elif 'ip_dual' in network or not ip:sibling.pop('ip_dual',None)
    return cfg


def proposed(cfg,link,limit,network=None):
    days=None
    if isinstance(network,dict) and 'idle_days' in network:
        network=network.copy()
        days=network.pop('idle_days')
        if type(days) is not int or not 0<=days<=365 or days and not limit:
            raise ValueError('Bad expiry')
    candidate=registrations(cfg,link,limit,days)
    # Once explicitly set, neither control silently follows later edits to the other.
    result=network_policy(candidate,link,limit,network)
    old=cfg['links'].get(link)
    if (days is not None and old and limit and old['mode']!='observe' and limit==old['limit']
            and network['ip']==ip_limit(old) and network['budget']==old.get('budget')):
        # Older working rules infer the IP cap and meter from the entry plan.
        # Editing only expiry must not change how those profiles are matched.
        for rule in result['links'].values():
            if rule['subject']==old['subject']:
                for key in ('ip_limit','meter','budget'):
                    if key not in old:rule.pop(key,None)
    if result['links']:result.pop('new_cluster',None)
    return result


def registrations(cfg,link,limit,days=None):
    if (cfg['registrar']!='@cluster' or type(limit) is not int or not 0<=limit<=128
            or not sync.HEX.fullmatch(link)):
        raise ValueError('Bad request')
    new=deepcopy(cfg)
    rule=new['links'].get(link)
    if not rule:
        if not limit:return new
        uid=digest('device-limit:'+link)
        if uid in new['baseline']:raise ValueError('Conflicting subject')
        new['baseline'][uid]=[]
        new['links'][link]=dict(subject=uid,limit=limit,mode='strict')
        if days:new['links'][link].update(mode='lease',idle_days=days)
        return new
    uid=rule['subject']
    if (rule['mode'] not in ('observe','strict','transition','lease') or
            len(new['baseline'][uid])>(limit or rule['limit'])):
        raise ValueError('Unsupported or occupied')
    for sibling in new['links'].values():
        if sibling['subject']==uid:
            if sibling!=cfg['links'][link]:raise ValueError('Alias policy differs')
            if limit:sibling['limit']=limit
            if limit and (days or days is None and sibling['mode']=='lease'):
                if new.get('app_bindings',{}).get(uid):raise ValueError('Bound registrations')
                sibling.update(mode='lease',idle_days=days or sibling['idle_days'])
                new['baseline'][uid]=[]
            else:
                sibling.pop('idle_days',None)
                sibling['mode']=('transition' if sibling['mode']=='transition' else 'strict') if limit else 'observe'
    return new


def replace(path,value):
    raw=json.dumps(value,separators=(',',':')).encode()
    if len(raw)>1<<20:raise ValueError('Oversize')
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,path)
    fd=os.open(path.parent,os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)


def inspect(db,cfg,link,pending=False):
    if not pending and not db.execute('SELECT 1 FROM subscription_responses WHERE path_hash=?',(link,)).fetchone():
        raise ValueError('Unknown subscription')
    rule=cfg['links'].get(link)
    uid=rule['subject'] if rule else digest('device-limit:'+link)
    # Legacy rows can outlive a released or expired lease, e.g. after a
    # replica rejoins. Only the versioned ballot owns the lease roster.
    devices=set() if rule and rule['mode']=='lease' else {
        d for d, in db.execute('SELECT device FROM enrolled_devices WHERE subject=?',(uid,))}
    row=db.execute('SELECT ledger FROM device_ballots WHERE subject=?',(uid,)).fetchone()
    if row:
        ledger=json.loads(row[0])
        devices.update(x['ID'] for x in ledger['Slots'])
    devices.update(x['ID'] for x in cfg['baseline'].get(uid,[]))
    fetch=db.execute("SELECT seen,result FROM subscription_fetches WHERE link=? AND agent='incy'",(link,)).fetchone()
    return dict(policy=sync.fingerprint(cfg),used=len(devices),fetch=list(fetch or (0,0)))


def conversion(cfg,candidate,link):
    a=cfg['links'].get(link)
    return bool(a and (a['mode']=='lease')!=(candidate['links'][link]['mode']=='lease'))


def converted_vote(db,cfg,candidate,node,link,start):
    """Fence this subject with BEGIN IMMEDIATE and the exact preflight digest.
    Existing voters reject ballots in the other format, even on a delayed RPC.
    Never infer a last download from a creation date or a page view.
    """
    from device_migration import lease_snapshot
    old=cfg['links'][link]
    uid=old['subject']
    target=candidate['links'][link]
    if not db.execute('SELECT 1 FROM device_ballots WHERE subject=?',(uid,)).fetchone():
        if cfg['baseline'][uid] or db.execute('SELECT 1 FROM enrolled_devices WHERE subject=?',(uid,)).fetchone():
            raise ValueError('Unconfirmed roster')
        return None,None
    previous=deepcopy(cfg)
    # A previously disabled cap may still have its permanent roster.
    for r in previous['links'].values():
        if r['subject']==uid and r['mode']=='observe':r['mode']='strict'
    vote=lease_snapshot(db,previous,node,uid)['vote']
    if any(s['At']>start for s in vote['Slots']) or any(t>start for t in vote.get('Seen',[])):
        raise ValueError('Registration clock ahead')
    if old['mode']=='lease' and any(t<=start-old['idle_days']*86400 for t in vote.get('Seen',[])):
        raise ValueError('Expired roster must be confirmed first')
    changed=dict(Epoch=vote['Epoch'],Slots=vote['Slots'])
    if target['mode']=='lease':changed.update(Serial=1,Seen=[start]*len(vote['Slots']))
    return vote,changed


def vote_digest(pair):
    return digest(json.dumps(pair,sort_keys=True,separators=(',',':')))


def save_vote(db,uid,vote):
    if vote is not None:
        raw=json.dumps(vote,separators=(',',':')).encode()
        if db.execute('UPDATE device_ballots SET ledger=? WHERE subject=?',(raw,uid)).rowcount!=1:
            raise ValueError('Missing vote')


def execute(c,sender,q):
    from cluster_election import probe
    import fcntl
    if not isinstance(q,dict) or set(q)-{'network','pending','transfer'}!={'op','epoch','link','before','after','limit','tx'}:
        raise ValueError('Bad fields')
    op=q['op']
    if 'pending' in q and (q['pending'] is not True or 'network' not in q):raise ValueError('Bad onboarding')
    if (op not in ('read','set','revert') or not sync.HEX.fullmatch(q['link'])
            or not sync.HEX.fullmatch(q['before']) or not sync.HEX.fullmatch(q['after'])
            or not sync.HEX.fullmatch(q['tx']) or type(q['limit']) is not int
            or not 0<=q['limit']<=128 or type(q['epoch']) is not int):
        raise ValueError('Bad request')
    tx=q.get('transfer')
    if 'transfer' in q and (not isinstance(tx,dict) or set(tx)!={'start','digest'}
            or type(tx['start']) is not int or not sync.HEX.fullmatch(tx['digest'])
            or 'pending' in q):
        raise ValueError('Bad conversion')
    root=sync.POLICY.parent
    with open(root/'device-policy.lock','a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        state,journal,frozen=probe(c)
        cfg=sync.policy()
        if (frozen or journal.get('vote') or cfg['registrar']!='@cluster' or
                sync.authority(cfg,state)!=sender or c['node'] not in state['members']
                or q['epoch']!=state['epoch']):
            raise ValueError('Not current coordinator')
        with closing(sqlite3.connect(c['database'],timeout=3)) as db:
            db.execute('BEGIN' if op=='read' else 'BEGIN IMMEDIATE')
            result=inspect(db,cfg,q['link'],q.get('pending'))
            version=result['policy']
            if op=='read' and (not tx or version==q['after']):return result
            pair=None
            backup=root/'device-policy.previous'
            if op=='revert':
                if version==q['before']:return result
                saved=json.loads(backup.read_bytes())
                if (version!=q['after'] or saved['request']!=dict(q,op='set')
                        or sync.fingerprint(saved['config'])!=q['before']):
                    raise ValueError('Rollback conflict')
                candidate=saved['config']
                if tx:
                    uid=cfg['links'][q['link']]['subject']
                    old,new=saved['votes']
                    current=db.execute('SELECT ledger FROM device_ballots WHERE subject=?',(uid,)).fetchone()
                    if vote_digest((old,new))!=tx['digest'] or (json.loads(current[0]) if current else None)!=new:
                        raise ValueError('Newer vote, rollback denied')
                    save_vote(db,uid,old)
            else:
                if version!=q['before'] or q['limit'] and result['used']>q['limit']:
                    raise ValueError('State changed')
                if q.get('pending') and q['link'] in cfg['links']:raise ValueError('Existing account')
                if due(db,cfg['links'].get(q['link'])):raise ValueError('Review expired registrations first')
                candidate=proposed(cfg,q['link'],q['limit'],q.get('network'))
                if sync.fingerprint(candidate)!=q['after']:raise ValueError('Candidate mismatch')
                if conversion(cfg,candidate,q['link'])!=bool(tx):raise ValueError('Missing conversion')
                if tx:
                    if not -5<=int(time.time())-tx['start']<=90:raise ValueError('Expired preview')
                    pair=converted_vote(db,cfg,candidate,c['node'],q['link'],tx['start'])
                    if vote_digest(pair)!=tx['digest']:raise ValueError('Changed roster')
                    if op=='read':return result
                    save_vote(db,cfg['links'][q['link']]['subject'],pair[1])
                replace(backup,dict(config=cfg,request=q,votes=pair))
            try:
                replace(sync.POLICY,candidate)
                result=inspect(db,sync.policy(),q['link'],q.get('pending'))
                db.commit()
                return result
            except Exception:
                db.rollback()
                replace(sync.POLICY,cfg)
                raise


def serve(sender):
    import sys
    c=settings()
    if sender==c['node'] or sys.stdin.isatty() or sys.stdout.isatty():raise ValueError('Invalid peer')
    buf=sys.stdin.buffer.read(2049)
    if len(buf)>2048:raise ValueError('Oversize')
    print(json.dumps(execute(c,sender,json.loads(buf))))


def single(c,node,q):
    if node==c['node']:return execute(c,node,q)
    args=remote_args(c,node,'handover')
    args[-1]=COMMAND
    raw=subprocess.run(args,input=json.dumps(q).encode(),capture_output=True,check=True,timeout=12).stdout
    if len(raw)>1024:raise ValueError('Oversize response')
    return json.loads(raw)


def fleet(c,nodes,q):
    def one(n):
        try:return single(c,n,q)
        except ERRORS:return None
    with ThreadPoolExecutor(max_workers=min(7,len(nodes))) as pool:
        return dict(zip(nodes,pool.map(one,nodes)))


def request(c,link,limit,network=None):
    from cluster_election import probe
    state,_,frozen=probe(c)
    cfg=sync.policy()
    if frozen or sync.authority(cfg,state)!=c['node']:raise ValueError('Not primary')
    candidate=proposed(cfg,link,limit,network)
    q=dict(op='read',epoch=state['epoch'],link=link,limit=limit,before=sync.fingerprint(cfg),
           after=sync.fingerprint(candidate),tx=digest(uuid.uuid4().hex))
    if network is not None:q['network']=network
    if conversion(cfg,candidate,link):
        start=int(time.time())
        with closing(sqlite3.connect(c['database'])) as db:
            db.execute('BEGIN')
            pair=converted_vote(db,cfg,candidate,c['node'],link,start)
        q['transfer']=dict(start=start,digest=vote_digest(pair))
    return q,sorted(state['members'])


def matches(rows,want):
    return bool(rows) and all(row and row['policy']==want for row in rows.values())


def edit_marker(c):
    return Path(c['database']).parent/'device-limit-edit.pending'


def finish_edit(path):
    path.unlink()
    fd=os.open(path.parent,os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)


def recover_edit(c,state):
    """Exclusive writers.lock. Never replay a new edit or guess the outcome."""
    path=edit_marker(c)
    if path.is_symlink() or path.stat().st_mode&0o077:raise ValueError('Unsafe edit record')
    edit=json.loads(path.read_bytes())
    q,nodes=edit['query'],edit['nodes']
    if (edit['owner']!=c['node'] or state['primary']!=c['node'] or
            sorted(state['members'])!=nodes or state['epoch']!=q['epoch'] or
            q['op']!='read' or q.get('pending')):
        return 'limits-blocked'
    # Conversion preflight expires. Read only the installed policy versions.
    read={k:v for k,v in q.items() if k!='transfer'}
    rows=fleet(c,nodes,read)
    if set(rows)!=set(nodes) or any(not r or r['policy'] not in (q['before'],q['after'])
                                   for r in rows.values()):
        return 'limits-blocked'
    committed=matches(rows,q['after'])
    if not committed and not matches(rows,q['before']):
        if 'transfer' in q and rows[c['node']]['policy']==q['after']:
            return 'limits-blocked'
        # execute() checks the saved transaction, fingerprint and roster.
        fleet(c,nodes,dict(q,op='revert'))
        checked=fleet(c,nodes,read)
        if set(checked)!=set(nodes) or not matches(checked,q['before']):
            return 'limits-blocked'
    finish_edit(path)
    return 'limits-confirmed' if committed else 'limits-restored'


def apply(c,nodes,q):
    # Onboarding has its own persistent transaction and rollback.
    marker=edit_marker(c)
    if marker.is_symlink() or marker.exists():return 'uncertain'
    rows=fleet(c,nodes,q)
    if not matches(rows,q['before']):return 'unavailable'
    if q['limit'] and max(row['used'] for row in rows.values())>q['limit']:return 'occupied'
    if q['after']==q['before']:return 'same'
    if q.get('pending'):return distribute(c,nodes,q)
    replace(marker,dict(owner=c['node'],nodes=nodes,query=q))
    result=distribute(c,nodes,q)
    if result in ('ok','restored'):finish_edit(marker)
    return result


def distribute(c,nodes,q):
    if 'transfer' in q:
        # Only the current coordinator can publish a changed roster. Change
        # its policy last, after every other voter has acknowledged the copy.
        peers=[n for n in nodes if n!=c['node']]
        result=fleet(c,peers,dict(q,op='set')) if peers else {}
        if not peers or matches(result,q['after']):
            result.update(fleet(c,[c['node']],dict(q,op='set')))
        if len(result)==len(nodes) and matches(result,q['after']):
            return 'ok' if matches(fleet(c,nodes,q),q['after']) else 'uncertain'
        # Never roll a committed transfer back merely because its reply was lost.
        state=fleet(c,[c['node']],{k:v for k,v in q.items() if k!='transfer'})
        if matches(state,q['after']):
            return 'ok' if matches(fleet(c,nodes,q),q['after']) else 'uncertain'
        if not matches(state,q['before']):return 'uncertain'
    else:result=fleet(c,nodes,dict(q,op='set'))
    if 'transfer' not in q and matches(result,q['after']) and matches(fleet(c,nodes,q),q['after']):return 'ok'
    restored=fleet(c,nodes,dict(q,op='revert'))
    return 'restored' if matches(restored,q['before']) else 'uncertain'

def selected(user):
    from usage_view import USERS
    rows=json.loads((USERS/'registry.json').read_bytes())['users']
    matches=[r for r in rows if r['id']==user['id'] and r['name']==user['name']
             and r['enabled'] and r.get('role')!='owner']
    if user.get('role')=='owner' or len(matches)!=1:raise ValueError('Not editable')
    return digest(matches[0]['path'])


def due(db,rule):
    if not rule or rule['mode']!='lease':return False
    row=db.execute('SELECT ledger FROM device_ballots WHERE subject=?',(rule['subject'],)).fetchone()
    if not row:return False
    cutoff=int(time.time())-rule['idle_days']*86400
    return any(t<=cutoff for t in json.loads(row[0]).get('Seen',[]))


def review(user):
    c=settings()
    if user.get('role')=='owner':
        from cluster_users import owner_state
        link=digest(owner_state(Path('/etc/dkbox-xray'))['path'])
    else:link=selected(user)
    cfg=sync.policy()
    rule=cfg['links'].get(link)
    limit=rule['limit'] if rule and rule['mode']!='observe' else 0
    q,nodes=request(c,link,limit)
    # Resolve expiry by majority before editing. A longer term must not
    # resurrect a registration whose old deadline has already passed.
    if rule and rule['mode']=='lease':
        with closing(sqlite3.connect(c['database'])) as db:expired=due(db,rule)
        if expired:
            reply=subprocess.run(['/opt/dkbox2/bin/dkbox-device-adapter','-db',c['database'],
                '-node',c['node'],'device-admit'],input=json.dumps(dict(Link=link,Agent='summary',Summary=True)).encode(),
                capture_output=True,check=True,timeout=10)
            if {k.lower():v for k,v in json.loads(reply.stdout).items()}.get('status')!=200:
                raise ValueError('Unconfirmed expiry')
    rows=fleet(c,nodes,q)
    return limit,q,nodes,rows


def describe(rows):
    reports=[r['fetch'] for r in rows.values() if r and r['fetch'][0]]
    if not reports:return 'После начала наблюдения запросов Incy на доступных нодах нет.'
    stamp,status=max(reports)
    when=datetime.fromtimestamp(stamp).astimezone().strftime('%d.%m %H:%M:%S %Z')
    info={200:'конфигурация выдана',403:'лимит занят',404:'нет подходящего идентификатора',
          503:'регистрация временно недоступна',0:'ответ прервался'}
    return f"Incy · {when} · "+(f"HTTP {status} · " if status else '')+info.get(status,'проверьте журнал')


MESSAGES={
    'ok':'Лимит сохранён на всех нодах.',
    'same':'Лимит уже установлен.',
    'occupied':'Мест занято больше. Сначала освободите лишние регистрации. Лимит сохранён прежним.',
    'unavailable':'Не все ноды подтвердили общие настройки. Изменений нет.',
    'restored':'Изменение не прошло. Прежний лимит восстановлен.',
    'uncertain':'Нет подтверждения отката на всех нодах. Проверьте согласованность перед новой записью.'}


def change(user,preview,nodes,limit,network=None):
    import fcntl
    from cluster_fence import access
    c=settings()
    with open(sync.POLICY.parent/'device-admin.lock','a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with access(coordinator=True):
            q,current=request(c,selected(user),limit,network)
            if current!=nodes or any(q[k]!=preview[k] for k in ('epoch','before','link')):
                raise ValueError('Selection changed')
            return apply(c,nodes,q)


def budget_form(ui):
    from usage_view import GB, PERIODS, today_utc, validate
    from decimal import Decimal
    import re
    amount=ui.field('Пакет в ГБ, например 100 или 2,5').replace(',','.')
    if not re.fullmatch(r'[0-9]{1,8}(\.[0-9]{1,3})?',amount) or not Decimal(amount):
        raise ValueError('Bad size')
    period=ui.select_items('Когда обновлять пакет · UTC',
        [dict(id=k,label=PERIODS[k]) for k in ('month','week','day','cycle','once')])
    if not period:raise ui.CancelForm()
    days=ui.field('Длина периода в днях · 1–3650') if period=='cycle' else '1'
    if not re.fullmatch('[0-9]{1,4}',days):raise ValueError('Bad days')
    action=ui.select_items('Что делать при 100% расхода',[
        dict(id='warn',label='Только предупреждать'),
        dict(id='stop',label='Запретить новые подключения VPN до сброса')])
    if not action:raise ui.CancelForm()
    return validate(dict(bytes=int(Decimal(amount)*GB),period=period,days=int(days),
                         start=today_utc().isoformat(),stop=action=='stop'))


def summary(opts):
    from usage_view import fmt,PERIODS
    b=opts['budget']
    traffic='без ограничения'
    if b:
        period=PERIODS[b['period']] if b['period']!='cycle' else f"каждые {b['days']} дн."
        traffic=fmt(b['bytes'])+' · '+period+(' · остановка новых подключений' if b['stop'] else ' · предупреждения')
    days=opts.get('idle_days',0)
    expiry=f'через {days} сут. без обновления' if days else 'выключено'
    addresses='IPv4 и сети IPv6 · по' if opts.get('ip_dual') else 'Одновременные IPv4 ·'
    return [f"📱 Места для устройств · {opts['devices'] or 'без ограничения'}",
            f"🌐 {addresses} {opts['ip'] or 'без ограничения'}",
            '📊 Пакет VPN · '+traffic]+(['🕒 Автоосвобождение · '+expiry] if opts['devices'] else [])


def editor(ui,opts=None,used=0):
    import operator_console as console
    new=opts is None
    opts=deepcopy(opts) if opts else dict(devices=0,ip=0,budget=None)
    while True:
        lines=list(summary(opts))
        if not opts['devices']:lines.append('Автоосвобождение · сначала ограничьте число мест')
        lines.append('Снять все ограничения')
        if opts['budget']:lines.append('Убрать только пакет')
        if opts['devices']:ui.print('Для обновления подписки нужен идентификатор устройства от приложения. Разные приложения на одном телефоне могут занять несколько мест.')
        toggle='7' if opts['budget'] else '6'
        if opts['ip']:
            lines.append('IPv6 · '+('отдельный лимит на сети /64' if opts.get('ip_dual') else 'только наблюдение'))
        if opts['budget']:ui.print('Учёт с первого замера. При неполном учёте запрета нет.')
        if console.cursor_enabled():
            options=[(str(i),line) for i,line in enumerate(lines,1)]
            options.append(('A','Дальше' if new else 'Проверить изменения'))
            action=console.cursor('Лимиты · все подключения пользователя',options,shortcuts=('A',))
            console.entered()
            if action=='M':raise ui.MainMenu()
            if action=='A':return opts
        else:
            ui.print('Ограничения VPN · на все подключения пользователя')
            for i,line in enumerate(lines,1):ui.print(str(i)+'. '+line)
            action=ui.prompt('Enter — '+('дальше' if new else 'к проверке')+' · 0 — назад · пункт ')
        if action=='0':return None
        if not action:return opts
        try:
            if action in ('1','2'):
                key='devices' if action=='1' else 'ip'
                text='Мест для регистрации устройств' if key=='devices' else (
                    'Лимит отдельно для IPv4 и сетей IPv6' if opts.get('ip_dual') else 'Одновременных адресов IPv4')
                raw=ui.prompt(text+' · 1–128 · 0 — без ограничения · Enter — назад ')
                if not raw:continue
                if not raw.isascii() or not raw.isdecimal() or len(raw)>3 or int(raw)>128:
                    ui.print('Допустимо от 0 до 128.');continue
                if key=='devices' and 0<int(raw)<used:
                    ui.print(MESSAGES['occupied']);continue
                if key=='devices':
                    if int(raw) and not opts['devices']:opts['idle_days']=DEFAULT_IDLE_DAYS
                    if not int(raw):opts.pop('idle_days',None)
                if key=='ip' and not int(raw):opts.pop('ip_dual',None)
                opts[key]=int(raw)
            elif action=='3':opts['budget']=budget_form(ui)
            elif action=='4' and not opts['devices']:
                ui.print('Сначала выберите «Места для устройств» и укажите число мест. Затем задайте срок освобождения.')
                continue
            elif action=='4' and opts['devices']:
                ui.print('Срок для каждого места с последнего обновления в приложении.')
                ui.print('Просмотр страницы и трафик VPN срок не продлевают.')
                ui.print('Освобождение места не отключает уже загруженный VPN.')
                raw=ui.prompt('Суток · 1–365 · по умолчанию 7 · 0 — выключить · Enter — назад ')
                if not raw:continue
                if not raw.isascii() or not raw.isdecimal() or len(raw)>3 or int(raw)>365:
                    ui.print('Введите целое число от 0 до 365.');continue
                if int(raw):opts['idle_days']=int(raw)
                else:opts.pop('idle_days',None)
            elif action==toggle and opts['ip']:
                limit=opts['ip']
                ui.print(f'Действуют два отдельных лимита. До {limit} адресов IPv4 и до {limit} сетей IPv6 при включении.')
                ui.print('Одна сеть IPv6 (/64) занимает одно место по IP.')
                ui.print('Телефон сменил адрес в этой сети — место то же.')
                ui.print('Два телефона в одной /64 тоже считаются вместе.')
                ui.print(f'12:00:00 · все места заняты, появилась сеть №{limit+1}.')
                ui.print('Сначала разрешаем ей работать 90 секунд.')
                ui.print('До 12:01:30 освободилось место? Запрета нет.')
                ui.print('Все сети остались? На ближайшей проверке')
                ui.print('ограничим новые подключения лишней сети.')
                ui.print('Место освободится — на проверке снимем запрет.')
                ui.print('При выборе наблюдения IPv6 не ограничивается.')
                ui.print('Лимит IPv4 работает отдельно.')
                which=ui.prompt('1 — ограничить сети IPv6 · 2 — только наблюдение IPv6 · Enter — назад ')
                if which=='1':opts['ip_dual']=True
                elif which=='2':opts.pop('ip_dual',None)
            elif action=='5':opts=dict(devices=0,ip=0,budget=None)
            elif action=='6' and opts['budget']:opts['budget']=None
            else:ui.print('Выберите пункт из списка.')
        except ui.CancelForm:continue
        except ValueError:ui.print('Проверьте размер пакета и период.')


def options(rule):
    rule=rule or {}
    return dict(devices=rule['limit'] if rule.get('mode','observe')!='observe' else 0,
                ip=ip_limit(rule),budget=rule.get('budget'),**({'ip_dual':True} if rule.get('ip_dual') else {}),**({'idle_days':rule['idle_days']} if rule.get('mode')=='lease' else {}))


def network(opts,user):
    return dict(ip=opts['ip'],meter=digest(user['id']),budget=opts['budget'],idle_days=opts.get('idle_days',0),ip_dual=opts.get('ip_dual',False))


def provision_new(user,opts,remember):
    """Only before enabling a newly created, still disabled subscription."""
    import fcntl
    from usage_view import USERS
    from cluster_fence import access
    with open(sync.POLICY.parent/'device-admin.lock','a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with access(coordinator=True):
            rows=json.loads((USERS/'registry.json').read_bytes())['users']
            one,=[r for r in rows if r['id']==user['id'] and r['name']==user['name']
                  and not r['enabled'] and r.get('role')!='owner']
            link=digest(one['path'])
            if link in sync.policy()['links']:raise ValueError('Policy already exists')
            c=settings()
            q,nodes=request(c,link,opts['devices'],network(opts,user))
            q['pending']=True
            remember(dict(query=q,nodes=nodes))
            if apply(c,nodes,q)!='ok':raise ValueError('Policy not committed')


def undo_new(operation):
    q=operation['query']
    if not q.get('pending'):raise ValueError('Not a new subscription')
    c=settings()
    if not matches(fleet(c,operation['nodes'],dict(q,op='revert')),q['before']):
        raise ValueError('Unconfirmed rollback')


def menu(ui,user):
    ui.title('⚙️ Ограничения VPN · '+user['name'])
    try:
        ui.print('Проверяю регистрации и последнюю выдачу Incy…')
        limit,q,nodes,rows=review(user)
        from usage_view import ip_status
        ui.print(ip_status(user))
        ui.print(describe(rows))
        ui.print('Сервер видит выдачу, импорт проверяется в приложении.')
        if not matches(rows,q['before']):
            ui.print('Нет общей сверки. Откройте «Координатор и копии подписок» → консоль координатора.')
        elif user.get('role')=='owner':
            ui.print(f'Проверено нод · {len(nodes)}. Владелец без ограничения мест.')
        else:
            used=max(row['used'] for row in rows.values())
            ui.print(f'Зарегистрировано · {used}   Нод проверено · {len(nodes)}')
            before=options(sync.policy()['links'].get(q['link']))
            opts=editor(ui,before,used)
            if opts is None or opts==before:return
            ui.print('После сохранения')
            for line in summary(opts):ui.print(line)
            if opts.get('idle_days') and not before.get('idle_days') and used:
                ui.print('Уже занятым местам дадим полный срок с момента включения.')
            if 0<opts.get('idle_days',0)<before.get('idle_days',0):
                ui.print('Срок станет короче. Места без недавних обновлений могут освободиться сразу.')
            if not opts['devices'] and before['devices']:
                ui.print('Профили сможет получить любой держатель ссылки. Регистрации сохранятся.')
            if before.get('idle_days') and not opts.get('idle_days') and used:
                ui.print('Группировка приложений отключится. Останется первое приложение каждого места.')
                ui.print('При действующем лимите остальным могут потребоваться свободные места.')
            if ui.prompt('1 — сохранить на всех нодах · 0 — назад ')!='1':return
            result=change(user,q,nodes,opts['devices'],network(opts,user))
            ui.print(MESSAGES[result])
            if result=='ok':ui.print('Проверьте состояние входов после следующего опроса.')
    except ui.CancelForm:return
    except ERRORS:
        ui.print('Не удалось подтвердить настройки. Проверьте доступность координатора и откройте раздел заново.')
    ui.prompt('Enter — назад ')
