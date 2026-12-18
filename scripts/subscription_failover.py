"""Opt-in standalone or quorum DNS controller for a dedicated subscription hostname.

No registration, VPN changes or implicit DNS adoption. Standalone mode requires a separate host. DNS writes require marked record IDs and explicit
apply; its failure leaves DNS untouched. Private configuration is never printed.
"""
import argparse
from contextlib import closing,contextmanager
from concurrent.futures import ThreadPoolExecutor
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import time
from urllib.parse import urlencode

CONFIG=Path('/etc/dkbox2/subscription-failover.json')
ID=re.compile(r'[a-z][a-z0-9-]{0,20}')


def private_text(path):
    p=Path(path)
    if not p.is_absolute() or p.is_symlink() or not p.is_file():raise ValueError('Нужен обычный приватный файл')
    if os.name!='nt' and p.stat().st_mode&0o077:raise ValueError('Права файла должны быть 600')
    if p.stat().st_size>4096:raise ValueError('Превышен размер файла ключа')
    return p.read_text().strip()


def validate(c):
    required={'observer','hostname','zone','records','endpoints','token_file','health_key_file','database','failure_threshold','recovery_threshold','automatic','purpose','stale_policy'}
    if type(c.get('failback',False)) is not bool:raise ValueError('Invalid failback option')
    if type(c.get('quorum',False)) is not bool:raise ValueError('Invalid voting option')
    if set(c)-{'failback','quorum'}!=required or c['purpose']!='subscriptions-only':raise ValueError('Нужна отдельная конфигурация адреса подписки')
    from mtproto_model import hostname
    hostname(c['hostname'])
    if not ID.fullmatch(c['observer']) or not re.fullmatch('[a-f0-9]{32}',c['zone']):raise ValueError('Некорректный наблюдатель или зона')
    if not c['records'] or not set(c['records'])<={'A','AAAA'} or any(not re.fullmatch('[a-f0-9]{32}',v) for v in c['records'].values()):raise ValueError('Нужны закреплённые A/AAAA записи')
    if type(c['automatic']) is not bool:raise ValueError('Некорректный режим')
    if c['stale_policy'] not in ('refuse','last-accepted'):raise ValueError('Нужно явно выбрать поведение при отставании реплики')
    if any(type(c[k]) is not int or not 2<=c[k]<=20 for k in ('failure_threshold','recovery_threshold')):raise ValueError('Нужны повторные проверки')
    if not 2<=len(c['endpoints'])<=32:raise ValueError('Нужно минимум две реплики')
    names=set();addresses=set()
    for e in c['endpoints']:
        if 'health_key_file' in e and not Path(e['health_key_file']).is_absolute():raise ValueError('Absolute health key path required')
        if set(e)-{'health_key_file'}!={'node','addresses'} or not ID.fullmatch(e['node']) or e['node'] in names or (not c.get('quorum') and e['node']==c['observer']):raise ValueError('Наблюдатель должен быть вне обслуживающих реплик')
        names.add(e['node'])
        if set(e['addresses'])!=set(c['records']):raise ValueError('На каждой реплике нужны все опубликованные семейства IP')
        for kind,addr in e['addresses'].items():
            ip=ipaddress.ip_address(addr)
            if ip.version!=({'A':4,'AAAA':6}[kind]) or not ip.is_global or str(ip) in addresses:raise ValueError('Некорректный или повторный адрес')
            addresses.add(str(ip))
    if c.get('quorum') and (c['observer'] not in names or len(names)<3 or not c.get('failback')
                            or c['stale_policy']!='refuse' or not c['automatic']):
        raise ValueError('Quorum requires at least three replicas including this node and strict version checks')
    for k in ('database','token_file','health_key_file'):
        if not Path(c[k]).is_absolute():raise ValueError('Нужны абсолютные пути')
    return c


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,address):
        super().__init__(host,443,timeout=5,context=ssl.create_default_context());self.address=address
    def connect(self):
        sock=socket.create_connection((self.address,443),self.timeout)
        try:self.sock=self._context.wrap_socket(sock,server_hostname=self.host)
        except BaseException:sock.close();raise


def probe(c,endpoint,*,on_health=None,read_key=private_text):
    token=read_key(endpoint.get('health_key_file') or c['health_key_file']);values=[]
    for addr in endpoint['addresses'].values():
        conn=PinnedHTTPS(c['hostname'],addr)
        try:
            conn.request('GET','/_dkbox/replica-health',headers={'Authorization':'Bearer '+token,'Accept':'application/json'})
            response=conn.getresponse();raw=response.read(32769)
            if response.status!=200 or len(raw)>32768:raise ValueError('Адаптер не подтвердил готовность')
            data=json.loads(raw);s=data['state']
            if data['node']!=endpoint['node'] or endpoint['node'] not in s['members'] or s['primary'] not in s['members']:raise ValueError('Неверная идентичность')
            if type(s['epoch']) is not int or s['epoch']<1 or type(s['revision']) is not int or s['revision']<1 or not re.fullmatch('[a-f0-9]{64}',s['snapshot']):raise ValueError('Неверная версия')
            if on_health is not None:
                on_health((s['epoch'],s['revision'],s['snapshot']),data)
            for path in ('/geo/geosite.dat','/geo/geoip.dat'):
                conn.request('HEAD',path)
                asset=conn.getresponse();asset.read()
                if asset.status!=200 or int(asset.getheader('Content-Length','0'))<=0:raise ValueError('Геофайлы подписки недоступны')
            values.append((s['epoch'],s['revision'],s['snapshot']))
        finally:conn.close()
    if len(set(values))!=1:raise ValueError('IPv4 и IPv6 обслуживают разные версии')
    return values[0]


@contextmanager
def database(path):
    p=Path(path)
    if not p.is_absolute() or p.is_symlink():raise ValueError('Небезопасный путь базы')
    p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd=os.open(p,os.O_CREAT|os.O_RDWR,0o600);os.close(fd);p.chmod(0o600)
    with closing(sqlite3.connect(p,timeout=5)) as db:
        db.execute('pragma journal_mode=WAL');db.execute('pragma synchronous=FULL')
        db.executescript('''create table if not exists health(node text primary key, good integer, bad integer, version text);
        create table if not exists state(id integer primary key check(id=1), pending text);
        insert or ignore into state values(1,null);
        create table if not exists watermark(id integer primary key check(id=1), version text);
        create table if not exists audit(id integer primary key, at real, event text, node text);
        create trigger if not exists audit_no_update before update on audit begin select raise(abort,'immutable'); end;
        create trigger if not exists audit_no_delete before delete on audit begin select raise(abort,'immutable'); end;''')
        yield db


def records(c,client):
    rows=client.call('GET','/zones/'+c['zone']+'/dns_records?'+urlencode({'name':c['hostname'],'per_page':100}))
    if len(rows)>=100:raise ValueError('Слишком много записей')
    routing=[r for r in rows if r['type'] in ('A','AAAA','CNAME','NS')]
    if len(routing)!=len(c['records']):raise ValueError('Обнаружены незарегистрированные DNS-записи')
    result={}
    for r in routing:
        if c['records'].get(r['type'])!=r['id'] or r['name']!=c['hostname'] or r.get('proxied') is not False or r.get('comment')!='DKBOX subscription failover '+c['hostname']:
            raise ValueError('Запись не принадлежит переключателю подписок')
        result[r['type']]=r
        if r['content'] not in {e['addresses'][r['type']] for e in c['endpoints']}:raise ValueError('DNS указывает за пределы зарегистрированных реплик')
    if set(result)!=set(c['records']):raise ValueError('Неполный набор записей')
    return result


def tick(c,client,health=probe,apply=False):
    validate(c)
    voting=c.get('quorum',False)
    if voting and apply:
        from subscription_quorum import Ballot,digest,elect,now
        ballot=Ballot(c)
        ballot.publish('')
    # BEGIN IMMEDIATE serializes menu/timer and preserves a pending DNS intent
    # before any network mutation. No automatic rollback to an unhealthy node.
    with database(c['database']) as db:
        db.execute('begin immediate')
        current=records(c,client);observed={};counts={}
        def check(e):
            try:return e['node'],health(c,e)
            except Exception:return e['node'],None
        with ThreadPoolExecutor(max_workers=4) as pool:checked=dict(pool.map(check,c['endpoints']))
        for e in c['endpoints']:
            n=e['node'];old=db.execute('select good,bad,version from health where node=?',(n,)).fetchone() or (0,0,'')
            v=checked[n]
            if v is not None:
                version=json.dumps(v);good=old[0]+1 if old[2]==version else 1;bad=0;observed[n]=v
            else:good=0;bad=old[1]+1;version=old[2]
            db.execute('insert or replace into health values(?,?,?,?)',(n,good,bad,version));counts[n]=(good,bad)
        best=max((v[:2] for v in observed.values()),default=None)
        hashes={v[2] for v in observed.values() if v[:2]==best}
        if len(hashes)>1:db.commit();raise ValueError('Реплики одной версии имеют разные данные')
        known=db.execute('select version from watermark where id=1').fetchone()
        floor=tuple(json.loads(known[0])) if known else None
        if best is not None:
            newest=(*best,next(iter(hashes)))
            if floor and newest[:2]==floor[:2] and newest[2]!=floor[2]:db.commit();raise ValueError('Конфликт с ранее подтверждённой версией')
            if not floor or newest[:2]>floor[:2]:
                floor=newest;db.execute('insert or replace into watermark values(1,?)',(json.dumps(floor),))
            if c['stale_policy']=='refuse':best=floor[:2]
        eligible=[e for e in c['endpoints'] if e['node'] in observed and observed[e['node']][:2]==best and counts[e['node']][0]>=c['recovery_threshold']]
        active=next((e for e in c['endpoints'] if all(current[k]['content']==v for k,v in e['addresses'].items())),None)
        pending=db.execute('select pending from state where id=1').fetchone()[0]
        # A previous writer may have lost its response. A private intent must
        # never override the deterministic choice of all other voters.
        if voting and pending:
            if active:
                event='switch-recovered' if active['node']==pending else 'intent-superseded'
                db.execute('insert into audit(at,event,node) values(?,?,?)',(time.time(),event,pending))
                db.execute('update state set pending=null where id=1')
            pending=None
        # A partial/lost-response update remains resumable, but only to a
        # currently healthy replica; no blind completion of an obsolete intent.
        if pending and any(e['node']==pending for e in eligible):target=next(e for e in eligible if e['node']==pending)
        elif (c.get('failback') and eligible and not pending and active and
              active in eligible and eligible[0] is not active and
              eligible[0] is c['endpoints'][0] and not (floor and best<floor[:2])):
            target=eligible[0]
        elif active and (active in eligible or (active['node'] not in observed and counts[active['node']][1]<c['failure_threshold']) or (observed.get(active['node'],())[:2]==best and counts[active['node']][0]<c['recovery_threshold'])):target=active
        else:target=eligible[0] if eligible else None
        if target is None:
            db.commit();return {'status':'no-healthy-replica','changed':False}
        changed=any(current[k]['content']!=v for k,v in target['addresses'].items())
        stale=target['node'] in observed and floor is not None and observed[target['node']][:2]<floor[:2]
        if not apply or not changed:
            if not changed and pending==target['node']:
                db.execute('update state set pending=null where id=1')
                db.execute('insert into audit(at,event,node) values(?,?,?)',(time.time(),'switch-recovered',target['node']))
            db.commit();return {'status':'preview' if changed else 'unchanged','target':target['node'],'changed':False,'would_change':changed,'stale':stale}
        if target not in eligible:db.commit();raise ValueError('Целевая реплика ещё не прошла проверки')
        if voting:
            idea=digest([target['node'],observed[target['node']],{k:r['content'] for k,r in current.items()}])
            db.commit()
            ballot.publish(idea)
            deadline=elect(c,idea)
            if deadline is None:
                return {'status':'waiting-quorum','changed':False,'target':target['node']}
            if health(c,target)!=observed[target['node']]:raise ValueError('Replica changed during election')
        db.execute('update state set pending=? where id=1',(target['node'],))
        db.execute('insert into audit(at,event,node) values(?,?,?)',(time.time(),'switch-started',target['node']));db.commit()
        # A per-process flock held by run() covers the network interval between
        # durable intent and confirmation; this function's callers must serialize.
        if records(c,client)!=current:raise ValueError('DNS изменён после предпросмотра')
        for kind,address in target['addresses'].items():
            if current[kind]['content']==address:continue
            if voting and now()>=deadline:raise ValueError('DNS lease expired')
            client.call('PATCH','/zones/'+c['zone']+'/dns_records/'+c['records'][kind],{'content':address,'ttl':60})
        actual=records(c,client)
        if any(actual[k]['content']!=v for k,v in target['addresses'].items()):raise ValueError('Изменение DNS не подтверждено; операция сохранена')
        with db:
            db.execute('update state set pending=null where id=1')
            db.execute('insert into audit(at,event,node) values(?,?,?)',(time.time(),'switch-confirmed',target['node']))
        return {'status':'confirmed','target':target['node'],'changed':True,'stale':stale}


def run(apply=False,scheduled=False):
    import fcntl
    from cloudflare_dns import Client
    c=validate(json.loads(CONFIG.read_text()))
    if apply and scheduled and not c['automatic']:raise ValueError('Автоматическое переключение не включено в конфигурации')
    lock=Path(c['database']).with_suffix('.lock');lock.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd=os.open(lock,os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return tick(c,Client(private_text(c['token_file'])),apply=apply)
    finally:os.close(fd)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');a=p.parse_args()
    try:print(json.dumps(run(a.apply,scheduled=True)))
    except Exception:raise SystemExit('Проверка/переключение подписки не завершены; записи и журнал требуют проверки') from None
