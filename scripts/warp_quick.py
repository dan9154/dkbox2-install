"""Traffic-triggered transport failover for enrolled entry-first and peer-first YouTube groups.

No journal content is persisted. Ordinary health checks remain authoritative
for region, comments, recovery, rate limits and admission of new exits.
"""
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor, TimeoutError as Pending
import fcntl
import hashlib
import json
import os
import selectors
import subprocess as sp
import time
import threading

import warp_names
import warp_priority as priority
import warp_region_pool as pool
import warp_reserve as reserve
import warp_reserve_health as health
import warp_search as search
from native_transaction import atomic

WORKERS = 5
# Release a core slot as soon as the isolated Xray exits, before checking a
# local spare or committing the switch. Five active routes need not wait for
# the first three to finish their complete transactions.
CORE_SLOTS = threading.BoundedSemaphore(3)
INTERVAL = 2
VALIDITY = 150


def plans(cfg):
    rows, _ = health.effective_groups(cfg,health.groups(cfg))
    health.regional_groups(cfg,rows)
    health.video_rows(cfg,rows)
    for row in rows:
        if not (row.get('entry_search') and row.get('video_check') and row.get('region') in ('remote','entry')):
            continue
        key='cascade-managed-'+row['fallback'][len('managed-chain-'):-len('-hop-1')]+'-client'
        binding=warp_names.mapping(cfg,row['tag'])
        if not binding or row.get('priority'):
            continue
        row['fallback_key']='route:'+row['fallback']
        row['kind']=warp_names.prefix(key)+'-kind'
        row['accounts']=set(binding[1]['user'])
        yield row


def activity(line,by_user):
    # Accept only an exact profile binding and a recognized video request.
    head,sep,account=line.rpartition(' email: ')
    if not sep or account not in by_user or not head.endswith(']'):
        return
    row=by_user[account]
    addr,_,path=head.partition(' accepted tcp:')[2].partition(':443 [')
    if not addr or not path:
        return
    if path.endswith(' '+row['kind']+']') or any(
            addr==host or addr.endswith('.'+host) for host in
            ('youtube.com','googlevideo.com','ytimg.com','youtubei.googleapis.com')):
        return row['tag']


def transport(port):
    """False only for a transport failure. HTTP errors belong to full checks."""
    test=sp.run(['curl','-q','--noproxy','','--socks5-hostname','127.0.0.1:'+str(port),
                 '--max-time','1.2','--max-filesize','4096','-s','-o','/dev/null',
                 '-w','%{http_code}','https://www.youtube.com/generate_204'],
                timeout=2,capture_output=True)
    if not test.returncode and test.stdout==b'204':
        return True
    if test.stdout==b'000' and test.returncode in (7,28,35,52,55,56,97):
        return False


def ping(key,cfg,path):
    if key.isdigit():
        return transport(int(key))
    with CORE_SLOTS:
        return health.route_probe(cfg,path,probe=transport)


def failed_twice(port):
    """Reuse the same isolated client. Only overlap probes on a slow first request."""
    with ThreadPoolExecutor(max_workers=1) as pool:
        first=pool.submit(transport,port)
        try:
            if first.result(timeout=.45) is not False:
                return False
            time.sleep(.15)
        except Pending:
            pass
        second=transport(port)
        return first.result() is False and second is False


def down(key,cfg,path):
    if key.isdigit():
        return failed_twice(int(key))
    with CORE_SLOTS:
        return health.route_probe(cfg,path,probe=failed_twice) is True


def usable(sample,now):
    return priority.playable(sample) and 0<=now-sample.get('checked_at',0)<VALIDITY


def can_recheck(key,sample,now):
    # A previous group's transport failure invalidates this shared local
    # listener as a destination. Other groups still need their own two probes
    # before leaving it. Never treat this marker as a healthy backup.
    return usable(sample,now) or (
        key.isdigit() and sample.get('quick_transport') is True
        and sample.get('reason')=='page_transfer_failed'
        and sample.get('http_code') not in (403,429)
        and 0<=now-sample.get('checked_at',0)<VALIDITY)


def candidate(row,state,failed,path,now,*,skip=None):
    """Use the same policy as the full evaluator, including the manual hold."""
    version=state['version']
    previous=state['groups'][row['tag']]
    if ('automatic' in previous or health.test_hold(row,version,now)
            or previous.get('status') in ('waiting','rate_limit','both_unhealthy')):
        return
    checks=state['api_checks'].copy()
    primary,peer=str(row['port']),row['fallback_key']
    keys=[primary,peer]+[str(k) for k in row.get('extras',{})]
    for key in keys:
        sample=health.local_sample(checks,key,now)
        if sample.get('http_code')==429:
            return
        if key==failed:
            if not can_recheck(key,sample,now):
                return
            checks['region:'+key]=dict(ok=False,checked_at=now,reason='page_transfer_failed',quick_transport=True,
                                        **({'path':path} if key==peer else {}))
        elif key==peer and sample.get('ok') and sample.get('path')!=path:
            return
        elif key==skip or (sample.get('ok') and sample.get('http_code')==200
                and VALIDITY<=now-sample.get('checked_at',0)<300):
            # Exclude only in this selection. Never overwrite shared API evidence
            # or convert a single failed ping into a published outage.
            checks['region:'+key]=dict(sample,ok=False,reason='quick_unavailable')
    a,b=(health.local_sample(checks,k,now) for k in (primary,peer))
    value,target=health.selection(previous,a,b,row,version,now)
    value.update(youtube=a,fallback_youtube=b)
    health.describe_choice(row,value,a,b,checks,now)
    value,target=priority.video_choice(row,previous,value,target,checks,state.get('video_paths',{}),now)
    selected=value.get('selected_port')
    key=peer if selected=='peer' else str(selected)
    if key==failed or key not in keys or value.get('status') in ('waiting','rate_limit','both_unhealthy'):
        return
    fresh=health.local_sample(checks,key,now)
    if not usable(fresh,now) or (key==peer and fresh.get('path')!=path):
        return
    if key.isdigit() and int(key) in pool.UNITS:
        if fresh.get('successes',0)<2 or not pool.current_sample(int(key),fresh):
            return
    # Diagnostics must reflect the actual full probes, not the temporary exclusions.
    for field,k in (('youtube',primary),('fallback_youtube',peer)):
        if k!=failed:value[field]=health.local_sample(state['api_checks'],k,now)
    value.update(client_target=target,applied=True,live_ports=previous.get('live_ports',[]))
    return key,value,checks['region:'+failed]


def publish(raw,row,old,failed,result,*,owner=None):
    _,value,negative=result
    group=row['tag']
    endpoint=health.api(json.loads(raw))
    wanted=value['client_target'] or group+'-primary'
    prior=old['groups'][group]
    before=prior.get('client_target') or group+'-primary'
    if before==wanted:
        return False
    def override(tag):
        args=[health.XRAY,'api','bo','--server='+endpoint,'-b',group,tag]
        sp.run(args,capture_output=True,check=True,timeout=3)
    with health.publish_lock():
        latest=json.loads(health.STATE.read_bytes())
        if (latest!=old or raw!=health.CONFIG.read_bytes()
                or health.test_hold(row,old['version'],time.time())
                or reserve.selected_tag(endpoint,group)!=before):
            return False
        # A concurrent slow observation that started earlier must not undo this switch.
        latest['quick_revision']=time.time_ns()
        latest['groups'][group]=value
        latest['api_checks']['region:'+failed]=negative
        events=latest.get('transitions',[])[-95:]
        events.append(dict(at=time.time(),group=group,status=value['status'],applied=True,
                           source='transport',primary_reason=value['youtube'].get('reason'),
                           fallback_reason=value['fallback_youtube'].get('reason')))
        latest['transitions']=events
        try:
            override(wanted)
            if reserve.selected_tag(endpoint,group)!=wanted or raw!=health.CONFIG.read_bytes():
                raise RuntimeError('Unconfirmed selection')
            atomic(health.STATE,json.dumps(latest).encode())
            if owner is not None:owner.state=latest
        except Exception:
            if raw==health.CONFIG.read_bytes() and reserve.selected_tag(endpoint,group)==wanted:
                override(before)
            raise
    return True


def spare_guard(stack,port):
    # During global contention only independent, already attached regional
    # listeners may be selected. A writer on this port always wins.
    if port not in pool.SLOTS:return False
    try:
        gate=stack.enter_context(search.slot_gate(port).open('r'))
        fcntl.flock(gate,fcntl.LOCK_SH|fcntl.LOCK_NB)
        if search.BACKUP.exists():
            pending=json.loads(search.BACKUP.read_bytes())['inbounds'][0]['port']
            if pending==port:return False
        return search.files(port)[0].is_file()
    except (OSError,ValueError,TypeError,KeyError,IndexError):
        return False


class Round:
    """One bounded group of independent probes, with serialized decisions."""

    def __init__(self):
        self.lock=threading.Lock()
        self.state=json.loads(health.STATE.read_bytes())

    def commit(self,raw,row,key,path,skip,expected):
        with self.lock:
            # Only merge decisions made by this round. publish() still refuses
            # any external write, changed config, override or manual hold.
            state=self.state
            now=time.time()
            if not 0<=now-state.get('checked_at',0)<VALIDITY:return False
            fresh=candidate(row,state,key,path,now,skip=skip)
            if not fresh or fresh[0]!=expected:return False
            return publish(raw,row,state,key,fresh,owner=self)


def check(raw,cfg,row,*,batch=None):
    if batch is None:batch=Round()
    now=time.time()
    state=batch.state
    version=state.get('version')
    prev=state.get('groups',{}).get(row['tag'],{})
    if (version!=hashlib.sha256(raw).hexdigest() or not prev.get('applied')
            or not 0<=now-state.get('checked_at',0)<150 or health.test_hold(row,version,now)):
        return
    row=dict(row,extras=dict(row.get('extras',{})))
    for port in pool.live_ports():
        if port in prev.get('live_ports',[]):
            row['extras'].setdefault(port,search.live_tag(port))
    current=prev.get('selected_port')
    peer=row['fallback_key']
    key=peer if current=='peer' else str(current)
    if key!=peer and current!=row['port'] and current not in row['extras']:
        return
    sample=health.local_sample(state['api_checks'],key,now)
    if not can_recheck(key,sample,now):
        return
    config,links=health.probe_routes(cfg,[row])
    path=links.get(row['fallback'],row['fallback'])
    if not path or (key==peer and sample.get('path')!=path):
        return
    if not down(key,config,path):
        return
    with ExitStack() as stack:
        lock=stack.enter_context((search.slots.ROOT/'.lock').open('a'))
        restricted=False
        for attempt in range(5):
            try:
                fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                # A verified independent spare has its own rotation lock.
                # Preserve the retry window when only a shared slot is available.
                if attempt==0 and key==peer:
                    alternative=candidate(row,state,key,path,time.time())
                    if (alternative and alternative[0].isdigit()
                            and int(alternative[0]) in prev.get('live_ports',[])
                            and int(alternative[0]) in pool.SLOTS):
                        restricted=True
                        break
                if attempt==4:
                    if key!=peer:return
                    restricted=True
                    break
                time.sleep(.1)
        # Bound work per event. A dead first backup must not hide another
        # fully verified exit. HTTP refusals still belong to the full checker.
        skip=None
        for _ in range(2):
            result=candidate(row,state,key,path,time.time(),skip=skip)
            if not result or result[0]==skip:return
            if restricted:
                if not result[0].isdigit():return
                port=int(result[0])
                if port not in prev.get('live_ports',[]):return
                if not spare_guard(stack,port):
                    skip=result[0]
                    continue
                if not pool.current_sample(port,health.local_sample(state['api_checks'],result[0],time.time())):
                    return
            alive=ping(result[0],config,path)
            if alive is False:
                skip=result[0]
                continue
            if alive is not True:return
            # A slow probe could take the evidence past its validity window.
            if batch.commit(raw,row,key,path,skip,result[0]):
                print('active YouTube transport failed, confirmed backup selected'
                      + (' (independent spare)' if restricted else ''),flush=True)
                return True
            return


def check_active(raw,cfg,rows,pending,now):
    # Coalesce repeated events by profile. A busy client cannot enqueue
    # multiple probes or starve an older pending profile.
    selected=[]
    for tag in tuple(pending):
        if now-pending.pop(tag)<=4:
            selected.append(rows[tag])
            if len(selected)==WORKERS:break
    if not selected:return False
    batch=Round()
    def probe(row):
        try:return check(raw,cfg,row,batch=batch)
        except (OSError,ValueError,TypeError,KeyError,RuntimeError,sp.SubprocessError):
            return False
    if len(selected)==1:return probe(selected[0])
    with ThreadPoolExecutor(max_workers=WORKERS) as workers:
        return any(list(workers.map(probe,selected)))


def follow(raw,cfg,rows):
    accounts={}
    for row in rows.values():
        for user in row['accounts']:
            accounts[user]=row if user not in accounts else None
    accounts={k:r for k,r in accounts.items() if r}
    # Follow new events only. Discard client addresses, identifiers and URLs.
    command=['journalctl','--quiet','-f','-n','0','-u','dkbox-xray.service','-o','cat',
             '--grep=accepted tcp:.*:443 .* email: ']
    with sp.Popen(command,stdout=sp.PIPE,stderr=sp.DEVNULL,bufsize=0) as proc, selectors.DefaultSelector() as sel:
        sel.register(proc.stdout,selectors.EVENT_READ)
        pending={}
        fragment=b''
        next_probe=0
        stamp=health.CONFIG.stat()
        script_version=os.stat(__file__).st_mtime_ns
        if health.CONFIG.read_bytes()!=raw:
            proc.terminate()
            return
        try:
            while proc.poll() is None:
                delay=max(0,min(.4,next_probe-time.monotonic())) if pending else .4
                if sel.select(delay):
                    block=os.read(proc.stdout.fileno(),65536)
                    if not block:break
                    *lines,fragment=(fragment+block).split(b'\n')
                    if len(fragment)>8192:fragment=b''
                    for line in lines:
                        tag=activity(line.decode(errors='ignore'),accounts)
                        if tag:
                            if not pending:next_probe=max(next_probe,time.monotonic()+.10)
                            pending[tag]=time.monotonic()
                if os.stat(__file__).st_mtime_ns!=script_version:
                    raise SystemExit(0)
                if health.CONFIG.stat().st_mtime_ns!=stamp.st_mtime_ns:
                    return
                now=time.monotonic()
                if pending and now>=next_probe:
                    next_probe=now+INTERVAL
                    try:
                        if check_active(raw,cfg,rows,pending,now):
                            next_probe=time.monotonic()
                    except (OSError,ValueError,TypeError,KeyError,RuntimeError,sp.SubprocessError):
                        continue
        finally:
            proc.terminate()
    raise RuntimeError('Journal unavailable')


def main():
    while True:
        raw=health.CONFIG.read_bytes()
        cfg=json.loads(raw)
        rows={r['tag']:r for r in plans(cfg)}
        if not rows:return
        follow(raw,cfg,rows)


if __name__=='__main__':
    main()
