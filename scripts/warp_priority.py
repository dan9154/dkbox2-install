"""YouTube only. Ordered WARP exits shared by direct profiles and cascade entries."""
import copy
import importlib.util
import ipaddress
import json
from pathlib import Path
import re
import time
import uuid

import warp_profiles
import warp_health

PREFIX = 'dkbox-warp-profile-list-'
CHANNEL = 'dkbox-domain-ru-'
VIDEO6_CHANNEL = 'dkbox-domain-video6-'
RULE = 'dkbox-video-'
HERE = '.'
LOCAL6 = '.@6'
LOCAL_CHOICES = {HERE,LOCAL6}
MAX_NODES = 8
NODE = r'[a-z][a-z0-9-]{0,20}'


def node_name(peer):
    return peer.removesuffix('@6')


def channel(peer):
    if peer==LOCAL6:
        from server_routing import VIDEO6_TAG
        return VIDEO6_TAG
    return VIDEO6_CHANNEL+node_name(peer) if peer.endswith('@6') else CHANNEL+peer


def channel_mode(peer):
    return 'video6' if peer.endswith('@6') else 'ru'


def group(profile):
    return PREFIX + warp_profiles.tag(profile)[-24:] + '-reserve'


def order(values):
    if (not isinstance(values, list) or len(values)>2*MAX_NODES
            or any(not isinstance(p,str) or (p not in LOCAL_CHOICES and not re.fullmatch(NODE+r'(?:@6)?',p)) for p in values)
            or len(set(values))!=len(values) or len(set(map(node_name,values)))>MAX_NODES):
        raise ValueError('Выберите до восьми нод без повторения одинаковых выходов')
    return values


def with_ipv6(sequence):
    """Add missing reserves beside their nodes, leaving manual choices intact."""
    result=[]
    for peer in order(sequence):
        result.append(peer)
        if not peer.endswith('@6') and peer+'@6' not in sequence:
            result.append(peer+'@6')
    return order(result)


def paired_legacy(sequence):
    """Recognize the complete old batch, with optional IPv6-only nodes at the end."""
    split=next((i for i,p in enumerate(sequence) if p.endswith('@6')),len(sequence))
    ordinary=sequence[:split]
    if (split<2 or sequence[split:2*split]!=[p+'@6' for p in ordinary]
            or any(not p.endswith('@6') for p in sequence[2*split:])):
        return sequence
    return with_ipv6(ordinary)+sequence[2*split:]


def encode_order(sequence):
    # A manually restored flat order must survive saving and reopening.
    order(sequence)
    return ('manual:' if paired_legacy(sequence)!=sequence else '')+','.join(sequence)


def read_order(config, tag):
    rules=[r for r in config['routing']['rules'] if r.get('balancerTag')==tag]
    if not rules:return []
    prefix=RULE+tag[len(PREFIX):-8]+':'
    if (len(rules)!=1 or not rules[0].get('user') or rules[0].get('domain')!=['geosite:youtube']
            or not rules[0].get('ruleTag','').startswith(prefix)):
        raise ValueError('Группа YouTube изменена вне меню')
    value=rules[0]['ruleTag'][len(prefix):]
    sequence=order(value.removeprefix('manual:').split(','))
    return sequence if value.startswith('manual:') else paired_legacy(sequence)


def register(config,row):
    sequence=read_order(config,row['tag'])
    if not sequence:raise ValueError('У группы нет привязки к профилю')
    row.update(priority=sequence,region='local',country='RU')


def video_keys(row):
    if row.get('video6_exits'):
        yield from map(str,row['video6_exits'])
        return
    for peer in row.get('priority') or (HERE,):
        if peer==HERE:
            yield from (str(p) for p in (row['port'],row['fallback_key'],*row.get('extras',{})))
        else:
            yield 'route:'+channel(peer)


def playable(sample):
    return bool(sample.get('ok') and sample.get('http_code')==200 and sample.get('comments_api'))


def address_checks(config,rows,checks,prior,now,*,budget=2):
    """Probe only managed video exits. Share a bounded round across profiles."""
    from concurrent.futures import ThreadPoolExecutor
    import subprocess
    import warp_region_pool as pool
    from warp_reserve_health import local_sample,route_probe,probe_delay

    keys=dict.fromkeys(k for row in rows if row.get('priority') or row.get('video_check') for k in video_keys(row))
    if not keys:return {}
    regular={k for row in rows if not row.get('video6_exits') and (row.get('priority') or row.get('video_check'))
             for k in video_keys(row)}
    pending={row.get('confirm_priority') for row in rows}
    forced=[k for k in keys if k.startswith('route:'+VIDEO6_CHANNEL) or k=='route:'+channel(LOCAL6)]
    # One verified IPv6-only candidate is more useful than many half probes.
    # Within each tier rotate by last attempt even after evidence expires.
    preferred=next((k for k in forced if playable(local_sample(checks,k,now))
                    and local_sample(checks,k,now).get('region')=='RU'),None)
    current={str(r['active_video_key']) for r in rows if r.get('active_video_key') is not None}
    matrix={}
    due=[]
    for key in keys:
        primary=local_sample(checks,key,now)
        previous=prior.get(key,{})
        # A new route or listener must earn its own confirmations.
        if previous.get('path')!=primary.get('path') or pool.moved(previous,primary) or primary.get('reason')=='egress_changed':
            previous={}
        record=matrix[key]={'path':primary.get('path')}
        if primary.get('egress'):record['egress']=primary['egress']
        if previous.get('expected'):
            record['expected']=previous['expected']
        for family in ('v4','v6'):
            sample=previous.get(family,{})
            if forced:
                at=previous.get('attempt_'+family,sample.get('checked_at',0))
                if at and 0<=now-at<3600:record['attempt_'+family]=at
            if not warp_health.fresh_api(sample,now):continue
            if key.isdigit() and not pool.current_sample(int(key),sample):continue
            record[family]=sample
        if not warp_health.fresh_api(primary,now) or not playable(primary):continue
        if any(s.get('http_code') in (403,429) and now-s['checked_at']<probe_delay(s,True,False)
               for s in (record.get('v4',{}),record.get('v6',{}))):continue
        for family in ('v4','v6'):
            if family=='v4' and key not in regular:continue
            last=record.get(family,{})
            retry=previous.get('retry_'+family,0)
            if now<retry<=now+60:
                record['retry_'+family]=retry
                continue
            ttl=45 if key in pending and playable(last) else 180
            if not last or now-last['checked_at']>=ttl:
                due.append((record.get('attempt_'+family,last.get('checked_at',0)),key,family))
    if not due or budget<=0:return matrix
    # One common DNS view per round. Missing AAAA is unknown, not a failed exit.
    addresses=warp_health.video_addresses()
    # Do not mistake a partially filled two-probe budget for IPv4-only DNS.
    if addresses:
        for record in matrix.values():
            record['expected']=sorted(addresses)
    # After restart or loss of the active path, finish ONE dual-family
    # reserve in this round. Keep the global task budget and a free worker
    # for the active path in normal operation.
    urgent=None
    def clean(key):
        probe=local_sample(checks,key,now)
        return (warp_health.fresh_api(probe,now) and playable(probe) and probe.get('region')=='RU'
                and all(playable(matrix[key][f]) and matrix[key][f].get('region')=='RU'
                        for f in ('v4','v6') if f in matrix[key]))
    def complete(key):
        return key in matrix and clean(key) and all(f in matrix[key] for f in ('v4','v6'))
    if forced and budget>=2 and {'v4','v6'}<=addresses.keys() and not any(map(complete,forced)):
        if not current or not any(k in matrix and clean(k) for k in current):
            urgent=next((k for k in forced if clean(k) and
                         all(f in matrix[k] or any(p==k and f==a for _,p,a in due)
                             for f in ('v4','v6'))),None)
    # Shared WARP NAT: two different tunnels can have the same public IPv4.
    # Share only the refusal cooldown, never a successful check or a verdict.
    # A domain probe does not tell us which address family was used.
    def source(key,family):
        token=matrix[key].get('egress',{}).get(family)
        if isinstance(token,str) and token:return (family,token)
    suppressed=set()
    for key,record in matrix.items():
        for family in ('v4','v6'):
            origin=source(key,family)
            sample=record.get(family,{})
            if (origin and prior.get(key,{}).get('egress',{}).get(family)==origin[1]
                    and (sample.get('http_code')==429 or
                    (sample.get('http_code')==403 and sample.get('rejection')=='automated_queries'))
                    and 0<=now-sample['checked_at']<180):
                suppressed.add(origin)
    tasks=[]
    scheduled=set()
    def urgency(task):
        at,k,family=task
        if not forced:return 0,at
        if k==urgent:return -1,at
        if k==preferred or k in current or k in pending:return 0,at
        if k.isdigit() and family=='v6' and local_sample(checks,k,now).get('region')=='RU' and not at:return 1,at
        # A first path through the local terminal also needs a healthy AAAA.
        if family=='v6' and k in ('19660','19640') and not at:return 1,at
        return 2,at
    for _,key,family in sorted(due,key=urgency):
        if family not in addresses:
            matrix[key]['retry_'+family]=now+60
        elif len(tasks)<budget and (key not in scheduled or key==urgent):
            origin=source(key,family)
            if origin in suppressed:continue
            if origin:suppressed.add(origin)
            tasks.append((key,family))
            scheduled.add(key)
    if forced:
        for key,family in tasks:matrix[key]['attempt_'+family]=now

    # A cascade may have an AUTO pair behind its logical tag. Only use
    # a compiled branch if it still matches the route checked by name.
    branches=[key for key in scheduled if key.startswith('route:') and matrix[key]['path']!=key[6:]]
    if branches:
        from warp_reserve_health import probe_routes
        rendered,selected=probe_routes(config,rows)

    def run(item):
        key,family=item
        def through(port):
            return warp_health.regional_probe(port,ephemeral=True,remote=key.startswith('route:'),
                                              address=addresses[family])
        try:
            if key.startswith('route:'):
                tag=key.removeprefix('route:')
                if key in branches:
                    path=selected.get(tag)
                    if not path or path!=matrix[key]['path']:return
                    sample=route_probe(rendered,path,probe=through)
                else:
                    sample=route_probe(config,tag,probe=through)
            else:
                port=int(key)
                if port not in warp_health.PORTS and port not in pool.UNITS:return
                sample=through(port)
            if sample.get('http_code') in (403,429):
                last=matrix[key].get(family,{})
                sample=dict(sample,refusals=min(3,last.get('refusals',0)+1))
            matrix[key][family]=sample
        except (ValueError,OSError,subprocess.SubprocessError):
            matrix[key][family]=dict(ok=False,reason='probe_failed',checked_at=time.time())
    with ThreadPoolExecutor(max_workers=2) as workers:
        list(workers.map(run,tasks))
    return matrix


def login_history(previous, sample, paths, key, now):
    # A name success cannot clear a challenge for a literal IPv4/IPv6 target.
    # Only observations on the same route can corroborate an earlier result.
    import warp_region_pool as pool
    probes={'name':sample}
    record=paths.get(key,{})
    if record.get('path')==sample.get('path') and not pool.moved(record,sample):
        for family in ('v4','v6'):
            if family in record:probes[family]=record[family]
    events={}
    for mode in ('name','v4','v6'):
        recent=[p for p in previous.get(mode,[]) if 0<=now-p[0]<900]
        s=probes.get(mode,{})
        if (warp_health.fresh_api(s,now) and (not recent or s['checked_at']>recent[-1][0])
                and (not key.isdigit() or pool.current_sample(int(key),s))):
            if s.get('reason')=='login_required':
                recent.append([s['checked_at'],'bot' if s.get('bot_check') else 'login'])
            elif playable(s):
                recent.append([s['checked_at'],'ok'])
            elif recent:
                recent.append([s['checked_at'],'failed'])
        if len(recent)>=2 and recent[-1][1]==recent[-2][1]=='ok':
            recent=[]
        if any(p[1] in ('login','bot') for p in recent):events[mode]=recent[-16:]
    return events


def video_quality(previous, checks, now, paths=None):
    """Bounded history of actual watch + comments requests, shared by profiles."""
    from statistics import median
    from warp_reserve_health import local_sample
    import warp_region_pool as pool
    history={}
    for name in checks:
        if not name.startswith('region:'):continue
        key=name[7:]
        sample=local_sample(checks,key,now)
        old=previous.get(key,{})
        if (sample.get('path')!=old.get('path') or pool.moved(old,sample)
                or sample.get('reason')=='egress_changed'
                or key.isdigit() and not pool.current_sample(int(key),{'checked_at':old.get('last',0)})):
            old={}
        # No client addresses or URLs. A cached result is never a new trial.
        points=[p for p in old.get('points',[]) if 0<=now-p[0]<1800]
        stamp=sample.get('checked_at',0)
        if (stamp>old.get('last',0) and warp_health.fresh_api(sample,now)
                and sample.get('reason') not in ('deferred','route_unknown','egress_changed')
                and (not key.isdigit() or pool.current_sample(int(key),sample))):
            ok=playable(sample)
            elapsed=[sample.get(k) for k in ('page_ms','comments_ms')]
            ms=sum(elapsed) if ok and all(type(t) is int and 0<=t<=120000 for t in elapsed) else None
            rate=sample.get('page_kbps')
            if not ok or type(rate) is not int or not 0<rate<=3000000:rate=None
            points.append([stamp,int(ok),ms,rate,int(ok and sample.get('region')=='RU')])
        if not points:continue
        points=points[-12:]
        durations=[p[2] for p in points if p[2] is not None]
        rates=[p[3] for p in points if len(p)>3 and p[3] is not None]
        regions=[p[4] for p in points if len(p)>4 and p[1]]
        events=login_history(old.get('login_events',{}),sample,paths or {},key,now)
        challenged=[mode for mode,seq in events.items() if sum(p[1] in ('login','bot') for p in seq)>=2]
        history[key]=dict(points=points,login_events=events,challenged=challenged,
                          speed_samples=len(rates),median_kbps=round(median(rates)) if len(rates)>=3 else None,
                          ru_successes=sum(regions),region_samples=len(regions),last=points[-1][0],path=sample.get('path'),
                          egress=sample.get('egress') or old.get('egress',{}),
                          total=len(points),ok=sum(p[1] for p in points),
                          median_ms=round(median(durations)) if len(durations)>=3 else None)
    return history


def quality_rank(row, key):
    """Lower is better. Ignore small timing differences and noisy first probes."""
    item=row.get('quality',{}).get(str(key),{})
    count=item.get('total',0)
    # A single sign-in challenge fails that probe, but does not quarantine
    # a path. Repeated challenges demote it until two fresh successes.
    penalty=int(bool(item.get('challenged')))
    if count<3:return (penalty,1,1,0,0)
    failures=count-item['ok']
    # Prefer reliable exits over fast but intermittent ones. With little
    # evidence, stay between proven good and frequently failing candidates.
    loss=0 if failures*10<=count else 1 if failures*4<=count else 2
    ms=item.get('median_ms')
    n=item.get('region_samples',0)
    ru=item.get('ru_successes',0)
    consistency=1 if n<3 or row.get('country','RU')!='RU' else (0 if ru==n else 1 if ru*4>=n*3 else 2)
    # This is observed page throughput, not capacity. Coarse bins keep small
    # differences from displacing the configured order. Prefer proven rates.
    rate=item.get('median_kbps') or 0
    speed=sum(rate>=cut for cut in (1,1000,2000,4000,8000,16000,32000))
    return penalty,loss,consistency,-speed,(min(12,ms//1000) if ms is not None else 12)


def quality_summary(row,key):
    item=row.get('quality',{}).get(str(key))
    return {k:item[k] for k in ('total','ok','median_ms','median_kbps','speed_samples','challenged')
            if k in item} if item else {}


def verdict(sample):
    if playable(sample):return sample.get('region') or '?'
    if sample.get('http_code') in (403,429):return str(sample['http_code'])
    if sample.get('reason')=='login_required':return 'login'
    if sample.get('reason','').startswith('comments_'):return 'comments'
    return 'failed'


def evidence(probe,record,now):
    """Keep the original domain result independent of client-like destinations."""
    samples={'name':probe}
    import warp_region_pool as pool
    if record.get('path')==probe.get('path') and not pool.moved(record,probe):
        for family in ('v4','v6'):
            if warp_health.fresh_api(record.get(family),now):
                samples[family]=record[family]
    countries={s.get('region') for s in samples.values()}
    failures={mode for mode,s in samples.items() if not playable(s)}
    region=probe.get('region') if not failures and len(countries)==1 else None
    modes={k:verdict(s) for k,s in samples.items()}
    return dict(failed=len(failures),failures=failures,region=region,modes=modes,
                stamps={k:s['checked_at'] for k,s in samples.items()},egress=probe.get('egress',{}))


def ipv6_region(sample):
    """Report partial playback separately. Never mark a login challenge as healthy."""
    modes=sample['modes']
    if (modes.get('v4')=='login' and modes.get('name')==modes.get('v6')
            and re.fullmatch('[A-Z]{2}',modes.get('name',''))):
        return modes['v6']


def better_ipv6(current,other,country='RU'):
    before=ipv6_region(current)
    return bool(before and before!=country and ipv6_region(other)==country)


def ipv6_ru(key,sample):
    # Outer IPv6 does not convert an IPv4 literal into an IPv6 destination.
    # Require the same IPv4 request as well as the AAAA and name probes.
    return (str(key) in ('19660','route:'+channel(LOCAL6)) or str(key).startswith('route:'+VIDEO6_CHANNEL)) and sample['region']=='RU' and {'v4','v6'}<=sample['modes'].keys()


def keep_exit(current, alternative, country='RU'):
    # Do not move a playable session for node order or coverage alone.
    # A verified preferred region can still replace a non-preferred one.
    return (not current['failed']
            and (current.get('region')==country or alternative.get('region')!=country))


def confirmed(previous,status,target,key,sample,now):
    stamps=sample['stamps']
    prior=previous.get('pending_samples',{})
    same=(previous.get('pending')==target and previous.get('pending_modes')==sample['modes']
          and previous.get('pending_egress',{})==sample.get('egress',{})
          and prior.keys()==stamps.keys() and all(0<=now-t<300 for t in prior.values()))
    if same and all(stamp>prior[k] for k,stamp in stamps.items()):return True
    if same:stamps=prior
    status.update(pending=target,pending_at=stamps['name'],pending_key=str(key),
                  pending_modes=sample['modes'],pending_samples=stamps,pending_egress=sample.get('egress',{}))
    return False


def video_choice(row,previous,value,target,checks,paths,now):
    """Refine an existing YouTube-only policy, never create new routes or a direct fallback."""
    from warp_reserve_health import local_sample
    import warp_region_pool as pool
    if (not row.get('video_check') or row.get('priority') or 'automatic' in value
            or value.get('status') in ('rate_limit','waiting','both_unhealthy')):
        return value,target
    primary=str(row['port'])
    fallback=row['fallback_key']
    routes={primary:row['tag']+'-primary',fallback:row['fallback']}
    routes.update({str(p):t for p,t in row.get('extras',{}).items()})
    if len(routes)!=2+len(row.get('extras',{})):return value,target
    normal=next((k for k,t in routes.items() if t==target),primary if target is None else None)
    if normal is None:return value,target
    active=str(previous.get('selected_port') or (fallback if previous.get('forced') else row.get('initial') or primary))
    if active=='peer':active=fallback
    if not previous.get('applied') or active not in routes:active=normal
    probes={}
    for key in routes:
        probe=local_sample(checks,key,now)
        if not warp_health.fresh_api(probe,now) or not playable(probe):continue
        if key not in (primary,fallback) and (
                probe.get('successes',0)<2 or not pool.current_sample(int(key),probe)):continue
        probes[key]=evidence(probe,paths.get(key,{}),now)
    # Keep manual overrides and emergency domain failover authoritative.
    if active not in probes:
        if normal in probes:
            value.update(modes=probes[normal]['modes'],selected_region=probes[normal]['region'])
        return value,target
    current=probes[active]
    country=row.get('country','RU')
    login=current['modes'].get('v4')=='login'
    def safe(key):
        sample=probes.get(key)
        if not sample or sample['failed']:return False
        modes=sample['modes'].keys()
        if len(modes)==1 or not current['modes'].keys()<=modes:return False
        if not set(paths.get(key,{}).get('expected',()))<=modes:return False
        return True
    best=normal
    partial=False
    if current['failed']:
        # A fresh good domain alone cannot repair a rejected literal address.
        options=[k for k in routes if safe(k)]
        def rank(k):
            return (probes[k]['region']!=country,not (login and ipv6_ru(k,probes[k])),quality_rank(row,k),k!=normal,k!=primary)
        if not options:
            options=[k for k in routes if k in probes and better_ipv6(current,probes[k],country)]
            partial=bool(options)
        best=min(options,key=rank) if options else active
    elif current['region']==country:
        best=active
    elif (previous.get('pending_key') in probes and safe(previous['pending_key'])
          and probes[previous['pending_key']]['region']==country and current['region']!=country):
        # The base selection counter is reset while waiting for an address
        # confirmation. Continue the same proposal, never a cached success.
        best=previous['pending_key']
    elif normal!=active and not safe(normal):
        best=active
    elif (normal==active and previous.get('address_override') and primary!=active and safe(primary)
          and probes[primary]['region']==country and row.get('region')!='remote'):
        best=primary
    if best!=active and keep_exit(current,probes[best],country):
        best=active
    if best!=active and (partial or not current['failed']):
        if not confirmed(previous,value,routes[best],best,probes[best],now):best=active
    if best!=active and current['failed']:
        value['changed_by']='region' if partial else ('v4' if 'v4' in current['failures'] else 'v6')
    if (best!=primary and (current['failed'] and best!=active or previous.get('address_override'))):
        value['address_override']=True
    if best!=normal:
        target=routes[best] if best!=primary or row.get('initial') else None
        value.update(status='primary' if best==primary else 'reserve' if best==fallback else 'regional',
                     forced=best!=primary,count=0)
        value.pop('candidate',None)
        value.pop('candidate_at',None)
    value.update(modes=probes[best]['modes'],quality=quality_summary(row,best),selected_region=probes[best]['region'],
                 selected_port=int(best) if best.isdigit() else 'peer',
                 ready_ru=sum(s['region']=='RU' for s in probes.values()))
    return value,target


def choose(row,previous,checks,now,paths=None):
    """Use only fresh full probes. Cached observations never count as a second pass."""
    from warp_reserve_health import local_sample
    import warp_region_pool as pool
    tag=row['tag']
    candidates={}
    local={row['port']:tag+'-primary',int(row['fallback_key']):row['fallback'],**row.get('extras',{})}
    for peer in row['priority']:
        routes=local if peer==HERE else {'route:'+channel(peer):channel(peer)}
        for key,target in routes.items():
            probe=local_sample(checks,str(key),now)
            if not warp_health.fresh_api(probe,now) or not playable(probe):
                continue
            if peer==HERE and key in row.get('extras',{}) and (
                    probe.get('successes',0)<2 or not pool.current_sample(key,probe)):
                continue
            record=(paths or {}).get(str(key),{})
            sample=evidence(probe,record,now)
            if peer.endswith('@6') and not ipv6_ru(key,sample):continue
            candidates[target]=(peer,key,sample)
    status=dict(forced=True,status='unavailable',scope='youtube',selected_port=None,
                selected_region=None,active_node=None,ready_ru=sum(
                    sample['region']=='RU' for _,_,sample in candidates.values() if 'region' in sample))
    if not candidates:return status,tag+'-closed'
    active=previous.get('route') if previous.get('applied') else None
    login=active in candidates and candidates[active][2]['modes'].get('v4')=='login'
    def rank(target):
        peer,key,probe=candidates[target]
        return (probe['failed'],len(probe['modes'])==1,probe['region']!='RU',-len(probe['modes']),
                ipv6_region(probe)!='RU',not (login and ipv6_ru(key,probe)),quality_rank(row,key),row['priority'].index(peer),
                key!=row['port'],target!=active)
    eligible=candidates
    if active in candidates:
        # A cache miss or two repeated login challenges do not prove recovery.
        # Compare the same destinations while the current domain still works.
        current=candidates[active][2]
        def improves(peer,key,sample):
            if not current['modes'].keys() <= sample['modes'].keys():return False
            if current['failed'] and not sample['failures'] < current['failures']:
                if not better_ipv6(current,sample):return False
            if paths is not None:
                # The current domain still works. Wait for address evidence,
                # including any family whose check is still queued.
                expected=paths.get(str(key),{}).get('expected',())
                fallback=(current['failed'] and
                          row['priority'].index(peer)>=row['priority'].index(candidates[active][0]))
                if len(sample['modes'])==1 or (not fallback and not set(expected)<=sample['modes'].keys()):
                    return False
            return True
        eligible=[target for target,(peer,key,sample) in candidates.items()
                  if target==active or improves(peer,key,sample)]
    best=min(eligible,key=rank)
    changed_at=previous.get('switched_at',0)
    if active in candidates and active!=best and keep_exit(candidates[active][2],candidates[best][2]):
        best=active
    if active in candidates and active!=best:
        # A verified replacement for a failing path can be higher or lower
        # in the list. Only a region upgrade needs two fresh sets of probes.
        confirm=candidates[active][2]['failed']<=candidates[best][2]['failed']
        sample=candidates[best][2]
        if confirm and not confirmed(previous,status,best,candidates[best][1],sample,now):
            best=active
    if active in candidates and active!=best:
        if better_ipv6(candidates[active][2],candidates[best][2]):status['changed_by']='region'
        old=candidates[active][2]['modes']
        new=candidates[best][2]['modes']
        for mode in ('v4','v6'):
            if (mode in old and old[mode]!=old['name'] and new.get(mode)==new['name']):
                status['changed_by']=mode
                break
    if active and active!=best:
        status['switched_at']=now
        status['switched_from']=active
        if previous.get('switched_from')==best and changed_at and 0<=now-changed_at<180:status['flapping']=True
    elif changed_at:
        status['switched_at']=changed_at
        status['switched_from']=previous.get('switched_from')
        if previous.get('flapping') and 0<=now-changed_at<120:status['flapping']=True
    peer,port,sample=candidates[best]
    status.update(active_node=peer,selected_port=port,quality=quality_summary(row,port),selected_region=sample.get('region'),modes=sample['modes'],
                  forced=best!=tag+'-primary',route=best,
                  status='primary' if peer==row['priority'][0] else 'reserve')
    return status,best


def routing():
    spec=importlib.util.spec_from_file_location('video_routing',Path(__file__).with_name('manage-routing.py'))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def channels(config):
    from route_diagnostic import peers
    nodes=peers()
    result=set()
    for out in config['outbounds']:
        if out['tag'].startswith(VIDEO6_CHANNEL):name=out['tag'][len(VIDEO6_CHANNEL):]+'@6'
        elif out['tag'].startswith(CHANNEL):name=out['tag'][len(CHANNEL):]
        else:continue
        if not re.fullmatch(NODE,node_name(name)) or channel(name)!=out['tag']:
            raise ValueError('Некорректное имя канала WARP')
        if out.get('protocol')!='vless' or name in result:raise ValueError('Конфликт канала WARP')
        dest,=out['settings']['vnext']
        if nodes.get(ipaddress.ip_address(dest['address']))!=node_name(name):
            raise ValueError('Изменился адрес межсерверного канала')
        result.add(name)
    return result


def build(config,node,profile,sequence):
    import warp_region,warp_region_pool as pool,route_geo
    editor=routing()
    order(sequence)
    tag=group(profile)
    result=copy.deepcopy(config)
    route=result['routing']
    old=read_order(result,tag)
    if old:
        _,bal,pair=warp_region.parts(tag,[],True,19640)
        bal['selector']=[tag+('-primary' if old[0]==HERE else '-closed')]
        owned=pair+[dict(tag=tag+'-closed',protocol='blackhole')]+list(pool.attached(result,tag).values())
        if ([b for b in route['balancers'] if b['tag']==tag]!=[bal]
                or [o for o in result['outbounds'] if o['tag'].startswith(tag)]!=owned
                or any(r.get('outboundTag','').startswith(tag) for r in route['rules'])):
            raise ValueError('Состав группы YouTube изменён вне меню')
        route['rules']=[r for r in route['rules'] if r.get('balancerTag')!=tag]
        route['balancers'].remove(bal)
        result['outbounds']=[o for o in result['outbounds'] if o not in owned]
    if not sequence:return result
    if not editor.region_ready(result):raise ValueError('Нужны WARP и монитор резервов на входе')
    if set(sequence)-LOCAL_CHOICES-channels(result):raise ValueError('Не все каналы готовы')
    if (any(o['tag'].startswith(tag) for o in result['outbounds'])
            or any(b['tag']==tag or any(tag.startswith(s) or s.startswith(tag) for s in b['selector'])
                   for b in route.get('balancers',[]))):
        raise ValueError('Конфликт имён резервов')
    ident='scope-'+tag[len(PREFIX):][:12]
    ref='geosite:youtube'
    rule=ref+':'+route_geo.category(ref)['revision']
    # Use a non-deny target for the boundary calculation, including local-only
    # policies. The route compiler projects scoped video from below GeoIP.
    target=next((channel(n) for n in sequence if n!=HERE and not n.endswith('@6')),'direct')
    result=editor.candidate(result,'add',ident,[rule],target,node['own_zones'],profile=profile)
    route=result['routing']
    row,=[r for r in route['rules'] if r.get('ruleTag')==editor.PREFIX+ident]
    row.pop('outboundTag')
    row.update(network='tcp,udp',ruleTag=RULE+tag[len(PREFIX):-8]+':'+encode_order(sequence),balancerTag=tag)
    _,bal,pair=warp_region.parts(tag,[],True,19640)
    if sequence[0]!=HERE:bal['selector']=[tag+'-closed']
    route.setdefault('balancers',[]).append(bal)
    result['outbounds'].extend(pair+[dict(tag=tag+'-closed',protocol='blackhole')])
    if HERE in sequence:pool.attach(result,tag)
    if LOCAL6 in sequence:
        from server_routing import compile_routes
        compile_routes(result)
    return result


def entry(request):
    """Restricted chain-entry endpoint. Never return relay credentials."""
    import native_transaction as tx
    import warp_reserve_health as health
    from node_config import load_node
    raw=health.CONFIG.read_bytes()
    config=json.loads(raw)
    node=load_node(required=True)
    revision=tx.digest(raw)
    action=request['action']
    if action=='video-list' and set(request)=={'action'}:
        names={k:v[0] for k,v in routing().profiles(config,prepare=True).items()}
        try:
            state=json.loads(health.STATE.read_bytes())
            if state['version']!=revision or not 0<=time.time()-state['checked_at']<300:state={}
        except (OSError,ValueError,KeyError):state={}
        policies={}
        for profile in names:
            tag=group(profile)
            sequence=read_order(config,tag)
            if sequence:
                current=state.get('groups',{}).get(tag,{})
                policies[profile]=dict(sequence=sequence,quality=current.get('quality',{}),
                                       active=current.get('active_node') if current.get('applied') else None,
                                       modes=current.get('modes') or {} if current.get('applied') else {},
                                       region=current.get('selected_region'),status=current.get('status') if current.get('applied') else None)
        return dict(ok=True,node=node['node'],profiles=names,revision=revision,policies=policies,
                    channels=sorted(channels(config)))
    if (action not in ('video-plan','video-apply') or set(request)!=
            {'action','profile','order','revision','offers'} or request['revision']!=revision):
        raise ValueError('Откройте настройки заново')
    sequence=order(request['order'])
    if node['node'] in map(node_name,sequence):raise ValueError('Петля в маршруте')
    missing=set(sequence)-LOCAL_CHOICES-channels(config)
    if set(request['offers'])!=missing:raise ValueError('Список каналов изменился')
    editor=routing()
    for peer,data in request['offers'].items():
        if data['mode']!=channel_mode(peer):raise ValueError('Нужен выход WARP')
        config,_=editor.domain_candidate(config,node_name(peer),data['offer']['operation'],data['offer'],channel_mode(peer))
    result=build(config,node,request['profile'],sequence)
    editor.validate_config(result)
    if action=='video-apply':
        if not tx.apply('xray',result,revision)['verified']:raise RuntimeError('Вход не подтвердил изменение')
    return dict(ok=True,changed=result!=json.loads(raw))


def coordinate(name,profile,sequence,info,confirm,*,write_guard=None):
    """Prepare every leg before one entry publication. Roll back only our own leases."""
    import chain_management as chain
    from relay_management import peers
    from node_config import load_node
    members=set(peers())|{load_node(required=True)['node']}
    if (name!=info['node'] or name not in members or profile not in info['profiles']
            or set(map(node_name,order(sequence)))-{HERE}-(members-{name})):
        raise ValueError('Проверьте состав нод и профиль')
    todo=[p for p in sequence if p not in LOCAL_CHOICES and p not in info['channels']]
    if len(set(map(node_name,todo)))!=len(todo):
        raise ValueError('Сохраните обычный канал, затем добавьте отдельный резерв IPv6 той же ноды.')
    tokens={p:uuid.uuid4().hex for p in todo}
    def call(p,action,**kw):
        return chain.relay_call(node_name(p),dict(action=action,operation=tokens[p],**kw))
    def offer(p,action,**kw):
        data=call(p,action,entry=name,mode=channel_mode(p),standby=True,**kw)
        if data.get('unavailable'):raise ValueError('На '+node_name(p).upper()+' недоступен запрошенный выход WARP')
        if data.get('mode')!=channel_mode(p) or data['offer']['operation']!=tokens[p] or data['offer']['exit']!=node_name(p):
            raise ValueError('Выход '+node_name(p).upper()+' не подтвердил канал WARP')
        return data
    def send(action,offers):
        return chain.entry_call(name,dict(action=action,profile=profile,order=sequence,
                                         revision=info['revision'],offers=offers))
    from operator_console import waiting_call
    plans={p:waiting_call(lambda:offer(p,'domain-plan'),'Проверяю выход WARP · '+node_name(p).upper()) for p in todo}
    if not waiting_call(lambda:send('video-plan',plans),'Проверяю правила · '+name.upper())['changed']:
        return 'unchanged'
    if not confirm(todo):return 'cancelled'
    from contextlib import nullcontext
    with (write_guard() if write_guard else nullcontext()):
        return waiting_call(lambda:publish(name,info,todo,plans,offer,call,send),'Подключаю резервы YouTube')


def publish(name,info,todo,plans,offer,call,send,*,kind='video'):
    import chain_management as chain
    check={'action':kind+'-list'}
    if kind=='reserve':check['profile']=info['profile']
    if chain.entry_call(name,check)['revision']!=info['revision']:
        raise ValueError('Настройки изменились. Откройте подключение заново.')
    started=[]
    publishing=False
    actual={}
    try:
        for p in todo:
            started.append(p)
            actual[p]=offer(p,'domain-prepare',expected=plans[p]['revision'])
        send(kind+'-plan',actual)
        for p in todo:
            if call(p,'accept').get('state')!='committed':raise ValueError('Не принят канал WARP')
        publishing=True
        send(kind+'-apply',actual)
        return 'applied'
    except Exception as exc:
        # A lost reply can mean Xray already uses these credentials.
        if publishing:
            try:unchanged=chain.entry_call(name,check)['revision']==info['revision']
            except Exception:unchanged=False
            if not unchanged:raise RuntimeError('Проверьте входную ноду. Каналы сохранены до сверки.') from exc
        pending=[]
        for p in reversed(started):
            try:
                if call(p,'withdraw')['state']!='withdrawn':pending.append(p)
            except Exception:pending.append(p)
        if pending:raise RuntimeError('Требуется проверка отката на '+', '.join(map(node_name,pending))) from exc
        raise


def open_remote(profile,*,universal=False):
    """Keep the caller's node fixed to the authenticated console sender."""
    import cluster_menu as cm,subprocess
    c=cm.settings()
    status=cm.local(c,'status')
    primary=status['state']['primary']
    if status['frozen'] or primary==c['node'] or primary not in status['state']['members']:
        raise ValueError('Управление меняется. Откройте карточку заново.')
    args=cm.remote_args(c,primary,'console')
    args[-1]='console-video:'+warp_profiles.identifier(profile) if profile else 'console-video'
    if universal:args[-1]='console-reserve:'+warp_profiles.identifier(profile)
    if subprocess.run(args).returncode:
        raise ValueError('Не удалось открыть резервы. Проверьте версии меню на нодах.')


def menu(ui,node=None,profile=None):
    import chain_management as chain
    import route_menu,relay_management
    from cluster_fence import access
    role=(ui.routing_role() if hasattr(ui,'routing_role') else
          json.loads(relay_management.ROLE.read_bytes()))
    if role.get('role')!='primary':
        if profile and node and node!=role['node']:
            raise ValueError('Откройте выбранную ноду из общего меню.')
        return open_remote(profile)
    names=[role['node'],*relay_management.peers()]
    if profile and not node:node=role['node']
    if not node:
        node=route_menu.choose(ui,'Где начинается подключение?',{n:n.upper() for n in names})
    if not node:return
    from operator_console import waiting_call
    info=waiting_call(lambda:chain.entry_call(node,{'action':'video-list'}),'Подключения · '+node.upper())
    if info.get('node')!=node:raise ValueError('Входная нода не совпадает с выбранной.')
    if profile is None:
        profile=route_menu.profile_picker(ui,info['profiles'],'Выберите подключение · '+node.upper(),False)
    elif profile not in info['profiles']:
        ui.print('Для этого подключения нет отдельной учётной записи в основном Xray. Резервы недоступны.')
        ui.prompt('Enter — назад: ')
        return
    if not profile:return
    current=info['policies'].get(profile,{})
    sequence=current.get('sequence',[])[:]
    labels={HERE:node.upper(),**{n:n.upper() for n in names if n!=node}}
    labels.update({n+'@6':label+' · только YouTube по IPv6' for n,label in list(labels.items())})
    def path(seq):
        return '   '.join(str(i)+'. '+labels.get(n,n.upper()) for i,n in enumerate(seq,1)) or 'По правилам подключения'
    while True:
        active=current.get('active')
        text=[info['profiles'][profile],'Вход · '+node.upper(),'Порядок выходов WARP',path(current.get('sequence',[]))]
        if active:
            text.append('По проверке · WARP '+labels.get(active,active))
            quality=current.get('quality') or {}
            if quality:
                text.append(f"За последние 30 мин · успешно {quality['ok']} из {quality['total']} последних проверок")
                if quality.get('median_ms') is not None:
                    text.append(f"Страница и комментарии · медиана {quality['median_ms']} мс")
                if quality.get('median_kbps'):
                    text.append(f"Загрузка страницы · {quality['median_kbps']/1000:.2f} Мбит/с "
                                f"по {quality['speed_samples']} замерам")
                if quality.get('challenged'):
                    names={'name':'по имени','v4':'IPv4','v6':'IPv6'}
                    text.append('Повторный запрос входа · '+', '.join(names[m] for m in quality['challenged'] if m in names))
            modes=current.get('modes') or {}
            if modes:
                for key,label in (('name','По имени'),('v4','По IPv4'),('v6','По IPv6')):
                    result=modes.get(key)
                    value={'failed':'проверка не прошла','?':'регион неизвестен',None:'нет свежей проверки',
                           'login':'YouTube требует входа','comments':'нет ответа с комментариями',
                           '403':'доступ запрещён (403)','429':'слишком много запросов (429)'}.get(result,result)
                    text.append(label+' · '+value)
                if len(set(modes.values()))>1:text.append('⚠ Результаты проверок различаются.')
            else:text.append('Регион · '+str(current.get('region') or '—'))
        elif current:text.append('Все выходы недоступны' if current.get('status')=='unavailable' else 'Нет свежей проверки')
        if active and modes.get('v4')=='login' and modes.get('name')==modes.get('v6')=='RU':
            text.append('Регион RU работает по имени и IPv6. По IPv4 по-прежнему нужен вход.')
        if any(n.endswith('@6') for n in sequence):
            text+=['Отдельный резерв IPv6 · только YouTube на порту 443.',
                   'Нужны имя сайта, IPv6 и регион RU. Без успешной проверки канал не выбирается.']
        if sequence!=current.get('sequence',[]):text.extend(['После сохранения',path(sequence)])
        text+=['Проверяем плеер и комментарии с ноды. Адреса у клиента могут отличаться.',
               'Сначала выходы без сбоев, среди них предпочтителен регион RU.',
               'Рабочий выход RU сохраняется. При замене учитываем надёжность и время ответа.',
               'При равных условиях выбираем первый по списку.',
               'С другого региона переходим на RU после двух новых проверок.',
               'При полном отказе остановится только YouTube.']
        choices={'add':'➕ Выбрать следующий выход','undo':'↩ Убрать последний выход',
                 'clear':'Очистить список','review':'Проверить и применить' if sequence else 'Проверить отключение резервов'}
        if with_ipv6(sequence)!=sequence:
            choices={'v6':'Добавить резерв IPv6 сразу после каждой ноды',**choices}
        if len(sequence)>1:choices={'first':'⬆ Поставить выход первым',**choices}
        selected=ui.select_items('▶ YouTube · порядок выходов',
                                 [dict(id=k,label=v) for k,v in choices.items()],intro='\n'.join(text))
        if not selected:return
        if selected=='v6':sequence=with_ipv6(sequence)
        elif selected=='first':
            top=route_menu.choose(ui,'Какой выход проверять первым?',{n:labels[n] for n in sequence if n in labels})
            if top in sequence:sequence.remove(top);sequence.insert(0,top)
        elif selected=='clear':sequence=[]
        elif selected=='undo':
            if sequence:sequence.pop()
        elif selected=='add':
            options={p:('На входе · ' if p in LOCAL_CHOICES else 'Через '+node.upper()+' · ')+'WARP '+label
                     for p,label in labels.items() if p not in sequence
                     and len(set(map(node_name,[*sequence,p])))<=MAX_NODES}
            if not options:
                ui.print('Нет свободных выходов.');continue
            peer=route_menu.choose(ui,'Выберите выход № '+str(len(sequence)+1),options)
            if peer:sequence.append(peer)
        elif selected=='review':
            def confirm(todo):
                todo=[node_name(p) for p in todo]
                ui.print('Только YouTube · '+path(sequence))
                if not sequence:ui.print('Вернутся прежние правила. Общие каналы сохранятся.')
                ui.print('⚠ Перезапуск Xray и обрыв активных сеансов · '+', '.join(n.upper() for n in [*todo,node]))
                return ui.yes_no('Перезапустить Xray на '+', '.join(n.upper() for n in [*todo,node])+
                                 '? Активные соединения прервутся.',default=False)
            result=coordinate(node,profile,sequence,info,confirm,
                              write_guard=lambda:access(coordinator=True))
            ui.print({'applied':'Готово. Выход выберет монитор после проверки YouTube.',
                      'cancelled':'Отменено.','unchanged':'Ничего не изменилось.'}[result])
            ui.prompt('Enter — назад: ')
            return


if __name__=='__main__':
    import os,sys,management_ui as ui
    if (os.geteuid()!=0 or os.getenv('SSH_ORIGINAL_COMMAND')!='console' or
            not (len(sys.argv)==3 or (len(sys.argv)==4 and sys.argv[3]=='reserve' and sys.argv[2]))
            or not re.fullmatch(NODE,sys.argv[1]) or not sys.stdin.isatty()):
        raise SystemExit('Требуется сеанс управления')
    try:
        profile=warp_profiles.identifier(sys.argv[2]) if sys.argv[2] else None
        if len(sys.argv)==4:
            import reserve_routes
            reserve_routes.menu(ui,sys.argv[1],profile)
        else:menu(ui,sys.argv[1] if profile else None,profile)
    except (ui.MainMenu,ui.CancelForm):pass
