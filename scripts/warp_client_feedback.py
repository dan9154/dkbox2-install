"""Bounded client-side YouTube observations for profile-specific reserve groups.

The probe timer is read-only with respect to Xray. Only the existing reserve
monitor may apply a choice. Never use a subscriber's personal ID as the probe.
"""
import hashlib
import json
from pathlib import Path
import socket
import subprocess as sp
import time

import warp_names as names

FILE = names.ROOT/'client-paths.json'
MAX_AGE = 420
REST = 360


def local_client(config, group, owner, port):
    binding = names.mapping(config, group)
    if not binding or owner not in binding[1].get('user',[]):
        raise ValueError('Unbound owner')
    found = [(i,u) for i in config['inbounds'] for u in i.get('settings',{}).get('clients',[])
             if u.get('email')==owner]
    if len(found)!=1:
        raise ValueError('Ambiguous owner')
    inbound,user = found[0]
    stream = inbound.get('streamSettings',{})
    network = stream.get('network','tcp')
    if (inbound.get('listen')!=names.LOOP or inbound.get('protocol')!='vless'
            or inbound['settings'].get('decryption')!='none' or user.get('flow')
            or stream.get('security','none')!='none' or stream.get('sockopt',{}).get('acceptProxyProtocol')
            or network not in ('tcp','raw','xhttp','ws','grpc') or not inbound.get('sniffing',{}).get('enabled')):
        raise ValueError('Unsupported local entry')
    settings = {'network':network}
    transport = network+'Settings'
    if transport in stream:
        settings[transport]=stream[transport]
        if stream[transport].get('acceptProxyProtocol') or 'downloadSettings' in stream[transport]:
            raise ValueError('Separate stream or proxy protocol')
    if binding[1].get('inboundTag') and inbound.get('tag') not in binding[1]['inboundTag']:
        raise ValueError('Entry does not serve this rule')
    peer = dict(address=names.LOOP,port=inbound['port'],users=[dict(id=user['id'],encryption='none')])
    return dict(log=dict(loglevel='none',access='none'),inbounds=[
        dict(listen=names.LOOP,port=port,protocol='socks',settings=dict(auth='noauth',udp=False))],
        outbounds=[dict(protocol='vless',settings=dict(vnext=[peer]),streamSettings=settings)])


def verdict(row):
    # Store only fixed reason codes, never URLs, headers, IDs or exit addresses.
    sample=names.check_sample(row)
    region=row.get('region')
    if row.get('ok') and isinstance(region,str) and len(region)==2 and region.isascii() and region.isalpha() and region.isupper():
        sample['region']=region
    if row.get('reason') in ('login_required','redirect','comments_failed','timeout'):
        sample['reason']=row['reason']
    if row.get('http_code')==403:
        sample['reason']='http_403'
    return sample


def measure(port, probe, addresses, unchanged):
    def check(address):
        if not unchanged():
            raise ValueError('Changed selection')
        result = probe(port,ephemeral=True,remote=True,address=address)
        if not unchanged():
            raise ValueError('Changed selection')
        return result

    first = check(None)
    row = first
    if row.get('reason')=='login_required' and row.get('http_code')==200 and row.get('ok') is False:
        time.sleep(4)
        row = check(None)
        if (row.get('reason')=='login_required' and row.get('http_code')==200 and row.get('ok') is False
                and 3<=row['checked_at']-first['checked_at']<=65):
            return dict(result='login_twice',first=first['checked_at'])
    if row.get('http_code')==429:
        return dict(result='rate_limit')
    if not row.get('ok'):
        return dict(result='unconfirmed')
    samples = {'name':verdict(row)}
    for family,address in addresses().items():
        if family not in names.FAMILIES:
            continue
        row = check(address)
        if row.get('http_code')==429:
            return dict(result='rate_limit')
        samples[family]=verdict(row)
    result = ('verified_ru' if len(samples)==3 and all(s['result']=='ru' for s in samples.values())
              else 'partial')
    return dict(result=result,samples=samples)


def sample(key, group, owner, config, version):
    import warp_health as health
    import warp_reserve_health as reserves
    with socket.socket() as sock:
        sock.bind((names.LOOP,0))
        port=sock.getsockname()[1]
    client = local_client(config,group,owner,port)
    def fingerprint():
        return (names.selected(key,group), tuple(k for k in names.FAMILIES
            if any(b['tag']==names.prefix(key)+'-'+k for b in config['routing'].get('balancers',[]))
            and names.selected(key,names.prefix(key)+'-'+k)==names.prefix(key)+'-name'))
    active, repaired = fingerprint()
    if active and active.endswith('-closed'):
        return dict(result='closed')
    def unchanged():
        return (fingerprint()==(active,repaired) and
                hashlib.sha256(reserves.CONFIG.read_bytes()).hexdigest()==version)
    with sp.Popen(['timeout','75',names.XRAY,'run','-c','stdin:'],stdin=sp.PIPE,
                  stdout=sp.DEVNULL,stderr=sp.DEVNULL) as job:
        try:
            job.stdin.write(json.dumps(client).encode())
            job.stdin.close()
            time.sleep(.65)
            if job.poll() is not None:
                raise RuntimeError('Client unavailable')
            result = measure(port,health.regional_probe,health.video_addresses,unchanged)
            if job.poll() is not None or not unchanged():
                raise RuntimeError('Client expired')
        finally:
            job.terminate()
            job.wait(timeout=6)
    return dict(result,active=active,repaired=list(repaired))


def tick():
    import ingress_seats as seats
    import warp_priority as priority
    import warp_reserve_health as health
    import warp_reserve as reserve
    if not health.CONFIG.exists():
        return
    raw = health.CONFIG.read_bytes()
    version = hashlib.sha256(raw).hexdigest()
    base = json.loads(raw)
    if not any(b['tag'].startswith('dkbox-warp-profile-') and b['tag'].endswith('-reserve')
               for b in base['routing'].get('balancers',())):
        return
    cfg = names.read(seats.CONFIG)
    # Runtime routes are absent while the service starts or is stopped by
    # the installation watchdog. Never probe a different config in its place.
    if not isinstance(cfg.get('routing', {}).get('rules'), list):
        return
    state = names.read(health.STATE)
    now = time.time()
    if state.get('version')!=version or not 0<=now-state.get('checked_at',0)<300:
        return
    previous = names.read(FILE)
    if now < previous.get('pause',0):
        return
    if previous.get('version')!=version:
        previous={}
    rows = previous.get('groups',{})
    due=[]
    for key,(_,owners) in priority.routing().profiles(base,prepare=True).items():
        for tag in (priority.group(key),reserve.marker(key)):
            if (not owners or not names.mapping(cfg,tag) or not health.video_group_only(base['routing'],tag)
                    or not state['groups'].get(tag,{}).get('applied')):
                continue
            last=rows.get(tag,{}).get('at',0)
            if now-last>=REST:
                due.append((last,key,tag,owners[0]))
    if not due:
        return
    _,key,tag,owner=min(due)
    try:
        row=sample(key,tag,owner,cfg,version)
    except (ValueError,RuntimeError,KeyError,OSError,sp.SubprocessError):
        row=dict(result='unavailable')
    rows[tag]=dict(row,at=time.time())
    FILE.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    names.save(FILE,dict(version=version,groups=rows,pause=time.time()+1800 if row['result']=='rate_limit' else 0))
    print('YouTube client',row['result'])


def signal(group, version, now):
    state = names.read(FILE)
    if state.get('version')!=version or now<state.get('pause',0):
        return {}
    s=state.get('groups',{}).get(group,{})
    return s if 0<=now-s.get('at',0)<MAX_AGE else {}


def refine(row, old, value, target, checks, paths, version, now):
    """The existing eligibility rules and health checks still control admission."""
    import warp_priority as priority
    import warp_health
    import warp_reserve_health as health
    tag=row['tag']
    if (not (row.get('priority') or row.get('video_check')) or not old.get('applied')
            or health.uses_web(row) or health.test_hold(row,version,now)
            or value.get('status') in ('waiting','rate_limit')):
        return value,target
    if ('automatic' in value or not tag.startswith('dkbox-warp-profile-')
            or value.get('status')=='both_unhealthy'):
        return value,target
    report=signal(tag,version,now)
    hold=old.get('client_hold',{})
    held=now<hold.get('until',0)
    if not held and report.get('result') not in ('login_twice','verified_ru'):
        return value,target
    primary=str(row['port'])
    fallback=str(row['fallback_key'])
    prev=str(old.get('selected_port'))
    if prev=='peer':
        prev=fallback
    active=old.get('route')
    if not row.get('priority'):
        active=row['fallback'] if prev==fallback else row.get('extras',{}).get(int(prev) if prev.isdigit() else -1)
        if prev==primary:
            active=tag+'-primary' if row.get('initial') or row.get('closed_start') else None
    if names.selected('regular',tag)!=active:
        return value,target
    current=(report.get('active')==active and report.get('at',0)>=old.get('switched_at',0)
             and report.get('at',0)>hold.get('consumed',0))
    login=current and report.get('result')=='login_twice'
    if login:
        held=False
    def ready(key):
        probe=health.local_sample(checks,key,now)
        return warp_health.fresh_api(probe,now) and priority.playable(probe)
    if (current and report.get('result')=='verified_ru' and report.get('repaired')
            and ready(prev) and not held and target!=active and not str(target).endswith('-closed')):
        # Only suppress a raw-address demotion if the repaired families match.
        probe=health.local_sample(checks,prev,now)
        evidence=priority.evidence(probe,paths.get(prev,{}),now)
        failures=evidence['failures']
        if (probe.get('region')=='RU' and failures and failures<=set(report['repaired'])
                and all(v=='RU' for k,v in evidence['modes'].items() if k not in failures)):
            return dict(old,client_result='repaired'),active
    if not login and not held:
        return value,target
    rejected=prev if login else hold['key']
    if held and target!=hold.get('blocked'):
        return dict(value,client_hold=hold),target
    if row.get('priority'):
        filtered=dict(checks)
        filtered.pop('region:'+rejected,None)
        alt,route=priority.choose(row,{},filtered,now,paths)
        key=str(alt.get('selected_port'))
        if not alt.get('active_node') or str(route).endswith('-closed'):
            return value,target
    else:
        if (prev not in (primary,fallback) or row.get('closed_start') or row.get('initial')
                or row.get('extras') and (not row.get('entry_search') or target in row['extras'].values())):
            return value,target
        key=fallback if rejected==primary else primary
        if not ready(key):
            return value,target
        forced=key==fallback
        route=row['fallback'] if forced else None
        probe=health.local_sample(checks,key,now)
        alt=dict(value,forced=forced,status='reserve' if forced else 'primary',count=0,
                 selected_port=int(key) if key.isdigit() else 'peer',selected_region=probe.get('region'),
                 modes=priority.evidence(probe,paths.get(key,{}),now)['modes'])
    if (not ready(key) or key==rejected or
            priority.evidence(health.local_sample(checks,key,now),paths.get(key,{}),now)['failed']):
        return value,target
    if login:
        # Never act on a cached green result from before the client's challenge.
        if health.local_sample(checks,key,now)['checked_at']<report['first']:
            return value,target
        hold=dict(blocked=active,key=rejected,until=now+900,consumed=report['at'])
    if names.selected('regular',tag)!=active:
        return value,target
    for field in ('youtube','fallback_youtube'):
        if field in value:
            alt[field]=value[field]
    alt.update(client_hold=hold,changed_by='client_login',switched_at=now if login else old.get('switched_at',now))
    return alt,route


if __name__=='__main__':
    tick()
