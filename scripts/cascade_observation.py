"""Application-aware observation and explicit dual-stack relay protection.

Pure builders: callers retain ownership of validation, backups and deployment.
No credential, user, DNS, transport or OS-route changes.
"""
import copy
import hashlib
import ipaddress

URL='https://www.youtube.com/generate_204'
KNOWN_URLS={URL,'https://www.google.com/generate_204','https://1.1.1.1/cdn-cgi/trace'}


def observer(config):
    if config.get('burstObservatory'):raise ValueError('Alternative observer requires explicit migration')
    obs=config.setdefault('observatory',{'subjectSelector':[]})
    urls=[obs[k] for k in ('probeUrl','probeURL') if k in obs]
    if any(u not in KNOWN_URLS for u in urls) or len(set(urls))>1:raise ValueError('Unknown or conflicting probe policy')
    if not isinstance(obs.get('subjectSelector'),list):raise ValueError('Invalid observation selectors')
    if obs.get('probeInterval','10s') not in ('2s','10s'):raise ValueError('Custom observation interval requires review')
    obs.pop('probeURL',None)
    obs.update(probeUrl=URL,probeInterval='10s',enableConcurrency=True)
    return obs


def watch(config,*tags,preserve_custom=False):
    current=config.get('observatory',{})
    custom=any(current[k] not in KNOWN_URLS for k in ('probeUrl','probeURL') if k in current)
    obs=current if custom and preserve_custom else observer(config)
    for tag in tags:
        if tag not in obs['subjectSelector']:obs['subjectSelector'].append(tag)
    return obs


def protect(config,tag,ipv4,ipv6):
    """Explicit AUTO wrapper, preserving references to the original relay tag."""
    ipv4=str(ipaddress.IPv4Address(ipv4));ipv6=str(ipaddress.IPv6Address(ipv6))
    c=copy.deepcopy(config);matches=[o for o in c['outbounds'] if o['tag']==tag]
    if len(matches)!=1:raise ValueError('Ambiguous relay')
    original=matches[0];servers=original.get('settings',{}).get('vnext',[])
    if original.get('protocol')!='vless' or len(servers)!=1:raise ValueError('Requires a single VLESS relay')
    if original.get('proxySettings') or original.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy'):raise ValueError('Nested chains require per-hop preparation')
    if servers[0]['address'] not in (ipv4,ipv6):raise ValueError('Peer address differs from approved pair')
    base='dkbox-relay-auto-'+hashlib.sha256(tag.encode()).hexdigest()[:16]
    tags=[base+'-v4',base+'-v6'];obs=c.get('observatory',{});balances=c.get('routing',{}).get('balancers',[])
    selectors=obs.get('subjectSelector',[])+[s for b in balances for s in b.get('selector',[])]
    if any(t.startswith(s) for t in tags for s in selectors) or any(o['tag'] in tags for o in c['outbounds']) or any(b['tag']==base for b in balances):raise ValueError('Relay selector conflict')
    for t,addr in zip(tags,[ipv4,ipv6]):
        clone=copy.deepcopy(original);clone['tag']=t;clone['settings']['vnext'][0]['address']=addr;c['outbounds'].append(clone)
    c['outbounds'][c['outbounds'].index(original)]={'tag':tag,'protocol':'loopback','settings':{'inboundTag':base+'-return'}}
    c['routing']['rules'].insert(0,{'type':'field','inboundTag':[base+'-return'],'balancerTag':base})
    c['routing'].setdefault('balancers',[]).append({'tag':base,'selector':[tags[1]],'fallbackTag':tags[0],'strategy':{'type':'leastPing'}})
    watch(c,*tags)
    return c
