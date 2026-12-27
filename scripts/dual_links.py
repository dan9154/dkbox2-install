"""Derive dual-stack inter-node routes without changing managed relay identities."""
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import tempfile

PREFIX = 'dkbox-pair-'

def endpoint(out):
    servers = out.get('settings', {}).get('vnext', [])
    if out.get('protocol') != 'vless' or len(servers) != 1 or servers[0].get('port') != 443:
        return None
    try:
        addr = ipaddress.ip_address(servers[0]['address'])
    except (ValueError, KeyError):
        return None
    return addr if addr.is_global and not addr.is_multicast else None


def pairs(config):
    """Use only the two addresses of an existing explicit AUTO or leased pair."""
    outs = {o['tag']: o for o in config['outbounds']}
    links = {}
    def add(a,b):
        if not a or not b or a.version == b.version:
            return
        for ip,peer in ((a,b),(b,a)):
            links.setdefault(str(ip),set()).add(str(peer))
    for bal in config.get('routing',{}).get('balancers',[]):
        sel = bal.get('selector',[])
        if len(sel) == 1 and sel[0] in outs and bal.get('fallbackTag') in outs:
            left,right = outs[sel[0]],outs[bal['fallbackTag']]
            if left.get('streamSettings') == right.get('streamSettings'):
                add(endpoint(left),endpoint(right))
    for o in outs.values():
        if o.get('dkboxAlternate'):
            add(endpoint(o),ipaddress.ip_address(o['dkboxAlternate']))
    return {ip:next(iter(peers)) for ip,peers in links.items() if len(peers)==1}


def tune_observer(config):
    """Only stock large installations. Retain every selector used to choose a path."""
    obs = config.get('observatory', {})
    subjects = obs.get('subjectSelector', [])
    if (len(subjects) < 64 or obs.get('probeInterval') != '10s'
            or obs.get('probeUrl', obs.get('probeURL')) != 'https://www.youtube.com/generate_204'):
        return
    groups = config['routing'].get('balancers', [])
    selectors = tuple(s for g in groups for s in g.get('selector', []))
    out = {o['tag']:o for o in config['outbounds']}
    redundant = set()
    for g in groups:
        tag = g.get('fallbackTag')
        if not tag or tag not in subjects or tag.startswith(selectors):
            continue
        if g.get('strategy', {}).get('type') != 'leastPing' or len(g.get('selector', [])) != 1:
            continue
        a, b = out.get(tag, {}), out.get(g['selector'][0], {})
        left, right = endpoint(a), endpoint(b)
        if (left and right and left.version != right.version
                and a.get('streamSettings') == b.get('streamSettings')
                and not any(t != tag and t.startswith(tag) for t in out)):
            redundant.add(tag)
    obs['subjectSelector'] = list(dict.fromkeys(t for t in subjects if t not in redundant))
    obs['probeInterval'] = '15s'


def share_warp_checks(config):
    """Runtime only. Share a probe for identical managed local SOCKS listeners."""
    obs = config.get('observatory', {})
    subjects = obs.get('subjectSelector', [])
    system = config.get('policy', {}).get('system', {})
    if (system.get('statsOutboundDownlink') or system.get('statsOutboundUplink')
            or config.get('burstObservatory') or not obs.get('enableConcurrency')
            or obs.get('probeUrl', obs.get('probeURL')) != 'https://www.youtube.com/generate_204'):
        return
    groups = config['routing'].get('balancers', [])
    outs = {o['tag']: o for o in config['outbounds']}
    if len(outs) != len(config['outbounds']):
        return
    shared = {}
    for group in groups:
        name = group['tag']
        tag = name + '-primary'
        if not (name.startswith('dkbox-warp-profile-') and name.endswith('-reserve')
                and group.get('selector') == [tag] and group.get('strategy') == {'type':'leastPing'}
                and group.get('fallbackTag') in outs and subjects.count(tag) == 1):
            continue
        out = outs.get(tag, {})
        servers = out.get('settings', {}).get('servers', [])
        if not isinstance(servers, list) or len(servers) != 1 or not isinstance(servers[0], dict):
            continue
        port = servers[0].get('port')
        if port not in (19640, 19660, 19492, 19680) or out != {
                'tag':tag, 'protocol':'socks', 'settings':{'servers':[{'address':'127.0.0.1','port':port}]}}:
            continue
        if (any(t != tag and t.startswith(tag) for t in outs)
                or any(tag.startswith(t) for t in subjects if t != tag)
                or any(tag.startswith(t) for g in groups if g is not group for t in g.get('selector', []))):
            continue
        leader = shared.setdefault(port, tag)
        if leader != tag and group['fallbackTag'] != leader:
            group['selector'] = [leader]
            subjects.remove(tag)


def compile_links(source, inventory=None, *, share_probes=True):
    config = copy.deepcopy(source)
    routing = config['routing']
    outs = config['outbounds']
    if any(o['tag'].startswith(PREFIX) for o in outs):
        raise ValueError('Already rendered or reserved tag')
    by_tag = {o['tag']:o for o in source['outbounds']}
    mapping = pairs(config if inventory is None else inventory)
    mapping.update(pairs(config))
    groups = routing.get('balancers',[])
    fixed = {t for g in groups for t in (g.get('fallbackTag'),*g.get('selector',[]))
             if endpoint(by_tag.get(g.get('fallbackTag'),{}))
             and any(endpoint(by_tag.get(s,{})) for s in g.get('selector',[]))}
    counts = {}
    def count(k):counts[k]=counts.get(k,0)+1
    for o in list(outs):
        tag = o['tag']
        alt = o.pop('dkboxAlternate',None)
        ip = endpoint(o)
        if not ip:continue
        if tag in fixed:
            count('auto')
            continue
        dial = o.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy')
        if dial == 'dkbox-interhop-tls-auto' or (dial and any(
                s.get('address')=='127.0.0.1' and s.get('port')==19682
                for s in by_tag.get(dial,{}).get('settings',{}).get('servers',[]))):
            count('warp')
            continue
        if dial and not endpoint(by_tag.get(dial,{})):
            count('other_proxy')
            continue
        peer = alt or mapping.get(str(ip))
        if not peer:
            count('single')
            continue
        other = ipaddress.ip_address(peer)
        if other.version == ip.version or not other.is_global or other.is_multicast:
            raise ValueError('Invalid alternate endpoint')
        if config.get('burstObservatory') or o.get('proxySettings'):
            raise ValueError('Incompatible observer or proxy')
        base = PREFIX + hashlib.sha256(tag.encode()).hexdigest()[:20]
        primary,spare = base+'-main',base+'-spare'
        obs = config.setdefault('observatory',{'probeUrl':'https://www.youtube.com/generate_204',
                                                'enableConcurrency':True,'probeInterval':'10s','subjectSelector':[]})
        if any(t.startswith(s) for t in (primary,spare) for s in obs['subjectSelector']+
               [v for g in groups for v in g.get('selector',[])]):
            raise ValueError('Conflicting outbound selector')
        for label,address in ((primary,str(ip)),(spare,str(other))):
            clone=copy.deepcopy(o)
            clone['tag']=label
            clone['settings']['vnext'][0]['address']=address
            outs.append(clone)
        # Keep references from nested dials, reserve groups and user rules intact.
        o.clear()
        o.update(tag=tag,protocol='loopback',settings={'inboundTag':base+'-return'})
        routing['rules'].insert(0,dict(type='field',inboundTag=[base+'-return'],balancerTag=base))
        routing.setdefault('balancers',[]).append(dict(tag=base,selector=[primary],fallbackTag=spare,
                                                        strategy={'type':'leastPing'}))
        obs['subjectSelector'].append(primary)
        count('prefer'+str(ip.version))
    tune_observer(config)
    if share_probes:
        share_warp_checks(config)
    return config,counts


def unshared_probes(current, routed):
    """Reconstruct only the observer and selectors, then require an exact replay."""
    pre = compile_links(routed, share_probes=False)[0]
    before = copy.deepcopy(current)
    groups = {g['tag']: g for g in pre['routing'].get('balancers', [])}
    if 'observatory' not in pre or 'observatory' not in before:
        raise ValueError('Missing probe inventory')
    before['observatory'] = pre['observatory']
    for group in before['routing'].get('balancers', []):
        name = group['tag']
        if name in groups and name.startswith('dkbox-warp-profile-') and name.endswith('-reserve'):
            group['selector'] = groups[name]['selector']
    replay = copy.deepcopy(before)
    share_warp_checks(replay)
    if before == current or replay != current:
        raise ValueError('Cannot reproduce shared WARP probes')
    return before


def render(src,dst):
    result,counts=compile_links(json.loads(Path(src).read_bytes()))
    with tempfile.NamedTemporaryFile(dir=Path(dst).parent,delete=False) as f:
        try:
            f.write(json.dumps(result,ensure_ascii=False).encode())
            f.flush()
            os.replace(f.name,dst)
        finally:
            Path(f.name).unlink(missing_ok=True)
    return counts


def service(source='%d/server.json'):
    if source not in ('%d/server.json','%t/dkbox-xray-routing/server.json'):
        raise ValueError('Unknown base configuration')
    return f"""RuntimeDirectory=%N-pairs
RuntimeDirectoryMode=0700
LoadCredential=dual_links.py:/opt/dkbox2/scripts/dual_links.py
ExecStartPre=/usr/bin/python3 -I %d/dual_links.py {source} %t/%N-pairs/config.json
ExecStartPre=/usr/local/lib/dkbox-xray/xray run -test -config %t/%N-pairs/config.json
ExecStart=
ExecStart=/usr/local/lib/dkbox-xray/xray run -config %t/%N-pairs/config.json
"""


if __name__=='__main__':
    import sys
    print(render(*sys.argv[1:]))
