"""Prepare paired Xray/Nginx settings in memory. Never edit services or ban IPs.

Only for dedicated loopback listeners fed by an audited Nginx ingress.
Before activation verify the real-IP chain and replace conflicting headers
in *every* location. The marker alone does not authenticate a peer.
"""
import copy
import ipaddress

MARKER = 'X-DKBOX-Edge'


def candidate(config, labels):
    """labels are the subset of reviewed personal entries from ingress_meter.bind."""
    cfg = copy.deepcopy(config)
    if not labels or not all(isinstance(s, str) and s for s in labels):
        raise ValueError('Missing personal labels')
    if 'StatsService' not in cfg['api']['services'] or 'stats' not in cfg:
        raise ValueError('Statistics API unavailable')
    seen = set()
    edges = {}
    for inbound in cfg['inbounds']:
        if inbound.get('protocol') != 'vless':
            continue
        clients = [c for c in inbound['settings']['clients'] if c.get('email') in labels]
        if not clients:
            continue
        for client in clients:
            label = client['email']
            if label in seen or client.get('level', 0) != 0:
                raise ValueError('Ambiguous identity or unsupported level')
            seen.add(label)
        stream = inbound['streamSettings']
        net, port = stream['network'], inbound['port']
        if (net not in ('ws', 'xhttp', 'grpc') or inbound.get('listen') != '127.0.0.1'
                or type(port) is not int or not 1 <= port <= 65535 or port in edges
                or stream.get('security', 'none') != 'none'):
            raise ValueError('Requires a dedicated loopback WS, gRPC or XHTTP listener')
        opts = stream.setdefault('sockopt', {})
        if opts.get('acceptProxyProtocol') or opts.get('trustedXForwardedFor') not in (None, [], [MARKER]):
            raise ValueError('Existing address policy')
        opts['trustedXForwardedFor'] = [MARKER]
        kind = 'proxy' if net == 'ws' else 'grpc'
        edges[port] = (f'{kind}_set_header X-Forwarded-For $remote_addr; '
                       f'{kind}_set_header {MARKER} 1;')
    if seen != set(labels):
        raise ValueError('Incomplete mapping')
    cfg['policy']['levels']['0']['statsUserOnline'] = True
    return cfg, edges


def active_ips(entries, replies):
    """Group live StatsService rows in memory per subscription, never per credential.

    No persistence or blocking. An incomplete reading must not be interpreted
    as zero connections. Only combine matched simultaneous snapshots.
    """
    if not entries or set(entries) != set(replies):
        raise ValueError('Incomplete sample')
    result = {}
    for label, uid in entries.items():
        row = replies[label]
        if row.get('name') != f'user>>>{label}>>>online':
            raise ValueError('Unmatched online counter')
        active = result.setdefault(uid, set())
        ips = row.get('ips', {})
        if not isinstance(ips, dict):
            raise ValueError('Malformed IP list')
        for raw, timestamp in ips.items():
            if not isinstance(raw, str) or '%' in raw or type(timestamp) is not int or timestamp <= 0:
                raise ValueError('Malformed address sample')
            # Xray StatsService may serialize the literal in URL brackets.
            # Accept exactly one IPv6 host, never a port or a zone identifier.
            if raw.startswith('[') and raw.endswith(']'):
                address=ipaddress.IPv6Address(raw[1:-1])
            else:address=ipaddress.ip_address(raw)
            if address.version == 6 and address.ipv4_mapped:
                address = address.ipv4_mapped
            if (not address.is_global or address.is_multicast or address.is_reserved
                    or address.is_unspecified or address.is_loopback):
                raise ValueError('Unreliable client address')
            active.add(address)
    return result

def edge_preview(site, edges):
    """Render a review copy of DKBOX's flat loopback locations. Never activate it.

    Only for an audited DKBOX template. Includes and other virtual hosts still
    need review using the effective Nginx configuration on that node.
    """
    import re
    if not edges:
        raise ValueError('Missing edges')
    for port, header in edges.items():
        if type(port) is not int or not 1<=port<=65535 or site.count(f'127.0.0.1:{port}')!=1:
            raise ValueError('Unverified upstream')
        match=re.search(r'(?m)^([ \t]*)(proxy_pass http|grpc_pass grpc)://127\.0\.0\.1:'+str(port)+r';[ \t]*$',site)
        if not match:
            raise ValueError('Unsupported upstream')
        prefix=site[:match.start()]
        if 'server {' not in prefix or 'location ' not in prefix.rsplit('server {',1)[1]:
            raise ValueError('Unsupported location')
        server=prefix.rsplit('server {',1)[1]
        top=server.split('location ',1)[0]
        listens=re.findall(r'(?m)^\s*listen\s+([^;]+);',top)
        if (not any('proxy_protocol' in x.split() for x in listens)
                or any(not x.startswith('127.0.0.1:') for x in listens)
                or re.findall(r'\bset_real_ip_from\s+([^;]+);',top)!=['127.0.0.1']
                or re.findall(r'\breal_ip_header\s+([^;]+);',top)!=['proxy_protocol']):
            raise ValueError('Unverified PROXY protocol')
        loc=server.rsplit('location ',1)[1]
        start=prefix.rfind('{')+1
        end=site.find('}',match.end())
        if loc.count('{')!=1 or '}' in loc or end<0:
            raise ValueError('Ambiguous location')
        body=site[start:end]
        if re.search(r'[{}#]|\b(include|real_ip_header|set_real_ip_from|real_ip_recursive)\b',body):
            raise ValueError('Unsupported location directives')
        kind=match[2].split('_')[0]
        xff=f'{kind}_set_header X-Forwarded-For $remote_addr;'
        marker=f'{kind}_set_header {MARKER} 1;'
        if header!=xff+' '+marker:
            raise ValueError('Mismatched header policy')
        headers=re.findall(r'(?:proxy|grpc)_set_header\s+(?:X-Forwarded-For|X-DKBOX-Edge)\s+[^;]*;',body,re.I)
        # A plain local TLS listener may share the same location. With no
        # PROXY preamble Nginx suppresses both empty headers, including any
        # values supplied by the request. Never count that path as a client.
        if any('proxy_protocol' not in x.split() for x in listens):
            original=xff
            xff=f'{kind}_set_header X-Forwarded-For $proxy_protocol_addr;'
            marker=f'{kind}_set_header {MARKER} $proxy_protocol_addr;'
            header=xff+' '+marker
            if headers==[original]:
                site=site[:start]+body.replace(original,xff)+site[end:]
                match_start=site.index(match.group(0),start)
                prefix=site[:match_start]
                headers=[xff]
        if sorted(headers)==sorted([xff,marker]):
            continue
        if headers not in ([],[xff]):
            raise ValueError('Conflicting headers')
        extra=marker if headers else header
        site=prefix+match[1]+extra+'\n'+site[len(prefix):]
    return site

class ConcurrentAddresses:
    """Observe simultaneous, complete snapshots. No persistence or firewall writes.

    A snapshot is one simultaneous reading for all expected entry nodes. Each
    supplies its own reviewed label -> account mapping and online responses.
    Never rank by IP value or by volume. Demand an observed full roster before
    an excess arrival, then continuous overlap for the entire grace period.
    """
    def __init__(self, entries, limits, grace=90, max_gap=15, dual=()):
        if (not entries or not limits or any(not row for row in entries.values())
                or {u for row in entries.values() for u in row.values()}!=set(limits)
                or any(type(n) is not int or not 1<=n<=128 for n in limits.values())
                or not 0<max_gap<=grace):
            raise ValueError('Invalid ingress scope')
        self.entries=copy.deepcopy(entries)
        self.limits=dict(limits)
        self.dual=set(dual)
        if self.dual-set(limits):raise ValueError("Unknown dual-stack account")
        self.grace=grace
        self.max_gap=max_gap
        self.reset()

    def reset(self):
        self.scope=None
        self.last=None
        self.full={}
        self.pending={}

    def observe(self,epoch,now,reads):
        # now is the receiver's monotonic clock. Replayed samples do not
        # qualify. Never use a partial or failed round to keep a decision.
        try:
            if (type(epoch) is not int or epoch<=0 or type(now) is not int or now<0
                    or set(reads)!=set(self.entries)):
                raise ValueError('Incomplete round')
            merged={uid:set() for uid in self.limits}
            for node,labels in self.entries.items():
                for uid,addresses in active_ips(labels,reads[node]).items():
                    merged[uid].update(addresses)
        except (ValueError,TypeError,AttributeError,KeyError):
            self.reset()
            raise ValueError('Invalid round') from None
        if self.scope!=epoch or self.last is None or not 0<now-self.last<=self.max_gap:
            self.reset()
        self.scope=epoch
        self.last=now
        excess={}
        for uid,addresses in merged.items():
            # Count address families independently. No inference that one IPv4
            # belongs to a particular IPv6 client. Privacy addresses in one
            # IPv6 /64 share a seat but never a subnet-wide deny rule.
            v4={a for a in addresses if a.version==4}
            v6=addresses-v4
            # Observation-only IPv6 must not reset an independent IPv4 timer.
            denied=self._overlap(uid,v4,self.limits[uid],now)
            if uid in self.dual:
                networks={int(ip)>>64 for ip in v6}
                extra=self._overlap((uid,6),networks,self.limits[uid],now)
                denied.update(ip for ip in v6 if int(ip)>>64 in extra)
            if denied:excess[uid]=denied
        return excess

    def progress(self,uid):
        """Longest still pending overlap per family at the last complete sample."""
        result={}
        if self.last is None:return result
        for family,key in (('ipv4',uid),('ipv6',(uid,6))):
            pending=[self.last-start for start in self.pending.get(key,{}).values()
                     if 0<=self.last-start<self.grace]
            if pending:result[family]=max(pending)
        return result

    def _overlap(self,key,addresses,limit,now):
        previous=self.full.get(key,set())
        if len(addresses)==limit:
            self.full[key]=addresses
            self.pending.pop(key,None)
        elif len(addresses)<limit or not previous or not previous<=addresses:
            self.full.pop(key,None)
            self.pending.pop(key,None)
        else:
            pending=self.pending.get(key,{})
            self.pending[key]={ip:pending.get(ip,now) for ip in addresses-previous}
            return {ip for ip,t in self.pending[key].items() if now-t>=self.grace}
        return set()


def scope(config,plan,profiles):
    """Join profile IDs, audited ingress assignments and local VLESS clients.

    Input profiles contain only the hashed credential IDs from a subscription.
    No unreviewed peers, transit credentials or unrelated subscribers qualify.
    """
    from ingress_meter import bind,clients,digest
    allowed=bind(config,plan)
    wanted={}
    for key,ids in profiles.items():
        for ident in ids:
            if ident in wanted and wanted[ident]!=key:
                raise ValueError('Shared credential')
            wanted[ident]=key
    labels={}
    accounts={}
    found=set()
    for inbound,client in clients(config):
        ident=digest(client['id'])
        if ident not in wanted:continue
        label=client['email']
        uid=wanted[ident]
        if (ident in found or label not in allowed or not inbound
                or accounts.setdefault(uid,allowed[label])!=allowed[label]):
            raise ValueError('Unverified or ambiguous entry')
        found.add(ident)
        labels[label]=(uid,inbound)
    if len(set(accounts.values()))!=len(accounts):
        raise ValueError('Shared account')
    return labels,found


def protected_routing(config,labels,denied,paused=()):
    """Prepend only pair-specific rules. Preserve all prior routing and balancers."""
    import hashlib
    if sum(o.get('tag')=='block' and o['protocol']=='blackhole' for o in config['outbounds'])!=1:
        raise ValueError('No verified block outbound')
    result=copy.deepcopy(config['routing'])
    if any(r.get('ruleTag','').startswith('ip-seat-') for r in result['rules']):
        raise ValueError('Expected immutable base routing')
    rules=[]
    for label,(uid,inbound) in sorted(labels.items()):
        if uid in paused:
            tag=hashlib.sha256(('budget|'+label).encode()).hexdigest()[:24]
            rules.append(dict(type='field',ruleTag='ip-seat-'+tag,inboundTag=[inbound],
                              user=[label],network='tcp,udp',outboundTag='block'))
            continue
        for addr in sorted(denied.get(uid,set()),key=str):
            if (not isinstance(addr,(ipaddress.IPv4Address,ipaddress.IPv6Address))
                    or not addr.is_global or addr.is_multicast or addr.is_reserved
                    or addr.version==6 and (addr.scope_id or addr.ipv4_mapped)):
                raise ValueError('Untrusted source')
            tag=hashlib.sha256((label+'|'+str(addr)).encode()).hexdigest()[:24]
            rules.append(dict(type='field',ruleTag='ip-seat-'+tag,inboundTag=[inbound],
                              user=[label],source=[str(addr)+('/32' if addr.version==4 else '/128')],outboundTag='block'))
    if len(rules)>128:raise ValueError('Unexpected number of excess addresses')
    result['rules']=rules+result['rules']
    return result

def paired_config(original,site):
    """Prepare counters and only the listeners with a verified paired location."""
    cfg=copy.deepcopy(original)
    if cfg.get('api',{}).get('listen')!='127.0.0.1:10095' or 'StatsService' not in cfg['api']['services']:
        raise ValueError('Missing local counters')
    if 'RoutingService' not in cfg['api']['services']:cfg['api']['services'].append('RoutingService')
    cfg.setdefault('stats',{})
    cfg.setdefault('policy',{}).setdefault('levels',{}).setdefault('0',{}).update(
        statsUserOnline=True,statsUserUplink=True,statsUserDownlink=True)
    for inbound in original['inbounds']:
        if (inbound.get('protocol')!='vless' or inbound.get('listen')!='127.0.0.1'
                or inbound.get('streamSettings',{}).get('network') not in ('ws','xhttp','grpc')):
            continue
        label=next((x['email'] for x in inbound['settings']['clients'] if x.get('email')),None)
        if not label:continue
        proposed,headers=candidate(cfg,{label})
        site=edge_preview(site,headers)
        cfg=proposed
    return cfg,site


def render_overlay(cfg,ports):
    """Render the startup overlay in memory, including during preflight."""
    cfg=copy.deepcopy(cfg)
    cfg.setdefault('stats',{})
    cfg.setdefault('policy',{}).setdefault('levels',{}).setdefault('0',{}).update(
        statsUserOnline=True,statsUserUplink=True,statsUserDownlink=True)
    # Match the fresh installer's accounting label on older RAW entries.
    # Do not relabel an existing client or guess between multiple candidates.
    clients=[(i,u) for i in cfg['inbounds'] if i.get('protocol')=='vless'
             for u in i['settings'].get('clients',[])]
    missing=[u for i,u in clients if i.get('tag')=='pilot-raw' and i.get('port')==443 and not u.get('email')]
    if len(missing)==1 and not any((u.get('email') or '').lower()=='owner-raw@dkbox' for _,u in clients):
        missing[0]['email']='owner-raw@dkbox'
    for inbound in cfg['inbounds']:
        if inbound.get('port') not in ports or inbound.get('protocol')!='vless':continue
        label=next((x['email'] for x in inbound['settings']['clients'] if x.get('email')),None)
        if label:cfg,_=candidate(cfg,{label})
    return cfg


def runtime_overlay(path,ports):
    """Enable only already reviewed, paired ports on an ephemeral startup copy."""
    import os,json,tempfile
    cfg=render_overlay(json.loads(path.read_bytes()),ports)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(json.dumps(cfg,separators=(',',':')).encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,path)


if __name__=='__main__':
    from pathlib import Path
    import sys
    runtime_overlay(Path(sys.argv[1]),{int(n) for n in sys.argv[2:]})
