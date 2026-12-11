"""Independent server-Xray DNS settings; client subscriptions are not changed."""
import copy
import ipaddress
import re

PROVIDERS={
    'cloudflare':('https://1.1.1.1/dns-query','1.1.1.1'),
    'google':('https://8.8.8.8/dns-query','8.8.8.8'),
    'quad9':('https://dns10.quad9.net/dns-query','9.9.9.10'),
    'adguard':('https://dns-unfiltered.adguard.com/dns-query','94.140.14.140'),
    'controld':('https://freedns.controld.com/p0','76.76.2.0'),
    'dnssb':('https://doh.dns.sb/dns-query','185.222.222.222'),
}


def candidate(original,mode,providers,timeout_ms,node=None,key=None):
    if mode not in ('own','public'):raise ValueError('Choose own or public DNS')
    if not isinstance(providers,list) or not 2<=len(providers)<=len(PROVIDERS) or any(not isinstance(p,str) or p not in PROVIDERS for p in providers) or len(set(providers))!=len(providers):raise ValueError('Choose at least two distinct supported DoH providers')
    if type(timeout_ms) is not int or not 500<=timeout_ms<=10000:raise ValueError('Timeout must be 500–10000 ms')
    result=copy.deepcopy(original);dns=result.setdefault('dns',{})
    # Keep domain-specific sources, hosts, tags, query strategies, routing and
    # client credentials; replace only general resolver choices.
    scoped=[s for s in dns.get('servers',[]) if isinstance(s,dict) and s.get('domains')]
    sources=[];hosts=dns.setdefault('hosts',{})
    if mode=='own':
        if not node or not isinstance(key,str) or not re.fullmatch('[a-f0-9]{64}',key):raise ValueError('Installed own resolver with a nodes key is required')
        resolver_host=node.get('dns_host',node['address'])
        if not re.fullmatch('[a-z0-9][a-z0-9.-]*',resolver_host):raise ValueError('Invalid resolver host')
        ipaddress.IPv4Address(node['ipv4']);hosts[resolver_host]=node['ipv4']
        sources.append({'address':'https://'+resolver_host+'/resolve/'+key,'timeoutMs':timeout_ms})
    from urllib.parse import urlsplit
    for name in providers:
        url,ip=PROVIDERS[name];host=urlsplit(url).hostname
        try:ipaddress.ip_address(host)
        except ValueError:hosts[host]=ip
        sources.append({'address':url,'timeoutMs':timeout_ms})
    dns.update(servers=scoped+sources,enableParallelQuery=False,disableFallback=False)
    return result
