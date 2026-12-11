#!/usr/bin/env python3
"""Manage installed OxiDNS settings without replacing routing or consumers."""
import argparse
import copy
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
import native_transaction as tx

CONFIG=Path(tx.TARGETS['dns'][0])


def candidate(current,action,params):
    result=copy.deepcopy(current)
    if action=='cache':
        size=params['size'];ttl=params['ttl']
        if type(size)!=int or not 128<=size<=65536 or type(ttl)!=int or not 30<=ttl<=86400:raise ValueError('Cache: 128–65536 entries, TTL 30–86400 seconds')
        plugin=next(p for p in result['plugins'] if p['tag']=='cache')
        plugin['args'].update(size=size,max_positive_ttl=ttl)
    elif action in ('upstream','add-source'):
        tag=params['tag'];address=params['address'];dial=params['dial']
        u=urlsplit(address)
        if u.scheme not in ('https','tls','udp','tcp') or not u.hostname or u.username or u.password or u.fragment or any(ord(c)<33 for c in address):raise ValueError('Invalid upstream URL')
        ipaddress.ip_address(dial)
        if not isinstance(tag,str) or not re.fullmatch('[a-z][a-z0-9_-]{0,40}',tag):raise ValueError('Invalid source tag')
        if action=='add-source':
            from dns_provider_policy import order,rebuild
            if u.scheme!='https':raise ValueError('Primary provider chain requires DoH; edit DoT/plain reserve tags separately')
            names=order(result)[0]
            return rebuild(result,names+[tag],{'tag':tag,'addr':address,'dial_addr':dial,'timeout':'3s'})
        found=False
        from dns_provider_policy import order
        if tag in order(result)[0] and u.scheme!='https':raise ValueError('Keep DoH in the primary chain; edit reserved transport sources separately')
        for plugin in result['plugins']:
            if plugin['type']!='forward':continue
            for upstream in plugin['args'].get('upstreams',[]):
                if upstream.get('tag')==tag:
                    upstream.update(addr=address,dial_addr=dial);found=True
        if not found:raise ValueError('Unknown upstream tag')
    elif action in ('source-order','remove-source'):
        from dns_provider_policy import order,rebuild
        old=order(result)[0]
        names=params['order'] if action=='source-order' else [n for n in old if n!=params['tag']]
        if action=='source-order' and set(names)!=set(old):raise ValueError('Reordering must include every current provider')
        if action=='remove-source' and params['tag'] not in old:raise ValueError('Unknown provider')
        return rebuild(result,names)
    elif action=='negative-cache':
        if type(params['enabled']) is not bool or type(params['ttl']) is not int or not 0<=params['ttl']<=300:raise ValueError('Invalid negative cache settings')
        next(p for p in result['plugins'] if p['tag']=='cache')['args'].update(cache_negative=params['enabled'],max_negative_ttl=params['ttl'])
    elif action=='log-level':
        if params['level'] not in ('error','warn','info','debug'):raise ValueError('Invalid log level')
        result.setdefault('log',{})['level']=params['level']
    elif action in ('ads-filter','ru-selection'):
        if type(params['enabled']) is not bool:raise ValueError('enabled must be boolean')
        plugin=next(p for p in result['plugins'] if p['tag']==('main' if action=='ads-filter' else 'geo_dispatch'))
        rule={'matches':['qname $geo_ads','!qname $geo_allow'],'exec':'reject NXDOMAIN'} if action=='ads-filter' else {'matches':'qname $geo_ru','exec':'$ru_source_path'}
        plugin['args']=[r for r in plugin['args'] if r!=rule]
        if params['enabled']:plugin['args'].insert(0,rule)
    else:raise ValueError('Unknown DNS operation')
    return result


def status(config):
    from urllib.parse import urlsplit
    sources=[]
    for plugin in config['plugins']:
        if plugin['type']=='forward':
            for source in plugin['args'].get('upstreams',[]):
                u=urlsplit(source['addr'])
                sources.append({'group':plugin['tag'],'tag':source.get('tag'),'protocol':u.scheme,'host':u.hostname,'dial':source.get('dial_addr'),'timeout':source.get('timeout')})
    from dns_provider_policy import order
    plugins={p['tag']:p for p in config['plugins']}
    ads={'matches':['qname $geo_ads','!qname $geo_allow'],'exec':'reject NXDOMAIN'}
    ru={'matches':'qname $geo_ru','exec':'$ru_source_path'}
    return {'ads_filter':ads in plugins.get('main',{}).get('args',[]),'ru_selection':ru in plugins.get('geo_dispatch',{}).get('args',[]),'doh_order':order(config)[0],'sources':sources,'cache':next((p['args'] for p in config['plugins'] if p['tag']=='cache'),None),'log':config.get('log'),
            'listeners':[{'tag':p['tag'],'listen':p['args'].get('listen')} for p in config['plugins'] if p['type'] in ('http_server','tcp_server','udp_server')]}


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['status','cache','upstream','add-source','remove-source','source-order','negative-cache','log-level','ads-filter','ru-selection'])
    p.add_argument('--size',type=int);p.add_argument('--ttl',type=int);p.add_argument('--tag');p.add_argument('--address');p.add_argument('--dial');p.add_argument('--order',nargs='+');p.add_argument('--enabled',choices=['yes','no']);p.add_argument('--level');a=p.parse_args()
    raw=CONFIG.read_bytes();c=json.loads(raw)
    if a.action=='status':print(json.dumps(status(c),ensure_ascii=False));return
    params=vars(a).copy();params['enabled']=a.enabled=='yes'
    updated=candidate(c,a.action,params)
    print(json.dumps(tx.apply('dns',updated,tx.digest(raw))))


if __name__=='__main__':main()
