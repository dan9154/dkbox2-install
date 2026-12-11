#!/usr/bin/env python3
"""Manage explicit custom domain rules; never remove system/cascade rules."""
import argparse
import copy
import json
from pathlib import Path
import re
import native_transaction as tx

PREFIX='dkbox-custom-'


def candidate(current,action,identifier,domains=None,target=None,own_zones=None):
    if not re.fullmatch('[a-z][a-z0-9-]{0,40}',identifier):raise ValueError('Invalid rule ID')
    tag=PREFIX+identifier
    result=copy.deepcopy(current);rules=result['routing']['rules']
    if action=='remove':
        if not any(r.get('ruleTag')==tag for r in rules):raise ValueError('Custom rule not found')
        result['routing']['rules']=[r for r in rules if r.get('ruleTag')!=tag];return result
    if action!='add' or target not in ('direct','block'):raise ValueError('Unsupported rule action')
    if target not in {o['tag'] for o in result['outbounds']}:raise ValueError('Outbound unavailable')
    if any(r.get('ruleTag')==tag for r in rules):raise ValueError('Rule already exists')
    if not isinstance(domains,list) or not 1<=len(domains)<=100:raise ValueError('Specify 1–100 domains')
    values=[]
    for d in domains:
        if not isinstance(d,str):raise ValueError('Invalid domain')
        d=d.lower().rstrip('.')
        if len(d)>253 or '.' not in d or not all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part) for part in d.split('.')):raise ValueError('ASCII/punycode domain required')
        values.append('domain:'+d)
    # Keep private-IP/SMTP/BitTorrent guards and own-zone exceptions ahead of
    # custom domain routing. Do not insert before per-user cascade rules.
    expected={'domain:'+z for z in (own_zones or [])}
    anchors=[i for i,r in enumerate(rules) if r.get('outboundTag')=='direct' and expected and set(r.get('domain',[]))==expected]
    if len(anchors)!=1:raise ValueError('Cannot identify own-domain boundary; manual audit needed')
    index=anchors[0]+1
    rules.insert(index,{'type':'field','ruleTag':tag,'domain':list(dict.fromkeys(values)),'outboundTag':target})
    return result


def inventory(config,search=''):
    result=[]
    for index,r in enumerate(config.get('routing',{}).get('rules',[])):
        # Never disclose client UUIDs, secret paths or outbound credentials.
        item={'index':index,'id':r.get('ruleTag'),'custom':r.get('ruleTag','').startswith(PREFIX),
              'domain':r.get('domain',[]),'ip':r.get('ip',[]),'port':r.get('port'),
              'protocol':r.get('protocol',[]),'destination':r.get('outboundTag',r.get('balancerTag')),
              'users':len(r.get('user',[]))}
        if not search or search.lower() in json.dumps(item,ensure_ascii=False).lower():result.append(item)
    return result


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['list','add','remove'])
    p.add_argument('--search',default='');p.add_argument('--id');p.add_argument('--domains',nargs='+');p.add_argument('--target',choices=['direct','block']);a=p.parse_args()
    raw=Path(tx.TARGETS['xray'][0]).read_bytes();c=json.loads(raw)
    if a.action=='list':print(json.dumps(inventory(c,a.search),ensure_ascii=False));return
    from node_config import load_node
    updated=candidate(c,a.action,a.id,a.domains,a.target,load_node(required=True)['own_zones'])
    print(json.dumps(tx.apply('xray',updated,tx.digest(raw))))


if __name__=='__main__':main()
