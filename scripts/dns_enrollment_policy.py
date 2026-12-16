"""Additive DNS membership: preserve preferred sources and explicit public policy."""
import copy
import ipaddress
import re
from urllib.parse import urlsplit


def member(value):
    if not isinstance(value,dict) or set(value)!={'id','host','ipv4'}:
        raise ValueError('Нужны имя ноды, домен DNS и IPv4')
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}',value['id']):raise ValueError('Некорректная нода')
    if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,252}',value['host']) or any(not p or p.startswith('-') or p.endswith('-') for p in value['host'].split('.')):raise ValueError('Некорректный домен DNS')
    ipaddress.IPv4Address(value['ipv4'])
    return value


def key(value):
    if not isinstance(value,str) or not re.fullmatch('[a-f0-9]{64}',value):raise ValueError('Некорректный ключ DNS')
    return value


def inventory(old,node):
    member(node);result=copy.deepcopy(old);item={'host':node['host'],'ipv4':node['ipv4']}
    if node['id'] in result and result[node['id']]!=item:raise ValueError('Нода уже имеет другой DNS; нужна отдельная смена адреса')
    if any(v['host']==node['host'] and n!=node['id'] for n,v in result.items()):raise ValueError('Домен DNS принадлежит другой ноде')
    result[node['id']]=item;return result


def append_servers(config,nodes,credential):
    key(credential);result=copy.deepcopy(config);dns=result.setdefault('dns',{})
    servers=dns.setdefault('servers',[]);hosts=dns.setdefault('hosts',{})
    for node in nodes:
        member(node)
        if node['host'] in hosts and hosts[node['host']]!=node['ipv4']:raise ValueError('Конфликт bootstrap-адреса DNS')
        hosts[node['host']]=node['ipv4']
        url='https://'+node['host']+'/resolve/'+credential
        if any(isinstance(s,dict) and not s.get('domains') and s.get('address')==url for s in servers):continue
        # Preserve current own resolver order; add before public fallback.
        at=next((i for i,s in enumerate(servers) if not (isinstance(s,dict) and s.get('domains')) and '/resolve/' not in (s.get('address','') if isinstance(s,dict) else s)),len(servers))
        servers.insert(at,{'address':url,'timeoutMs':2000})
    return result


def overrides(document,node,users=None):
    from client_dns_settings import document as validate
    result=copy.deepcopy(validate(document));member(node)
    for user,policy in result['users'].items():
        if users is not None and user not in users:continue
        if policy['mode']=='public':continue
        existing=next((n for n in policy['nodes'] if n['id']==node['id']),None)
        if existing and existing!=node:raise ValueError('Конфликт личной DNS-политики')
        if not existing:policy['nodes'].append(copy.deepcopy(node))
    return validate(result)


def credentials(keys,active_map,registry,receipts):
    """Only currently authorized VPN credentials, never devices or paused keys."""
    enabled={u['id'] for u in registry.get('users',[]) if u.get('enabled')}
    result=[]
    for user,value in keys.items():
        if user!='owner' and user not in enabled:continue
        key(value)
        names=[n for n,k in active_map.items() if k==value]
        if not names:continue
        if len(names)!=1:raise ValueError('Неоднозначный владелец DNS-ключа')
        receipt=next((r for r in receipts if r['user']==user and r['key']==value and r['state']=='committed'),None)
        result.append({'user':user,'identity':names[0],'key':value,'receipt':receipt})
    return result
