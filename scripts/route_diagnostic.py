"""Read the running Xray unit's staged config and correlate existing access events."""
from collections import Counter
import hashlib
import hmac
import secrets
import time
import uuid
import ipaddress
import json
from pathlib import Path
import re
import subprocess

import route_activity
from route_policy import addresses,filters,trace

MAIN='dkbox-xray'
UNITS={MAIN:'Основное ядро','dkbox2-ondemand-t8':'ТЕСТ 8','dkbox2-t8-green':'ТЕСТ 8 · дополнительное ядро DE'}
CONFIGS={'/run/dkbox-xray-pairs/config.json','/run/dkbox-xray-routing/server.json',
         '/etc/dkbox-xray/server.json'}
PAIR=re.compile(r'^\s*\[([A-Za-z0-9._-]{1,140})\s+(?:->|>>|==>)\s+([A-Za-z0-9._-]{1,140})\]')


def validate(params):
    if params=={'op':'list'}:
        return
    if params.get('op')=='egress':
        if (set(params)!={'op','peer','nonce','checks'}
                or not isinstance(params['peer'],str) or not re.fullmatch('[a-z][a-z0-9-]{0,20}',params['peer'])
                or not isinstance(params['nonce'],str) or not re.fullmatch('[a-f0-9]{32}',params['nonce'])
                or not isinstance(params['checks'],list) or not 1<=len(params['checks'])<=256
                or not all(isinstance(v,str) and re.fullmatch('[a-f0-9]{64}',v) for v in params['checks'])):
            raise ValueError('Неверные данные для проверки выхода')
        return
    if params.get('op')=='next':
        if (set(params)!={'op','query','port','network','nonce','match','stamp','peer'}
                or not all(isinstance(v,str) for v in params.values())
                or not re.fullmatch('[a-f0-9]{32}',params['nonce'])
                or not re.fullmatch('[a-f0-9]{64}',params['match'])
                or not re.fullmatch('[0-9]{10}',params['stamp'])
                or not re.fullmatch('[a-z][a-z0-9-]{0,20}',params['peer'])):
            raise ValueError('Неверные данные межсерверного перехода')
        return validate(dict(op='trace',unit=MAIN,profile='',query=params['query'],
                             port=params['port'],network=params['network']))
    if (set(params)!={'op','unit','profile','query','network','port'} or params['op']!='trace'
            or any(not isinstance(v,str) for v in params.values()) or params['unit'] not in UNITS
            or not re.fullmatch('[a-z0-9-]{0,120}',params['profile'])
            or (params['unit']!=MAIN and params['profile'])
            or params['network'] not in ('tcp','udp') or not params['port'].isdigit()
            or len(params['query'])>253 or any(x in params['query'] for x in ('/','full:'))):
        raise ValueError('Укажите одно имя или IP, порт и протокол')
    addresses([params['query']],[])
    filters(params['port'],params['network'])


def process(unit):
    result=subprocess.run(['systemctl','show','-p','MainPID','--value',unit],capture_output=True,timeout=4)
    if result.returncode or not result.stdout.strip().isdigit() or int(result.stdout)<=0:
        raise ValueError('Ядро недоступно. Обновите список.')
    pid=int(result.stdout)
    args=(Path('/proc')/str(pid)/'cmdline').read_bytes().decode().split('\0')
    files=[args[i+1] for i,v in enumerate(args[:-1]) if v in ('-c','-config','--config')]
    allowed=CONFIGS.copy() if unit==MAIN else set()
    allowed.add('/run/credentials/'+unit+'.service/server.json')
    if len(files)!=1 or files[0] not in allowed:
        raise ValueError('Не удалось подтвердить путь конфигурации запущенного ядра')
    return pid,Path(files[0])


def read_config(unit):
    pid,path=process(unit)
    stat=path.stat()
    config=json.loads(path.read_bytes())
    # Never use a management file in place of a missing runtime file.
    if process(unit)!=(pid,path) or stat.st_mtime_ns!=path.stat().st_mtime_ns:
        raise ValueError('Состояние ядра изменилось. Повторите проверку.')
    return config,pid,stat.st_mtime


def observed(text,ts):
    event=route_activity.parse(text,ts)
    if not event:
        return
    tags=PAIR.match(text[route_activity.ACCESS.search(text).end():])
    if tags:
        return (*event,*tags.groups())


def peers():
    # Match exact addresses in the local monitor inventory, never guess from tags.
    try:
        targets=json.loads(Path('/etc/dkbox2/link-monitor.json').read_bytes())['targets']
        result={}
        for row in targets:
            ip=ipaddress.ip_address(row['ip'])
            name,family=row['id'].rsplit('-ipv',1)
            if (not re.fullmatch('[a-z][a-z0-9-]{0,20}',name) or family!=str(ip.version)
                    or ip in result):
                return {}
            result[ip]=name
        return result
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        return {}


def transport_label(out):
    stream=out.get('streamSettings',{})
    network=stream.get('network','raw')
    transport={'raw':'RAW','tcp':'RAW','grpc':'gRPC','xhttp':'XHTTP','splithttp':'XHTTP','ws':'WS'}.get(network,'VLESS')
    security={'tls':' TLS','reality':' REALITY'}.get(stream.get('security'),'')
    return transport+security


def link_label(out,nodes):
    import dual_links
    addr=dual_links.endpoint(out)
    peer=nodes.get(addr)
    if not peer:
        return 'Между нодами'+(' · IPv'+str(addr.version) if addr else '')+' · '+out['tag']
    dial=out.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy','')
    via=' через WARP' if dial.startswith(('dkbox-warp-slot-','dkbox-interhop-tls-')) or dial=='dkbox-warp-local' else ''
    return '→ '+peer.upper()+via+' · '+transport_label(out)+' · IPv'+str(addr.version)+' · '+out['tag']


def proof(identifier,params):
    # Per-query comparison only. No raw UUID, stable identifier or email goes over RPC.
    value='|'.join(params[k] for k in ('nonce','peer','stamp','query','port','network'))
    return hmac.digest(uuid.UUID(identifier).bytes,value.encode(),'sha256').hex()


def follow(out,nodes,params,stamp):
    import dual_links
    peer=nodes.get(dual_links.endpoint(out))
    if not peer or params['unit']!=MAIN or params['op']!='trace':
        return
    users=out['settings']['vnext'][0].get('users',[])
    if len(users)!=1:return
    request=dict(op='next',peer=peer,stamp=str(int(stamp)),nonce=secrets.token_hex(16),
                 query=params['query'],port=params['port'],network=params['network'])
    try:request['match']=proof(users[0]['id'],request)
    except (KeyError,ValueError,TypeError,AttributeError):return
    return request


def relay(config,request):
    local=json.loads(Path('/etc/dkbox2/management.json').read_bytes())['node']
    if request['peer']!=local or not -5<=time.time()-int(request['stamp'])<=900:
        raise ValueError('Обновите данные перехода')
    labels=Counter()
    matches=[]
    for inbound in config['inbounds']:
        for c in inbound.get('settings',{}).get('clients',[]):
            labels[c.get('email')]+=1
            if inbound.get('protocol')!='vless':continue
            try:digest=proof(c['id'],request)
            except (KeyError,ValueError,TypeError,AttributeError):continue
            if hmac.compare_digest(digest,request['match']):
                matches.append((c.get('email'),inbound.get('tag')))
    if len(matches)!=1 or not all(matches[0]) or labels[matches[0][0]]!=1:
        raise ValueError('Нет однозначной метки межсерверного входа')
    return matches[0]


def link_proof(identifier,peer,nonce):
    return hmac.digest(uuid.UUID(identifier).bytes,('egress|'+peer+'|'+nonce).encode(),'sha256').hex()


def channel_info(source,runtime,nodes,peer):
    """Report only the verified configuration, never the active IP of a flow."""
    import dual_links
    from warp_slot_model import BRIDGE_TAG,PORTS
    from warp_link_bridge import PORT
    addr=dual_links.endpoint(source)
    if not addr:return {}
    tag=source['tag']
    stream=source.get('streamSettings',{})
    dial=stream.get('sockopt',{}).get('dialerProxy')
    result={'family':addr.version,'via':'unknown' if dial or source.get('proxySettings') else 'direct'}
    if not runtime:return result
    outs=runtime['outs']
    live=outs.get(tag,{})
    def same_channel(out):
        return (dual_links.endpoint(out)==addr and out.get('streamSettings',{})==stream and
                source.get('settings')==out.get('settings'))
    if live.get('protocol')=='loopback' and result['via']=='direct':
        entry=live.get('settings',{}).get('inboundTag')
        group=runtime['returns'].get(entry)
        bal=runtime['groups'].get(group,{})
        selectors=bal.get('selector',[])
        if not group or not group.startswith(dual_links.PREFIX) or len(selectors)!=1:return result
        main=outs.get(selectors[0],{})
        spare=outs.get(bal.get('fallbackTag'),{})
        other=dual_links.endpoint(spare)
        if (same_channel(main) and other and nodes.get(other)==peer and other.version!=addr.version
                and spare.get('streamSettings',{})==stream
                and spare['settings']['vnext'][0].get('users')==source['settings']['vnext'][0].get('users')):
            result['fallback']=other.version
    elif dial and same_channel(live):
        proxy=outs.get(dial,{})
        servers=proxy.get('settings',{}).get('servers',[])
        if (proxy.get('protocol')=='socks' and len(servers)==1
                and servers[0].get('address')=='127.0.0.1'):
            port=servers[0].get('port')
            if dial==BRIDGE_TAG and port==PORT:result['via']='warp-auto'
            elif port in PORTS.values() and dial.startswith('dkbox-warp-'):
                result['via']='warp'
    return result


def runtime_links():
    try:
        config=read_config(MAIN)[0]
        routing=config['routing']
        return dict(outs={o['tag']:o for o in config['outbounds']},
                    returns={r['inboundTag'][0]:r['balancerTag'] for r in routing['rules']
                             if r.get('balancerTag') and len(r.get('inboundTag',[]))==1},
                    groups={b['tag']:b for b in routing.get('balancers',[])})
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError):
        return None


def links(config,targets):
    import dual_links
    nodes=peers()
    runtime=runtime_links() if nodes else None
    nonce=secrets.token_hex(16)
    items={}
    for out in config['outbounds']:
        if out['tag'] not in targets:continue
        peer=nodes.get(dual_links.endpoint(out))
        if not peer:continue
        users=out['settings']['vnext'][0].get('users',[])
        if len(users)!=1:continue
        try:check=link_proof(users[0]['id'],peer,nonce)
        except (ValueError,TypeError,KeyError,AttributeError):continue
        info=channel_info(out,runtime,nodes,peer)
        info['transport']=transport_label(out)
        items[out['tag']]=dict(peer=peer,check=check,**info)
    from relay_management import peers as registered
    eligible=sorted({peer for ip,peer in nodes.items() if ip.version==4} & set(registered()))
    return dict(nonce=nonce,items=items,regional_peers=eligible)


def exit_kind(config,rule):
    from warp_slot_model import PORTS
    from warp_region_pool import UNITS
    def classify(out):
        if out.get('protocol')=='freedom' and out.get('tag')=='direct':return 'direct'
        servers=out.get('settings',{}).get('servers',[])
        if (out.get('protocol')=='socks' and out['tag'].startswith('dkbox-warp-')
                and len(servers)==1 and servers[0].get('address')=='127.0.0.1'
                and servers[0].get('port') in (*PORTS.values(),*UNITS)):
            return 'warp'
        return 'unknown'
    outs={o['tag']:o for o in config['outbounds']}
    if 'outboundTag' in rule:
        return classify(outs.get(rule['outboundTag'],{}))
    bal=next((b for b in config['routing'].get('balancers',[]) if b['tag']==rule.get('balancerTag')),None)
    if not bal or not bal.get('selector'):return 'unknown'
    selected=[o for k,o in outs.items() if any(k.startswith(s) for s in bal['selector'])]
    if not selected:return 'unknown'
    if bal.get('fallbackTag'):selected.append(outs.get(bal['fallbackTag'],{}))
    return 'warp' if all(classify(o)=='warp' for o in selected) else 'unknown'


def youtube_revision():
    # Compare categories without sending a private rule or domain to a peer.
    from route_geo import Contents
    try:items=Contents().entries('geosite:youtube')
    except (OSError,ValueError):return None
    return hashlib.sha256(json.dumps(sorted(items)).encode()).hexdigest()


def regional_exits(config):
    # Match the managed source to the loaded group, including its listeners.
    # A regional node default, a country sample or a tag alone is not a policy.
    import warp_reserve_health as health
    try:
        raw=health.CONFIG.read_bytes()
        source=json.loads(raw)
        rows=health.groups(source)
        health.regional_groups(source,rows)
        def owned(cfg,key):
            groups=[g for g in cfg['routing'].get('balancers',[]) if g['tag']==key]
            outs={o['tag']:o for o in cfg['outbounds'] if o['tag'].startswith(key+'-')}
            return groups,outs
        result={}
        for row in rows:
            if row.get('region')!='local' or row.get('country','RU')!='RU':continue
            key=row['tag']
            if owned(source,key)!=owned(config,key):continue
            result[key]={'preferred':'RU'}
        if not result:return {}
        try:
            journal=json.loads(health.STATE.read_bytes())
            now=time.time()
            if (journal.get('version')!=hashlib.sha256(raw).hexdigest()
                    or not 0<=now-journal['checked_at']<180):return result
            for key,info in result.items():
                sample=journal['groups'].get(key,{})
                country=sample.get('selected_region')
                if sample.get('applied') and isinstance(country,str) and re.fullmatch('[A-Z]{2}',country):
                    info.update(observed=country,checked_at=int(journal['checked_at']))
        except (OSError,KeyError,ValueError,TypeError,AttributeError):pass
        return result
    except (OSError,ValueError,TypeError,AttributeError,KeyError,IndexError):return {}


def exit_policy(config,email,entry,regional=None):
    from warp_profiles import YOUTUBE
    # Describe the explicit policy on this relay only. Never infer the public
    # exit from an outbound name, an unrelated global default or a live probe.
    yt=other=None
    preferences={}
    def classify(rule,kind):
        exit_mode=exit_kind(config,rule)
        info=(regional or {}).get(rule.get('balancerTag'))
        if info and exit_mode=='warp':preferences[kind]=info
        return exit_mode
    for r in config['routing']['rules']:
        if not r.get('user') or email not in r['user']:continue
        if r.get('inboundTag') and entry not in r['inboundTag']:continue
        if (set(r)-{'user','type','ruleTag','inboundTag','outboundTag','balancerTag','domain','ip','network'}
                or set(r.get('network','tcp,udp').split(','))!={'tcp','udp'}
                or r.get('ip') and set(r['ip'])!={'0.0.0.0/0','::/0'}):
            other='unknown'
            if yt is None:yt='unknown'
            break
        if r.get('domain'):
            if set(r['domain'])==set(YOUTUBE):
                if yt is None:yt=classify(r,'youtube')
            else:
                other='unknown'
                if yt is None:yt='unknown'
                break
        else:
            other=classify(r,'other')
            if yt is None:
                yt=other
                if 'other' in preferences:preferences['youtube']=preferences['other']
            break
    state=dict(youtube=yt or 'unknown',other=other or 'unknown')
    if preferences:state['regions']=preferences
    return state


def egress(config,params):
    peer=params['peer']
    if json.loads(Path('/etc/dkbox2/management.json').read_bytes())['node']!=peer:
        raise ValueError('Проверка отправлена другой ноде')
    checks=set(params['checks'])
    labels=Counter()
    matches={}
    for inbound in config.get('inbounds',[]):
        for c in inbound.get('settings',{}).get('clients',[]):
            labels[c.get('email')]+=1
            if inbound.get('protocol')!='vless':continue
            try:key=link_proof(c['id'],peer,params['nonce'])
            except (KeyError,ValueError,TypeError,AttributeError):continue
            if key in checks:matches.setdefault(key,[]).append((c.get('email'),inbound.get('tag')))
    regional=regional_exits(config) if config['routing'].get('balancers') else {}
    def policy(email,entry):
        state=exit_policy(config,email,entry,regional)
        # Only a verified, unique account can be classified as using
        # shared rules. Absence of a response is never a default route.
        rules=config['routing']['rules']
        if rules and not any(email in (r.get('user') or []) and
                             (not r.get('inboundTag') or entry in r['inboundTag']) for r in rules):
            state['policy']='node'
        return state
    return {key:policy(*rows[0]) for key,rows in matches.items()
            if len(rows)==1 and all(rows[0]) and labels[rows[0][0]]==1}


def destination(config,tag,nodes=None):
    out=next((x for x in config['outbounds'] if x.get('tag')==tag),{})
    if out.get('protocol')=='vless':
        return link_label(out,nodes or {})
    if out.get('protocol')=='socks':
        from warp_slot_model import outbound
        for mode in ('auto','ipv4-only','ipv6-only','node'):
            if out==outbound(mode):
                return 'WARP этой ноды · '+('по настройкам ноды' if mode=='node' else mode.upper())
    if out.get('protocol')=='loopback':
        return 'Повторный выбор маршрута · '+tag
    if out.get('protocol')=='wireguard' and tag=='t8-wire':
        return 'WARP этой ноды'
    if any(b.get('tag')==tag for b in config['routing'].get('balancers',[])):
        return 'Группа выходов · '+tag
    return tag


def scope_rules(config,inventory,emails):
    rows=inventory(config)
    if not emails:
        return rows
    inbound={i.get('tag') for i in config['inbounds'] for c in i.get('settings',{}).get('clients',[])
             if c.get('email') in emails}
    result=[]
    for row,r in zip(rows,config['routing']['rules']):
        if r.get('inboundTag') and inbound and not inbound.intersection(r['inboundTag']):
            continue
        if r.get('user') and not emails.intersection(r['user']):
            continue
        if (not r.get('user') or emails.issubset(r['user'])) and (
                not r.get('inboundTag') or (inbound and inbound.issubset(r['inboundTag']))):
            row['users']=0
            row['conditional']=bool(set(r)-{'type','ruleTag','domain','ip','outboundTag','balancerTag',
                                            'network','port','inboundTag','user'})
        result.append(row)
    return result


def diagnose(config,params,inventory,emails=(),*,since=0,pid=None,entry=None):
    nodes=peers()
    import route_geo
    query=params['query'].lower().rstrip('.')
    try:query=str(ipaddress.ip_address(query))
    except ValueError:pass
    proto=params['network'].upper()+'/'+params['port']
    rows=scope_rules(config,inventory,set(emails))
    data=dict(strategy=config['routing'].get('domainStrategy','AsIs'),rules=[],events=[],
              limited=False,source='',categories=[])
    if any(x.startswith(('geosite:','geoip:')) for row in rows for x in row['domain']+row['ip']):
        try:
            geo=route_geo.lookup(query)
            refs={p for r in rows for p in r['domain']+r['ip']}
            data['categories']=[x['ref'] for x in geo['results'] if x.get('match') and x['ref'] in refs]
            if geo.get('missing'):data['geo_error']=True
        except (ValueError,OSError):
            data['geo_error']=True
    hits=trace(rows,query,params['port'],params['network'],categories=data['categories'])
    data['count']=len(hits)
    for number,target,uncertain in hits[:12]:
        data['rules'].append(dict(number=number,target=destination(config,target,nodes),uncertain=uncertain))
    try:
        events,data['source'],data['limited']=route_activity.sources(
            15,query,config=config,unit=params['unit'],parser=observed,pid=pid)
    except (OSError,ValueError,subprocess.SubprocessError):
        data['source']='Журнал не удалось прочитать'
        return data
    valid={o['tag'] for o in config['outbounds'] if 'tag' in o}
    identities={hashlib.sha256(e.encode()).digest() for e in emails}
    groups=Counter()
    latest={}
    for event in events:
        if not event:continue
        ts,host,transport,identity,inbound,tag=event
        if entry and (entry!=inbound or abs(ts-int(params['stamp']))>5):
            continue
        if (ts<since or host!=query or transport!=proto or tag not in valid
                or (identities and identity not in identities)):
            continue
        groups[tag]+=1
        latest[tag]=max(ts,latest.get(tag,0))
    for tag in sorted(groups,key=latest.get,reverse=True)[:12]:
        event=dict(target=destination(config,tag,nodes),hits=groups[tag],last=latest[tag])
        out=next(o for o in config['outbounds'] if o.get('tag')==tag)
        request=follow(out,nodes,params,latest[tag])
        if request:event['next']=request
        data['events'].append(event)
    return data


def run(params,profiles,inventory):
    validate(params)
    try:
        if params['op']=='list':
            cores={}
            for unit,name in UNITS.items():
                try:process(unit)
                except (ValueError,OSError,subprocess.SubprocessError):continue
                cores[unit]=name
            labels={}
            if MAIN in cores:
                config,_,_=read_config(MAIN)
                labels={k:v[0] for k,v in profiles(config).items()}
            return dict(cores=cores,profiles=labels)
        if params['op']=='egress':
            config,pid,stamp=read_config(MAIN)
            policies=egress(config,params)
            current,path=process(MAIN)
            if current!=pid or path.stat().st_mtime!=stamp:
                raise ValueError('Конфигурация изменилась')
            return dict(policies=policies,youtube_revision=youtube_revision())
        if params['op']=='next':params=dict(params,unit=MAIN,profile='')
        unit=params['unit']
        config,pid,stamp=read_config(unit)
        emails=[]
        entry=None
        if params['op']=='next':
            try:email,entry=relay(config,params)
            except (KeyError,OSError,ValueError,TypeError):
                return {'error':'Не удалось сопоставить вход второй ноды. Обновите проверку на первой ноде.'}
            emails=[email]
        if params['profile']:
            item=profiles(config).get(params['profile'])
            if not item:raise ValueError('Профиль больше не привязан к этому ядру')
            emails=item[1]
        data=diagnose(config,params,inventory,emails,since=int(stamp),pid=pid,entry=entry)
        current,path=process(unit)
        if current!=pid or path.stat().st_mtime!=stamp:
            raise ValueError('Ядро перезапущено. Повторите проверку.')
        data['stamp']=int(stamp)
        return data
    except (OSError,ValueError,subprocess.SubprocessError):
        return {'error':'Не удалось проверить запущенное ядро и привязку профиля. Обновите список.'}
