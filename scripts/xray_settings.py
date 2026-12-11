"""Credential-free Xray inventory and bounded operational settings."""
import copy
from urllib.parse import urlsplit


def inventory(config):
    inbounds=[]
    for inbound in config.get('inbounds',[]):
        stream=inbound.get('streamSettings',{})
        inbounds.append({'tag':inbound.get('tag'),'listen':inbound.get('listen','0.0.0.0'),'port':inbound.get('port'),
            'protocol':inbound.get('protocol'),'transport':stream.get('network','tcp'),'security':stream.get('security','none'),
            'clients':len(inbound.get('settings',{}).get('clients',[])),'sniffing':inbound.get('sniffing',{}).get('enabled',False),
            'route_only':inbound.get('sniffing',{}).get('routeOnly',False)})
    outbounds=[]
    for outbound in config.get('outbounds',[]):
        stream=outbound.get('streamSettings',{});settings=outbound.get('settings',{})
        peers=settings.get('vnext',settings.get('servers',[]))
        vision=any(u.get('flow','').startswith('xtls-rprx-vision') for p in settings.get('vnext',[]) for u in p.get('users',[]))
        reason=('Выход не VLESS' if outbound.get('protocol')!='vless' else 'Vision не поддерживает TCP Mux' if vision else 'XHTTP использует собственное мультиплексирование' if stream.get('network') in ('xhttp','splithttp') else '')
        outbounds.append({'tag':outbound.get('tag'),'protocol':outbound.get('protocol'),'transport':stream.get('network','tcp'),
            'security':stream.get('security','none'),'peers':[{'address':p.get('address'),'port':p.get('port')} for p in peers],
            'mux_enabled':outbound.get('mux',{}).get('enabled',False),'mux_concurrency':outbound.get('mux',{}).get('concurrency'),
            'domain_strategy':settings.get('domainStrategy'),'mux_supported':not bool(reason),'mux_reason':reason})
    dns=[]
    for value in config.get('dns',{}).get('servers',[]):
        address=value.get('address','') if isinstance(value,dict) else value
        parsed=urlsplit(address)
        dns.append({'endpoint':parsed.scheme+'://'+(parsed.hostname or '') if parsed.scheme and parsed.hostname else address,
                    'path_hidden':bool(parsed.path and parsed.hostname)})
    return {'inbounds':inbounds,'outbounds':outbounds,'balancers':config.get('routing',{}).get('balancers',[]),
        'routing_rules':len(config.get('routing',{}).get('rules',[])),'log_level':config.get('log',{}).get('loglevel','warning'),'dns':dns}


def candidate(config,action,params):
    result=copy.deepcopy(config)
    if action=='log-level':
        if params['level'] not in ('none','error','warning','info','debug'):raise ValueError('Unknown log level')
        result.setdefault('log',{})['loglevel']=params['level']
    elif action=='sniffing':
        matches=[i for i in result.get('inbounds',[]) if i.get('tag')==params['tag']]
        if len(matches)!=1 or matches[0].get('protocol')!='vless':raise ValueError('Select one existing VLESS inbound')
        if type(params['enabled']) is not bool:raise ValueError('Invalid sniffing toggle')
        sniff=matches[0].setdefault('sniffing',{})
        sniff.update(enabled=params['enabled'],routeOnly=True)
        if params['enabled']:sniff.setdefault('destOverride',['http','tls','quic'])
    elif action=='mux':
        matches=[o for o in result.get('outbounds',[]) if o.get('tag')==params['tag']]
        if len(matches)!=1 or matches[0].get('protocol')!='vless':raise ValueError('Select one existing VLESS relay outbound')
        outbound=matches[0]
        if type(params['enabled']) is not bool or type(params['concurrency']) is not int or not 1<=params['concurrency']<=128:raise ValueError('Invalid mux settings')
        users=[u for peer in outbound.get('settings',{}).get('vnext',[]) for u in peer.get('users',[])]
        if params['enabled'] and any(u.get('flow','').startswith('xtls-rprx-vision') for u in users):raise ValueError('Vision TCP mux is unsupported; keep existing XUDP settings')
        if params['enabled'] and outbound.get('streamSettings',{}).get('network') in ('xhttp','splithttp'):raise ValueError('XHTTP uses its own connection multiplexing')
        outbound.setdefault('mux',{}).update(enabled=params['enabled'],concurrency=params['concurrency'])
    else:raise ValueError('Unsupported Xray setting')
    return result
