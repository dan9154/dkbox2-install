"""Global and per-cascade YouTube exit selection on a Russian entry node."""
import copy
import re

DOMAINS={'geosite:youtube','domain:youtube.com','domain:googlevideo.com','domain:ytimg.com'}
PREFIX='dkbox-youtube-'


def _parts(config):
    rules=config.get('routing',{}).get('rules',[])
    outbounds={o['tag']:o for o in config.get('outbounds',[])}
    def uses_proxy(tag,seen=frozenset()):
        if tag in seen or tag not in outbounds:return False
        outbound=outbounds[tag]
        if outbound.get('protocol') not in ('freedom','blackhole','dns'):return True
        via=outbound.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy') or outbound.get('proxySettings',{}).get('tag')
        return bool(via) and uses_proxy(via,seen|{tag})
    proxies={tag for tag in outbounds if uses_proxy(tag)}
    balancers={b['tag'] for b in config.get('routing',{}).get('balancers',[])}
    selectors={}
    for i,rule in enumerate(rules):
        if str(rule.get('ruleTag','')).startswith(('dkbox-warp-profile-', 'dkbox-warp-cascade-')):continue
        if not (rule.get('user') or rule.get('inboundTag')):continue
        if rule.get('outboundTag') not in proxies and rule.get('balancerTag') not in balancers:continue
        if set(rule)-{'type','ruleTag','user','inboundTag','outboundTag','balancerTag','network'}:continue
        if rule.get('network','tcp,udp')!='tcp,udp':continue
        # Managed profiles can share one physical outbound; their ruleTag is
        # the distinct profile route, whereas old matrix routes own an exit.
        tag=rule.get('ruleTag','')
        key=tag if isinstance(tag,str) and tag.startswith('dkbox-managed-') else rule.get('outboundTag') or rule.get('balancerTag')
        if not isinstance(key,str) or not re.fullmatch('[a-z][a-z0-9-]{0,100}',key) or key in selectors:
            raise ValueError('Duplicate or invalid cascade route ID')
        selectors[key]=(i,rule)
    global_rules=[i for i,r in enumerate(rules) if not str(r.get('ruleTag','')).startswith('dkbox-custom-') and set(r)<={'type','ruleTag','domain','outboundTag'} and r.get('domain') and set(r['domain'])<=DOMAINS and r.get('outboundTag')=='direct']
    if not selectors:raise ValueError('No unambiguous catch-all cascade routes found')
    if len(global_rules)!=1:raise ValueError('Expected exactly one global RU YouTube direct fallback')
    index=global_rules[0];positions=[i for i,_ in selectors.values()]
    if min(positions)<index<max(positions):raise ValueError('Mixed cascade YouTube policy')
    domain=rules[index]['domain'];overrides={};override_positions=[]
    for i,rule in enumerate(rules):
        tag=rule.get('ruleTag','')
        if not isinstance(tag,str) or not tag.startswith(PREFIX):continue
        key=tag[len(PREFIX):]
        if key not in selectors or key in overrides:raise ValueError('Unknown or duplicate YouTube override')
        _,selector=selectors[key]
        matching={k:copy.deepcopy(v) for k,v in selector.items() if k in ('user','inboundTag','network')}
        allowed={'type':'field','ruleTag':tag,'domain':domain,**matching}
        ru={**allowed,'outboundTag':'direct'}
        relay={**allowed,**{k:selector[k] for k in ('outboundTag','balancerTag') if k in selector}}
        if rule==ru:mode='ru'
        elif rule==relay:mode='relay'
        else:raise ValueError('Unexpected YouTube override content')
        if i>=min(index,min(positions)):raise ValueError('YouTube override is shadowed by a global or cascade rule')
        overrides[key]=mode;override_positions.append(i)
    return index,selectors,overrides,override_positions


def layout(config):
    index,selectors,_,_=_parts(config)
    return index,[i for i,_ in selectors.values()]


def _mode(index,selectors):
    return 'ru' if index<min(i for i,_ in selectors.values()) else 'relay'


def _warp_scope(config,index,selectors,positions):
    # Only a complete, higher-priority YouTube split can be proved independent
    # of the ordinary fallback. Never reorder or edit a managed WARP rule.
    first=min([index,*positions,*(i for i,_ in selectors.values())])
    rules=config['routing']['rules']
    locked=set()
    safe=True
    for i,r in enumerate(rules):
        if not str(r.get('ruleTag','')).startswith(('dkbox-warp-profile-','dkbox-warp-cascade-')):
            continue
        def matches(selector):
            return all(not r.get(k) or not selector.get(k) or set(r[k]).intersection(selector[k])
                       for k in ('user','inboundTag'))
        locked.update(k for k,(_,s) in selectors.items() if matches(s))
        if (i>=first or not r.get('user') or not set(rules[index]['domain']).issubset(r.get('domain',[]))
                or set(r.get('network','tcp,udp').split(','))!={'tcp','udp'}
                or set(r)-{'user','type','network','ruleTag','domain','outboundTag','balancerTag'}):
            safe=False
    return locked,safe and len(locked)<len(selectors)


def inventory(config,region,profiles=None):
    if region!='ru':return {'supported':False,'reason':'This setting applies only to a Russian cascade entry'}
    try:index,selectors,overrides,positions=_parts(config)
    except ValueError as error:return {'supported':False,'reason':str(error)}
    locked,safe=_warp_scope(config,index,selectors,positions)
    default=_mode(index,selectors)
    def profile_id(key,rule):
        account=(rule.get('user') or [key])[0].removesuffix('@dkbox')
        guessed=(account if account.startswith('cascade-') else 'cascade-'+account)+'-client'
        return (profiles or {}).get((rule.get('user') or [key])[0],guessed)
    return {'supported':True,'mode':default,'global_locked':not safe,'cascade_route_count':len(selectors),
            'cascades':[{'id':key,'profile_id':profile_id(key,rule),
                         'warp_locked':key in locked,'override':overrides.get(key,'inherit'),
                         'effective':('warp' if key in locked else overrides.get(key,default))}
                        for key,(_,rule) in selectors.items()],
            'direct_profiles':'keep RU YouTube fallback','existing_guards_and_exceptions':'preserved'}


def _strip_overrides(config):
    result=copy.deepcopy(config);rules=result['routing']['rules']
    for i in reversed(_parts(result)[3]):rules.pop(i)
    return result


def _restore_overrides(config,overrides):
    index,selectors,_,_=_parts(config)
    rules=config['routing']['rules'];domain=rules[index]['domain'];insert=min(index,min(i for i,_ in selectors.values()))
    for key,mode in overrides.items():
        _,selector=selectors[key]
        rule={'type':'field','ruleTag':PREFIX+key,'domain':copy.deepcopy(domain)}
        rule.update({k:copy.deepcopy(v) for k,v in selector.items() if k in ('user','inboundTag','network')})
        if mode=='ru':rule['outboundTag']='direct'
        else:rule.update({k:selector[k] for k in ('outboundTag','balancerTag') if k in selector})
        rules.insert(insert,rule);insert+=1
    _parts(config)
    return config


def candidate(config,mode,region):
    if mode not in ('ru','relay') or region!='ru':raise ValueError('Select ru/relay on a Russian entry node')
    index,selectors,overrides,positions=_parts(config)
    if not _warp_scope(config,index,selectors,positions)[1]:
        raise ValueError('Общее правило пересекается с WARP. Выберите отдельный каскад.')
    result=_strip_overrides(config);index,selectors=layout(result);rules=result['routing']['rules']
    current='ru' if index<min(selectors) else 'relay'
    if current!=mode:
        youtube=rules.pop(index);selectors=[i-(i>index) for i in selectors]
        rules.insert(min(selectors) if mode=='ru' else max(selectors)+1,youtube)
    return _restore_overrides(result,overrides)


def candidate_override(config,key,mode,region):
    if mode not in ('inherit','ru','relay') or region!='ru':raise ValueError('Select inherit/ru/relay on a Russian entry node')
    index,selectors,overrides,positions=_parts(config)
    if key not in selectors:raise ValueError('Unknown cascade route')
    if key in _warp_scope(config,index,selectors,positions)[0]:
        raise ValueError('Маршрут этого каскада настраивается в разделе WARP')
    overrides=dict(overrides)
    if mode=='inherit':overrides.pop(key,None)
    else:overrides[key]=mode
    return _restore_overrides(_strip_overrides(config),overrides)
