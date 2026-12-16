"""Owner-only managed equivalents of the six WARP traffic experiments.

Pure planning: no credentials, deployment, subscription publication or defaults
that change existing profiles. Inter-hop IP family and WARP family are distinct.
"""
MODES=('ru-youtube','de-youtube','both','interhop-warp','interhop-direct','interhop-youtube')
DESCRIPTIONS=('YouTube через WARP входа; резерв на выходе',
              'YouTube через WARP выхода',
              'YouTube через WARP входа; остальное WARP выхода',
              'Между нодами WARP; весь выход WARP',
              'Между нодами WARP; выход БЕЗ WARP',
              'Между нодами WARP; только YouTube через WARP выхода')


def build(entry,exit,entry_source,exit_source,ipv6=None,entry_flag='',exit_flag='', *, link='ipv4-only'):
    from connection_policy import identifier
    for value in (entry,exit,entry_source,exit_source):identifier(value)
    if link not in ('ipv4-only','auto'):raise ValueError('Недопустимый канал WARP')
    if entry==exit:raise ValueError('Нужны разные ноды')
    if ipv6:
        from ipaddress import IPv6Address
        ipv6=str(IPv6Address(ipv6))
    rows=[]
    for index,(left,right) in enumerate((('youtube','youtube'),('off','youtube'),('youtube','all'),('off','all'),('off','off'),('off','youtube'))):
        interhop=index>=3
        hop={'node':exit,'source':exit_source,'family':'v6' if ipv6 and not interhop else 'v4','ipv6':ipv6 if not interhop else None}
        if interhop:hop['via_warp']=link
        name=f'warp-{entry}-{exit}-t{index+1}'
        if len(name)>41:
            import hashlib
            name='warp-'+hashlib.sha256(name.encode()).hexdigest()[:26]+f'-t{index+1}'
        rows.append({'spec':{'name':name,'entry':entry,'source':entry_source,'hops':[hop],
                            'warp':{entry:{'traffic':left,'family':'ipv4-only'},exit:{'traffic':right,'family':'ipv4-only'}}},
                     'metadata':{'mode':MODES[index],'entry':entry,'exit':exit,'number':index+1,
                                 'label':f'🧪 WARP {entry_flag} {entry.upper()}→{exit_flag} {exit.upper()} · ТЕСТ {index+1} · '+DESCRIPTIONS[index]},
                     'cross_reserve':index in (0,2),'local_reserve':index in (0,1,5),
                     'exit_warp':right=='all'})
    return rows


def flag(code,node):
    import re
    code=code or ('ru' if node.startswith('ru') else node)
    if not isinstance(code,str) or not re.fullmatch('[a-zA-Z]{2}',code):return ''
    return ''.join(chr(127397+ord(c)) for c in code.upper())


def match(spec):
    """Regenerate the display metadata instead of accepting arbitrary labels."""
    t=spec['warp_template']
    if not isinstance(t,dict) or set(t)!={'number','country','destination','source','ipv6'} or type(t['number'])!=int or not 1<=t['number']<=6:
        raise ValueError('Некорректный шаблон WARP')
    h=spec['hops'][0];entry=spec['entry'];exit=h['node']
    row=build(entry,exit,spec['source'],t['source'],t['ipv6'],flag(t['country'],entry),flag(t['destination'],exit),link=h.get('via_warp','ipv4-only'))[t['number']-1]
    if row['spec']!={k:v for k,v in spec.items() if k!='warp_template'}:
        raise ValueError('Маршрут не соответствует шаблону WARP')
    return row['metadata']


def enrollment(entry,exit,left,right,source,target,existing):
    a=left['node'].get('warp',{});b=right['node'].get('warp',{})
    available=set(a.get('slots',[]));remote=set(b.get('slots',[]))
    addresses=right['relay']['ipv6'] if left['relay']['ipv6'] else []
    link='auto' if {'auto','ipv4-only','ipv6-only'}<=available else 'ipv4-only'
    items=[];skips=[]
    if not source or not target:
        return [],[{'entry':entry,'exit':exit,'reason':'Для WARP нужен XHTTP TLS с обеих сторон'}]
    for row in build(entry,exit,source['id'],target['id'],addresses[0] if addresses else None,link=link):
        spec=row['spec'];number=row['metadata']['number']
        old=existing.get(spec['name'])
        if old and old['state']!='removed':
            if old['state']!='committed':raise ValueError('Завершите '+spec['name'])
            continue
        if [exit,row['metadata']['mode']] in a.get('tests',[]):continue
        reason=None
        if (number in (1,3,4,5,6) and 'ipv4-only' not in available):reason='нет исправного WARP IPv4 на входе'
        elif number!=5 and 'ipv4-only' not in remote:reason='нет исправного WARP IPv4 на выходе'
        if reason:
            skips.append({'entry':entry,'exit':exit,'number':number,'reason':reason})
            continue
        spec['warp_template']={'number':number,'country':a.get('country'),'destination':b.get('country'),
                               'source':target['id'],'ipv6':spec['hops'][0]['ipv6']}
        row['metadata']=match(spec)
        if row['local_reserve'] and 'ipv6-only' not in remote:
            row['local_reserve']=False
            row['no_local_reserve']=True
        row.update(transport='WARP · ТЕСТ '+str(number),exit_ipv4=right['relay']['ipv4'],state='pending')
        items.append(row)
    return items,skips
