"""Owner-only managed equivalents of the WARP traffic experiments.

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


TRANSPORTS={'raw':'RAW Vision','xhttp':'XHTTP TLS','xhttp-reality':'XHTTP REALITY',
            'mlkem':'XHTTP ML-KEM','grpc':'gRPC TLS','ws':'WS TLS'}
NUMBERS=(1,2,3,4,5,6,7)
# Wire IDs and -t8 names are stable across upgrades and pending transactions.
WIRE_IDS=(1,2,3,4,5,6,8)
REGION='youtube-region-ru'
DEFAULT=('xhttp','xhttp')


def pair_title(pair):
    left,right=pair
    return TRANSPORTS[left]+(' → '+TRANSPORTS[right] if left!=right else '')


def build(entry,exit,entry_source,exit_source,ipv6=None,entry_flag='',exit_flag='', *, link='ipv4-only', pair=DEFAULT, regional=False, families=('ipv4-only','ipv4-only')):
    from connection_policy import identifier
    for value in (entry,exit,entry_source,exit_source):identifier(value)
    if len(families)!=2 or any(f not in ('ipv4-only','ipv6-only','auto') for f in families):
        raise ValueError('Недопустимый выход WARP')
    if link not in ('ipv4-only','ipv6-only','auto'):raise ValueError('Недопустимый канал WARP')
    if entry==exit:raise ValueError('Нужны разные ноды')
    if ipv6:
        from ipaddress import IPv6Address
        ipv6=str(IPv6Address(ipv6))
    rows=[]
    if len(pair)!=2 or any(t not in TRANSPORTS for t in pair):raise ValueError('Неизвестный транспорт WARP')
    modes=[('youtube','youtube'),('off','youtube'),('youtube','all'),('off','all'),('off','off'),('off','youtube')]
    if regional:modes.append(('youtube','youtube'))
    for index,(left,right) in enumerate(modes):
        number=NUMBERS[index]
        wire=WIRE_IDS[index]
        interhop=number in (4,5,6)
        mode=REGION if number==7 else MODES[index]
        desc='YouTube · регион RU, выход → резерв на входе' if number==7 else DESCRIPTIONS[index]
        hop={'node':exit,'source':exit_source,'family':'v6' if ipv6 and not interhop else 'v4','ipv6':ipv6 if not interhop else None}
        if interhop:hop['via_warp']=link
        name=f'warp-{entry}-{exit}-t{index+1}'
        if pair!=DEFAULT or number==7:
            import hashlib
            key='|'.join((entry,exit,*pair))
            name='warp-'+hashlib.sha256(key.encode()).hexdigest()[:20]+f'-t{wire}'
        if len(name)>41:
            import hashlib
            name='warp-'+hashlib.sha256(name.encode()).hexdigest()[:26]+f'-t{index+1}'
        rows.append({'spec':{'name':name,'entry':entry,'source':entry_source,'hops':[hop],
                            'warp':{entry:{'traffic':left,'family':families[0] if left!='off' else 'ipv4-only'},exit:{'traffic':right,'family':families[1] if right!='off' else 'ipv4-only'}}},
                     'metadata':{'mode':mode,'entry':entry,'exit':exit,'number':number,
                                 'label':f'🧪 WARP {entry_flag} {entry.upper()}→{exit_flag} {exit.upper()} · '+('СХЕМА 7' if number==7 else f'ТЕСТ {number}')+' · '+pair_title(pair)+' · '+desc},
                     'cross_reserve':index in (0,2,6),'local_reserve':index in (0,1,5,6),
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
    if not isinstance(t,dict) or set(t)-{'pair','families'}!={'number','country','destination','source','ipv6'} or type(t['number'])!=int or t['number'] not in WIRE_IDS:
        raise ValueError('Некорректный шаблон WARP')
    if 'region' in spec:
        import warp_region
        if t['number']==8 or not warp_region.validate(spec['region']).startswith('youtube-'):
            raise ValueError('Недопустимый регион шаблона')
    pair=t.get('pair',list(DEFAULT))
    if not isinstance(pair,list) or len(pair)!=2 or any(not isinstance(x,str) or x not in TRANSPORTS for x in pair):
        raise ValueError('Некорректная пара транспортов')
    h=spec['hops'][0];entry=spec['entry'];exit=h['node']
    families=t.get('families',['ipv4-only','ipv4-only'])
    if not isinstance(families,list):raise ValueError('Неверные семейства WARP')
    row=build(entry,exit,spec['source'],t['source'],t['ipv6'],flag(t['country'],entry),flag(t['destination'],exit),link=h.get('via_warp','ipv4-only'),pair=tuple(pair),regional=True,families=families)[WIRE_IDS.index(t['number'])]
    if row['spec']!={k:v for k,v in spec.items() if k not in ('warp_template','region')}:
        raise ValueError('Маршрут не соответствует шаблону WARP')
    if 'pair' in t:
        row['metadata']['transport']=pair_title(pair)
    return row['metadata']


def enrollment(entry,exit,left,right,source,target,existing,*,pair=DEFAULT,regional=False):
    from cascade_batch import private
    private_target=private(right['relay']['ipv4'])
    a=left['node'].get('warp',{});b=right['node'].get('warp',{})
    available=set(a.get('slots',[]));remote=set(b.get('slots',[]))
    addresses=right['relay']['ipv6'] if left['relay']['ipv6'] else []
    def select(slots):
        return next((f for f in ('auto','ipv4-only','ipv6-only') if f in slots),None)
    link=select(available) or 'ipv4-only'
    items=[];skips=[]
    if not source or not target:
        return [],[{'entry':entry,'exit':exit,'reason':'Отсутствует выбранный транспорт WARP'}]
    for row in build(entry,exit,source['id'],target['id'],addresses[0] if addresses else None,link=link,pair=pair,regional=regional):
        spec=row['spec'];number=row['metadata']['number']
        old=existing.get(spec['name'])
        if old and old['state']!='removed':
            if old['state']!='committed':raise ValueError('Завершите '+spec['name'])
            continue
        if pair==DEFAULT and [exit,row['metadata']['mode']] in a.get('tests',[]):continue
        reason=None
        native=set(b.get('installed',remote)).intersection({'ipv4-only','ipv6-only'})
        transport=b.get('regional_transport')
        # Scheme 7 can start closed and wait for a verified dynamic listener.
        # This exception never enables inter-hop, generic AUTO or all-traffic rules.
        spare_only=bool(number==7 and regional and b.get('regional_extra_ready')
                        and native=={transport} and transport not in remote)
        extra=b.get('regional_extra_ready') and (spare_only or bool(remote & native))
        if private_target and number in (4,5,6):
            reason='WARP между нодами требует публичного адреса выхода'
        elif number in (1,3,4,5,6,7) and not select(available):reason='нет исправного WARP на входе'
        elif number!=5 and not select(remote) and not spare_only:reason='нет исправного WARP на выходе'
        elif number==7 and regional and 'regional_ready' in b and not remote.intersection(b['regional_ready']) and not extra:
            reason='нет подтверждённого выхода YouTube с доступными комментариями'
        if reason:
            skips.append({'entry':entry,'exit':exit,'number':number,'reason':reason})
            continue
        spec['warp_template']={'number':WIRE_IDS[NUMBERS.index(number)],'country':a.get('country'),'destination':b.get('country'),
                               'source':target['id'],'ipv6':spec['hops'][0]['ipv6']}
        spec['warp_template']['pair']=list(pair)
        if regional:
            # AUTO already handles return to IPv4. For a regional terminal
            # keep independent paths, so the region gate can test each one.
            first=select(available)
            last=select(remote)
            separate={'ipv4-only','ipv6-only'}<=remote
            if number==7:
                preferred=b.get('regional_preferred')
                usable=remote.intersection(b.get('regional_ready',remote))
                if spare_only:
                    usable={transport}
                    row['regional_only']=True
                elif not usable and extra:usable=remote.intersection({'ipv4-only','ipv6-only'})
                last=next((f for f in (preferred,'ipv4-only','ipv6-only') if f in usable and f in ('ipv4-only','ipv6-only')),last)
                if last in ('ipv4-only','ipv6-only'):
                    other='ipv6-only' if last=='ipv4-only' else 'ipv4-only'
                    row['backup_family']=other
                    separate=other in b.get('installed',remote)
                    row['standby_pending']=separate and other not in usable
            elif row['local_reserve'] and separate:
                last='ipv4-only'
            row['local_reserve']=row['local_reserve'] and separate
            for n,f in ((entry,first),(exit,last)):
                if spec['warp'][n]['traffic']!='off':spec['warp'][n]['family']=f
            families=[spec['warp'][n]['family'] for n in (entry,exit)]
            if families!=['ipv4-only','ipv4-only']:spec['warp_template']['families']=families
        default=right['relay'].get('region_default','auto')
        if regional and number!=7 and default!='auto' and spec['warp'][exit]['traffic']!='off':
            from warp_region import validate
            if validate(default).startswith('youtube-') and {'ipv4-only','ipv6-only'}<=set(b.get('installed',remote)) and (b.get('regional_ready',remote) or extra):
                spec['region']=default
            else:row['region_skipped']=True
        row['metadata']=match(spec)
        if row['local_reserve'] and not regional and 'ipv6-only' not in remote:
            row['local_reserve']=False
            row['no_local_reserve']=True
        row.update(transport='WARP · '+pair_title(pair)+' · схема '+str(number),exit_ipv4=right['relay']['ipv4'],state='pending')
        items.append(row)
    return items,skips
