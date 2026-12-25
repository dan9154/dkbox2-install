"""Resumable matching and mixed cascades for newly registered nodes.

Russian entries -> foreign exits; no RU/RU pair. New profiles belong to the
owner only. Personal assignments and existing routing are untouched.
Ordinary pairs share per-node candidates. WARP uses individual transactions.
Both paths require actual TCP/UDP checks before publication.
"""
import json
import hashlib
import os
from pathlib import Path
import time
import uuid
import chain_management as chains
import connection_policy as policy
import native_transaction as tx

BASE=Path('/var/lib/dkbox2/cascade-enrollment')
SETTINGS=Path('/etc/dkbox2/cascade-enrollment.json')
FAMILIES={'v4':'IPv4','v6':'IPv6','auto':'AUTO IPv6→IPv4'}
MIXED=(('xhttp','xhttp-reality'),('xhttp','mlkem'))


def cascade_name(entry,exit,left,right,family):
    transport=left if left==right else left+'-to-'+right
    name='auto-'+entry+'-'+exit+'-'+transport+'-'+family
    # Keep every existing short identifier stable; bound new long names.
    if len(name)>41:name=name[:28].rstrip('-')+'-'+hashlib.sha256(name.encode()).hexdigest()[:12]
    return policy.identifier(name)


def legacy_id(exit,left,right,family):
    if left=='raw':base=exit
    elif left=='xhttp':
        base='mixed-'+exit+'-'+{'xhttp':'tls','xhttp-reality':'reality','mlkem':'mlkem'}[right]
    else:base='matrix-'+exit+'-'+('reality' if left=='xhttp-reality' else left)
    return 'cascade-'+base+'-'+family+'-client'


def signature(source):
    return 'mlkem' if source.get('mlkem') else source['transport']


def pair_matches(pair, mode):
    same=pair[0]==pair[1]
    return {'base':same or pair in MIXED,'same':same,'mixed':not same,'all':True}[mode]


def plan(inventories, new_nodes, records, *, warp=False, extended=True, ordinary='base'):
    if ordinary not in ('base','same','mixed','all'):raise ValueError('Неизвестный набор транспортов')
    if not new_nodes or not set(new_nodes)<=set(inventories):raise ValueError('Новая нода не зарегистрирована')
    existing={r['name']:r for r in records if r.get('intent')=='create' and r.get('state')!='rolled_back'}
    items=[];skipped=[]
    for entry,left in sorted(inventories.items()):
        if left['node'].get('routing_region','ru' if entry=='ru' else 'foreign')!='ru':continue
        for exit,right in sorted(inventories.items()):
            if entry==exit or not {entry,exit}&set(new_nodes):continue
            if right['node'].get('routing_region','ru' if exit=='ru' else 'foreign')=='ru':continue
            ls={};rs={}
            for row in left['node']['sources']:
                key=signature(row)
                if key in ls:raise ValueError('Неоднозначный входной транспорт')
                ls[key]=row
            for row in right['relay']['sources']:
                key=signature(row)
                if key in rs:raise ValueError('Неоднозначный выходной транспорт')
                rs[key]=row
            pairs=[(t,t) for t in sorted(ls.keys()&rs.keys())]
            pairs += [(l,r) for l in sorted(ls) for r in sorted(rs) if l!=r]
            pairs=[p for p in pairs if pair_matches(p,ordinary)]
            for left_transport,right_transport in pairs:
                transport=left_transport if left_transport==right_transport else left_transport+' → '+right_transport
                for family in FAMILIES:
                    addresses=right['relay']['ipv6']
                    if family in ('v6','auto') and (not addresses or not left['relay']['ipv6']):
                        skipped.append({'entry':entry,'exit':exit,'transport':transport,'family':family,'reason':'Нет подтверждённого IPv6 у входа или выхода'});continue
                    name=cascade_name(entry,exit,left_transport,right_transport,family)
                    spec={'name':name,'entry':entry,'source':ls[left_transport]['id'],
                          'hops':[{'node':exit,'source':rs[right_transport]['id'],'family':family,'ipv6':addresses[0] if family in ('v6','auto') else None}]}
                    # Older names encode only the original eight combinations.
                    if (pair_matches((left_transport,right_transport),'base') and
                            legacy_id(exit,left_transport,right_transport,family) in left['node'].get('warp',{}).get('legacy',[])):continue
                    old=existing.get(name)
                    if old:
                        if old.get('state') not in ('committed','removed'):
                            raise ValueError('Сначала завершите предыдущий каскад '+name)
                        if old['state']=='committed':continue
                    items.append({'spec':spec,'pair':[left_transport,right_transport],'transport':transport,'exit_ipv4':right['relay']['ipv4'],'state':'pending'})
            if warp:
                from warp_test_templates import enrollment, TRANSPORTS, DEFAULT
                variants=[(l,r) for l in TRANSPORTS if l in ls for r in TRANSPORTS if r in rs] if extended else [DEFAULT]
                for pair in variants:
                    extra,missing=enrollment(entry,exit,left,right,ls.get(pair[0]),rs.get(pair[1]),existing,
                                             pair=pair,regional=extended)
                    items.extend(extra);skipped.extend(missing)
    items.sort(key=lambda i:'warp_template' in i['spec'])
    return {'version':3 if warp else 2,'new_nodes':sorted(set(new_nodes)),'items':items,'skipped':skipped,'created':time.time()}


def preview(new_nodes, *, ordinary='base'):
    names=chains.inventory()['nodes']
    inventories={n:chains.inventory(n) for n in names}
    for n in names:
        inventories[n]['node']['warp']=chains.entry_call(n,{'action':'warp-inventory'})
    ready=all(row['node']['warp'].get('matrix_version',0)>=3 for row in inventories.values())
    result=plan(inventories,new_nodes,chains.records(),warp=True,extended=ready,ordinary=ordinary)
    if len(new_nodes)==1:
        node=inventories[next(iter(new_nodes))]['node']
        result['warp_pairs']=node['warp'].get('warp_pairs','pick')
        result['cascade_pairs']=node.get('cascade_pairs','base')
        result['cascade_ip']=node.get('cascade_ip','available')
    result['legacy']=not ready
    return result


def path(token):return BASE/policy.identifier(token)


def save(token, value):tx.atomic(path(token)/'state.json',json.dumps(value,ensure_ascii=False).encode())


def prepare(value):
    token='batch-'+uuid.uuid4().hex
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    path(token).mkdir(mode=0o700)
    # Keep pending journals from older versions on their original plan.
    save(token,{**value,'state':'prepared','scheme7_auto':True});return token


def publish_profile(operation):
    state=chains.read(operation)
    profile=chains.entry_call(state['nodes'][0],{'action':'profile','operation':operation})['profile']
    if profile.get('managed_route',{}).get('chain',{}).get('operation')!=operation:raise ValueError('Чужой профиль')
    if 'warp_pending' in profile:raise ValueError('Проверенный профиль WARP ещё не опубликован на входе')
    import cluster_users
    if not cluster_users.enabled():
        from node_config import load_node
        if state['nodes'][0]!=load_node(required=True)['node']:
            raise ValueError('Общая подписка требует кластерного адаптера')
        return
    folder=cluster_users.CATALOG;folder.mkdir(parents=True,exist_ok=True,mode=0o700)
    target=folder/(policy.profile_id(state['name'])+'.json')
    if target.is_symlink():raise ValueError('Ссылка в общем каталоге')
    if target.exists():
        old=json.loads(target.read_bytes())
        if old!=profile and not (profile.get('warp_test') and old==dict(profile,warp_pending=operation)):
            raise ValueError('Конфликт общего каталога')
    # Pin the actual entry, never substitute the current coordinator IP.
    tx.atomic(target,json.dumps(profile,ensure_ascii=False).encode())


def warp_probe(item):
    from cascade_batch import private
    expected=item['exit_ipv4']
    if private(expected):
        lease,=chains.read(item['operation'])['leases']
        def observe():
            node=item['spec']['hops'][0]['node']
            receipt=chains.entry_call(node,dict(action='relay-observation',lease=lease))
            if receipt['internal']!=item['exit_ipv4']:raise ValueError('Адрес выхода изменился')
            return receipt
        before=observe()
        expected=before['address']
    result=chains.entry_call(item['spec']['entry'],{'action':'warp-probe','operation':item['operation'],
                            'expected_ipv4':expected,'exit_warp':item['exit_warp']})
    if private(item['exit_ipv4']):
        after=observe()
        delta=[a-b for a,b in zip(after['counts'],before['counts'])]
        if len(delta)!=2 or min(delta)<=0 or after['address']!=expected:
            raise ValueError('Не подтверждён трафик через выбранную ноду')
        result['relay_bytes']=delta
    if not (result.get('exit_verified') and result.get('tcp') and result.get('udp')
            and result.get('exit_warp') is item['exit_warp'] and result.get('youtube_api',{}).get('ok')
            and [c['http'] for c in result.get('checks',[])]==[200,204,200]):
        raise ValueError('WARP, YouTube или UDP не подтверждены')
    return result


def ensure_video_auto(spec):
    """Provision AUTO only after the new profile's own reserve exists."""
    entry=spec['entry']
    key=policy.profile_id(spec['name'])
    def read():
        data=chains.entry_call(entry,{'action':'name-list'})
        if key not in data['ready']:
            raise ValueError('Не найден отдельный маршрут YouTube для нового каскада')
        return data
    data=read()
    if key in data['modes']:
        return data['modes'][key]  # Even an explicit off must survive a retry.
    chains.entry_call(entry,dict(action='name-set',profile=key,mode='auto',revision=data['revision']))
    if read()['modes'].get(key)!='auto':
        raise ValueError('Входная нода не подтвердила оптимизацию YouTube')
    return 'auto'


def finish_warp(item, *, scheme7_auto=False):
    import chain_warp
    op=item['operation']
    for key,fn,args,idx in [('cross_reserve',chain_warp.reserve,(),0),('local_reserve',chain_warp.local_reserve,(item.get('backup_family','ipv6-only'),),-1)]:
        if not item[key]:continue
        if not chain_warp.status(op)['stages'][idx]['reserve']:
            preview=fn(op,True,*args)
            fn(op,True,*args,expected=preview['expected'])
        if not chain_warp.status(op)['stages'][idx]['reserve']:raise ValueError('Резерв не подтверждён')
    # The historic wire ID 8 corresponds to menu scheme 7.
    if scheme7_auto and item['spec']['warp_template']['number']==8:
        item['video_mode']=ensure_video_auto(item['spec'])
    item['probe_after']=warp_probe(item)


def run(token, progress=print):
    from cluster_fence import access
    import fcntl
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (BASE/'.lock').open('a') as lock, access(coordinator=True):
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        value=json.loads((path(token)/'state.json').read_text())
        value['state']='running';value.pop('error_type',None);value.pop('recovery_required',None);save(token,value)
        try:
            ordinary=[i for i in value['items'] if 'warp_template' not in i['spec']]
            import cascade_batch
            combined=len(ordinary)>1 or any(cascade_batch.private(i['exit_ipv4']) for i in ordinary)
            if (combined and not any(i.get('operation') for i in ordinary)) or value.get('matrix_pending'):
                value['matrix_pending']=True
                save(token,value)
                cascade_batch.run(token,ordinary,progress)
                value.pop('matrix_pending')
                save(token,value)
            for index,item in enumerate(value['items']):
                if item['state']=='committed':
                    if not pending_publication(item):continue
                    item['state']='pending'
                    save(token,value)
                spec=item['spec'];hop=spec['hops'][0]
                progress(f"{index+1}/{len(value['items'])}: {spec['entry'].upper()} → {hop['node'].upper()} · {item.get('transport','')} · {FAMILIES[hop['family']]}")
                # Durable recovery after losing the create reply: reconcile the
                # unique planned name before ever creating another lease.
                if not item.get('operation'):
                    matches=[r for r in chains.records() if r.get('name')==spec['name'] and r.get('intent')=='create' and r['state'] not in ('rolled_back','removed')]
                    if len(matches)>1:raise ValueError('Неоднозначная операция')
                    result=matches[0] if matches else chains.create(spec,**({'defer_warp':True} if 'warp_template' in spec else {}))
                    item['operation']=result['operation'];save(token,value)
                operation=item['operation'];current=chains.read(operation)
                if current.get('spec')!=spec:raise ValueError('План каскада изменился')
                if 'warp_template' in spec:
                    # accept() returns a public receipt without the private deferral flag.
                    deferred=current.get('defer_warp') is True
                    if current['state']=='awaiting_acceptance':
                        item['probe']=warp_probe(item);save(token,value)
                        current=chains.accept(operation,True)
                    if current['state']!='committed':raise ValueError('Нужен повторный план WARP')
                    finish_warp(item,scheme7_auto=value.get('scheme7_auto',False))
                    if deferred:
                        reply=chains.entry_call(spec['entry'],{'action':'warp-publish','operation':operation})
                        if reply.get('ok') is not True:raise ValueError('Публикация WARP не подтверждена')
                if current['state']=='committed':
                    publish_profile(operation);item['state']='committed';save(token,value);continue
                if current['state']!='awaiting_acceptance':raise ValueError('Нужен новый предпросмотр после отката')
                result=chains.entry_call(spec['entry'],{'action':'probe','operation':operation,'expected_ipv4':item['exit_ipv4']})
                if not all(result.get(k) for k in ('tcp','udp')) or result.get('https')!=200:raise ValueError('Трафик не подтверждён')
                if result.get('attempts')==2:progress('После ошибки TLS повторная проверка выхода, HTTPS и UDP прошла успешно.')
                item['probe']=result;save(token,value)
                accepted=chains.accept(operation,True)
                if accepted['state']!='committed':raise ValueError('Каскад не принят')
                publish_profile(operation);item['state']='committed';save(token,value)
            import cluster_menu
            if cluster_menu.CONFIG.exists():
                settings=cluster_menu.settings();cluster_menu.publish(settings)
                result=cluster_menu.sync(settings)
                if not all(ok for _,ok in result):raise ValueError('Не все реплики подтвердили подписки')
            value['state']='committed';save(token,value)
            return {'state':value['state'],'count':len(value['items']),'operation':token}
        except BaseException as error:
            value['state']='needs_review';value['error_type']=type(error).__name__
            for item in value['items']:
                if not value.get('matrix_pending') and item.get('operation') and item['state']!='committed':
                    current=chains.read(item['operation'])
                    if current['state'] not in ('committed','rolled_back'):
                        try:chains.recover(item['operation'])
                        except Exception:value['recovery_required']=True
            save(token,value);raise


def filter_ordinary(ui,value):
    from warp_test_templates import TRANSPORTS
    rows=[r for r in value['items'] if 'warp_template' not in r['spec']]
    if not rows:return True
    pairs={tuple(r['pair']) for r in rows}
    choices=[]
    preset=value.get('cascade_pairs','base')
    for key,label in [('base','Базовый набор'),('same','Только одинаковые'),
                      ('mixed','Только смешанные'),('all','Все сочетания'),('pick','Выбрать пары вручную')]:
        count=sum(pair_matches(pair,key) for pair in pairs) if key!='pick' else len(pairs)
        if count:
            choices.append({'id':key,'label':label+' · пар '+str(count)})
    choices.sort(key=lambda c:c['id']!=preset)
    if choices[0]['id']!=preset:
        # Never silently broaden an exhausted or unavailable preset.
        choices.insert(0,{'id':'off','label':'Пропустить · в выбранном наборе нет новых пар'})
    elif len(rows)<len(value['items']):
        choices.append({'id':'off','label':'Пропустить обычные каскады'})
    mode=ui.select_items('🔌 Обычные каскады · транспорты',choices,
        intro='Слева — устройство → вход. Справа — вход → выход. Базовый набор включает одинаковые пары и XHTTP TLS → XHTTP REALITY или ML-KEM. Показаны только недостающие варианты.')
    if mode is None:return False
    if mode=='off':
        value['items']=[r for r in value['items'] if 'warp_template' in r['spec']]
        return True
    if mode=='pick':
        options=[{'id':l+'__'+r,'label':TRANSPORTS[l]+' → '+TRANSPORTS[r]}
                 for l in TRANSPORTS for r in TRANSPORTS if (l,r) in pairs]
        picked=ui.select_items('Устройство → вход  /  вход → выход',options,True,
                              intro='Отметьте нужные пары. Каждая строка задаёт оба транспорта.')
        if not picked:return False
        pairs={(l,r) for l,r in pairs if l+'__'+r in picked}
    else:
        pairs={p for p in pairs if pair_matches(p,mode)}
    def family(row):return row['spec']['hops'][0]['family']
    rows=[r for r in rows if tuple(r['pair']) in pairs]
    families=[{'id':f,'label':label+' · профилей '+str(sum(family(r)==f for r in rows))}
              for f,label in FAMILIES.items() if any(family(r)==f for r in rows)]
    preset=value.get('cascade_ip','available')
    selected=[c['id'] for c in families if preset in ('available',c['id'])]
    if not families:return False
    if not selected:
        ui.print('Выбранный режим '+FAMILIES[preset]+' недоступен или уже создан. Выберите другой явно или вернитесь назад.')
    if len(families)>1 or not selected:
        selected=ui.select_items('🌐 Между нодами · режимы IP',families,True,selected,
            intro='На каждый отмеченный режим создаётся отдельный профиль. Отсутствующие варианты пропускаются.')
        if not selected:return False
    else:ui.print('Между нодами доступен один новый режим · '+FAMILIES[selected[0]])
    value['items']=[r for r in value['items'] if 'warp_template' in r['spec'] or
                    (tuple(r['pair']) in pairs and family(r) in selected)]
    return True


def filter_warp(ui,value):
    from warp_test_templates import TRANSPORTS, NUMBERS, DESCRIPTIONS
    rows=[r for r in value['items'] if 'warp_template' in r['spec']]
    if not rows:return True
    pairs={tuple(r['spec']['warp_template']['pair']) for r in rows}
    choices=[{'id':'base','label':'Одинаковые + XHTTP TLS → REALITY / ML-KEM'},
             {'id':'pick','label':'Выбрать входные и межсерверные транспорты'},
             {'id':'all','label':f'Все сочетания · профилей WARP {len(rows)}'},
             {'id':'off','label':'Только обычные каскады'}]
    preset=value.get('warp_pairs','pick')
    if preset in ('base','all'):
        choices.sort(key=lambda c:c['id']!=preset)
        choices[0]['label']+=' · выбор при установке'
    ordinary=len(value['items'])-len(rows)
    if not ordinary:choices=[c for c in choices if c['id']!='off']
    mode=ui.select_items('☁ Добавить варианты WARP?',
        choices,intro='Обычных каскадов в наборе · '+str(ordinary)+'. Для WARP выберите транспорты, затем схемы. Состав можно проверить до создания.')
    if not mode:return False
    if mode=='base':pairs={p for p in pairs if p[0]==p[1] or p in MIXED}
    if mode=='pick':
        for i,title in enumerate(('Телефон → входная нода','Между нодами')):
            options=[{'id':k,'label':label} for k,label in TRANSPORTS.items() if any(p[i]==k for p in pairs)]
            picked=ui.select_items(title,options,True)
            if not picked:return False
            pairs={p for p in pairs if p[i] in picked}
    available={r['metadata']['number'] for r in rows if tuple(r['spec']['warp_template']['pair']) in pairs}
    numbers=[]
    if mode!='off':
        if not available:
            ui.print('Нет новых совместимых пар.');return False
        options=[{'id':str(i),'label':str(i)+' · '+(DESCRIPTIONS[i-1] if i!=7 else 'YouTube с предпочтением RU, зарубежный WARP → WARP входа')} for i in NUMBERS if i in available]
        numbers=ui.select_items('Схемы WARP',options,True,[],intro='Отметьте нужные схемы и сохраните выбор. Каждая схема добавится для всех выбранных совместимых пар.')
        if not numbers:return False
    value['items']=[r for r in value['items'] if 'warp_template' not in r['spec'] or
                    (tuple(r['spec']['warp_template']['pair']) in pairs and str(r['metadata']['number']) in numbers)]
    return True


def pick_warp(ui,value):
    from warp_test_templates import TRANSPORTS
    available={}
    for item in value['items']:
        spec=item['spec']
        if 'warp_template' not in spec:continue
        key=(spec['entry'],spec['hops'][0]['node'])
        available.setdefault(key,[]).append(item)
    if not available:
        ui.print('Нет новых совместимых схем WARP. Проверьте уже созданные каскады и доступность WARP.')
        for reason in dict.fromkeys(row['reason'] for row in value.get('skipped',[]) if 'number' in row):
            ui.print('Пропущено · '+reason)
        return False
    paths=sorted(available)
    while True:
        index=ui.select_items('☁ Где создать каскад WARP?',
            [{'id':str(i),'label':' → '.join(ui.console.node_label(n) for n in pair)} for i,pair in enumerate(paths)],
            intro='Российский вход → зарубежный выход. Дальше выберите одну схему и транспорт. Существующие варианты пропущены.')
        if index is None:return False
        pair=paths[int(index)]
        left,right=(n.upper() for n in pair)
        rows=available[pair]
        labels={1:f'YouTube через WARP {left}, резерв {right}',
                2:f'Только YouTube через WARP {right}',
                3:f'YouTube через WARP {left}, остальное через WARP {right}',
                4:f'Между нодами WARP, весь выход через WARP {right}',
                5:f'Между нодами WARP, выход с {right} без WARP',
                6:f'Между нодами WARP, только YouTube через WARP {right}',
                7:f'YouTube через WARP {right} с предпочтением региона RU, резерв {left}'}
        route=left+' → '+right
        while True:
            numbers=sorted({r['metadata']['number'] for r in rows})
            selected=ui.select_items('☁ '+route+' · куда пойдёт трафик?',
                [{'id':str(n),'label':'Схема '+str(n)+' · '+labels[n]} for n in numbers],
                intro='Между нодами WARP только в схемах 4–6. В схемах 1, 2, 6 и 7 остальные сайты выходят с '+right+' без WARP. Исключения сохраняются.')
            if selected is None:break
            variants=[r for r in rows if r['metadata']['number']==int(selected)]
            if value.get('legacy'):
                value['items']=variants
                return True
            pairs=[r['spec']['warp_template']['pair'] for r in variants]
            sources=list(dict.fromkeys(pair[0] for pair in pairs))
            while True:
                source=ui.select_items('🔌 Устройство → '+left,
                    [{'id':k,'label':TRANSPORTS[k]} for k in sources],
                    intro=route+' · схема '+selected+'. Выберите транспорт для приложения. Между серверами можно использовать другой.')
                if source is None:break
                choices=[{'id':str(i),'label':TRANSPORTS[r]} for i,(l,r) in enumerate(pairs) if l==source]
                picks=ui.select_items('🔌 '+route+' · схема '+selected,choices,True,[],
                    intro='Вход · '+TRANSPORTS[source]+'. Отметьте транспорт между серверами и сохраните выбор. Каждый отмеченный вариант создаст отдельный каскад.')
                if picks:
                    value['items']=[variants[int(i)] for i in picks]
                    return True


def pending_publication(item):
    """Older batches could be committed while their exact profile was still hidden."""
    spec=item['spec']
    op=item.get('operation')
    if 'warp_template' not in spec or not op or not item.get('probe_after'):return False
    import cluster_users
    folder=cluster_users.CATALOG if cluster_users.enabled() else Path('/etc/dkbox-xray')
    target=folder/(policy.profile_id(spec['name'])+'.json')
    if target.is_symlink() or not target.is_file():return False
    profile=json.loads(target.read_bytes())
    if not profile.get('warp_test') or profile.get('warp_pending')!=op:return False
    if profile.get('managed_route',{}).get('chain',{}).get('operation')!=op:return False
    actual=chains.read(op)
    return actual['state']=='committed' and actual.get('spec')==spec and actual.get('defer_warp') is True


def interrupted_warp():
    """Only reopen an accepted route that still needs its WARP checks."""
    for journal in sorted(BASE.glob('batch-*/state.json'),reverse=True):
        try:
            data=json.loads(journal.read_bytes())
            if data.get('state') not in ('needs_review','committed') or data.get('recovery_required') or data.get('matrix_pending'):
                continue
            pending=[i for i in data['items'] if i['state']!='committed']
            if data['state']=='committed' and pending:continue
            pending.extend(i for i in data['items'] if i['state']=='committed' and pending_publication(i))
            if not pending or not all('warp_template' in i['spec'] for i in pending):
                continue
            item=pending[0]
            if not item.get('operation'):continue
            actual=chains.read(item['operation'])
            if actual['state']!='committed' or actual.get('spec')!=item['spec']:continue
            yield journal.parent.name,pending
        except (ValueError,TypeError,KeyError,OSError):
            continue


def offer_resume(ui):
    for token,pending in interrupted_warp():
        rows=[]
        for item in pending:
            spec=item['spec']
            rows.append(spec['entry'].upper()+' → '+spec['hops'][0]['node'].upper()+' · '+item['transport'])
        ui.print('⏸ Каскад сохранён. Осталось проверить WARP и завершить публикацию.')
        ui.print('  '+rows[0]+' · проверить резерв, оптимизацию и подписку')
        for label in rows[1:8]:ui.print('  '+label)
        if len(rows)>8:ui.print('  Ещё вариантов · '+str(len(rows)-8))
        if not ui.yes_no('Продолжить этот пакет? Нет — перейти к новому подбору.',False):continue
        if not ui.yes_no('Повторить проверки и завершить пакет ('+str(len(rows))+')? Возможен перезапуск Xray.',False):
            return True
        if not any(t==token and p==pending for t,p in interrupted_warp()):
            ui.print('Состав пакета изменился. Откройте раздел ещё раз.')
            return True
        try:
            result=run(token,ui.print)
        except Exception:
            ui.print('Пакет остановлен. Проверьте доступность нод, YouTube и комментариев через WARP. Номер операции · '+token)
            raise
        ui.print('Проверено и опубликовано · '+str(result['count']))
        return True
    return False


def menu(ui,new_node=None,*,warp_only=False):
    from operator_console import waiting_call
    ui.title('☁ Создание каскада WARP' if warp_only else '🔁 Недостающие каскады для ноды')
    if new_node is None and offer_resume(ui):return
    settings=json.loads(SETTINGS.read_text()) if SETTINGS.exists() else {'enabled':False}
    first_join=bool(new_node and not settings['enabled'])
    if first_join:
        if not ui.yes_no('Подобрать каскады для новой ноды? Сначала покажу варианты. Да/нет',True):return
    if new_node is None:
        nodes=chains.inventory()['nodes']
        if not warp_only:
            new_node=ui.select_items('🔁 Для какой ноды собрать набор?',[{'id':n,'label':ui.console.node_label(n)} for n in nodes],
                intro='Российская нода станет входом, зарубежная — выходом. Добавятся недостающие пары транспортов и доступные варианты IP. Для одного каскада используйте пункт 1.')
            if new_node is None:return
    scope=[new_node] if new_node else nodes
    value=waiting_call(lambda:preview(scope) if warp_only else preview(scope,ordinary='all'),'Проверяю транспорты и WARP на нодах')
    if warp_only and not pick_warp(ui,value):return
    if not warp_only and not filter_ordinary(ui,value):return
    if value.get('legacy'):
        ui.print('Для WARP доступны только XHTTP TLS и схемы 1–6. Расширенный выбор WARP требует обновления всех нод.')
        for item in value['items']:
            if 'warp_template' in item['spec']:item['spec']['warp_template'].pop('pair',None)
    elif not warp_only and not filter_warp(ui,value):return
    groups={}
    for item in value['items']:
        s=item['spec'];h=s['hops'][0];groups.setdefault((s['entry'],h['node']),[]).append(item)
    for (entry,exit),items in groups.items():
        families='/'.join(FAMILIES[f] for f in FAMILIES if f in {i['spec']['hops'][0]['family'] for i in items})
        ui.print(ui.console.node_label(entry)+' → '+ui.console.node_label(exit)+': '+str(len(items))+' подключений · '+families)
    tests=[i for i in value['items'] if 'warp_template' in i['spec']]
    ui.print(f"К созданию · {len(value['items'])}, из них WARP · {len(tests)}.")
    if any(i['spec']['warp_template']['number']==8 for i in tests):
        ui.print('⚡ Схема 7 · оптимизация YouTube · AUTO')
        ui.print('Если по IP есть ошибки, используем имя сайта из TLS для TCP/443. Выходы WARP сохраняются.')
    ordinary=[i for i in value['items'] if 'warp_template' not in i['spec']]
    if ordinary:
        from warp_test_templates import TRANSPORTS
        pairs=list(dict.fromkeys(tuple(i['pair']) for i in ordinary))
        same=sum(l==r for l,r in pairs)
        ui.print(f'Обычные каскады · {len(ordinary)} профилей. Пар с одинаковым транспортом · {same}, смешанных · {len(pairs)-same}.')
        if len(pairs)<=8 or ui.yes_no('Показать все пары транспортов ('+str(len(pairs))+')? Да/нет',False):
            ui.print('Устройство → вход  /  вход → выход')
            for left,right in pairs:
                ui.print('  '+TRANSPORTS[left]+' → '+TRANSPORTS[right])
    if not warp_only and any('transport' in s for s in value['skipped']):
        ui.print('Для части направлений IPv6 и AUTO недоступны. Нужен IPv6 на обеих нодах.')
    if any(row['spec']['hops'][0]['family']!='v4' for row in ordinary):
        ui.print('IPv4 и IPv6 задают предпочтение. Резерв требует второго подтверждённого адреса и поддержки на входе.')
    if len(tests)>12:
        ui.print('Предпросмотр ограничен 12 строками. Количество указано выше для всего набора.')
        if ui.yes_no('Показать все варианты? да/нет',False):limit=len(tests)
        else:limit=12
    else:limit=len(tests)
    for item in tests[:limit]:
        ui.print(item['metadata']['label'])
        via=item['spec']['hops'][0].get('via_warp')
        families={'auto':'AUTO · приоритет IPv4','ipv6-only':'IPv6','ipv4-only':'IPv4'}
        if via:ui.print('  Между нодами · WARP '+families[via])
        for node,choice in item['spec']['warp'].items():
            if choice['traffic']!='off':ui.print('  '+node.upper()+' · '+families[choice['family']])
        if item.get('regional_only'):
            ui.print('  YouTube · основной выход не прошёл проверку. Начнём с проверенного запасного WARP на выходной ноде.')
        if item.get('standby_pending'):ui.print('  Резерв ожидает успешных проверок')
        if item.get('region_skipped'):ui.print('  ⚠ Регион ноды пропущен — нет пары выходов или свежей проверки')
        if item['spec'].get('region'):ui.print('  🌍 YouTube · '+item['spec']['region'][-2:])
        if item.get('no_local_reserve'):ui.print('  ⚠ На выходе нет исправного запасного WARP IPv6')
    for reason in dict.fromkeys(s['reason'] for s in value['skipped'] if 'transport' not in s):
        if not warp_only and (tests or not ordinary):ui.print('Пропущено · '+reason)
    if not value['items']:
        ui.print('В выбранном наборе нет новых каскадов. Существующие сохранены.');return
    if len(ordinary)>1:
        ui.print('Обычные каскады проверяются пакетом. Один перезапуск Xray на ноду. При откате потребуется ещё один.')
        ui.print('До успешной проверки всего пакета новые профили скрыты.')
    if tests or len(ordinary)==1:
        ui.print('Для отдельных каскадов и WARP возможны дополнительные перезапуски Xray.')
    ui.print('⚠ Активные соединения могут прерваться.')
    ui.print('Проверю выход, HTTPS и UDP. При ошибке до приёмки отменю текущий каскад.')
    if tests:ui.print('Для WARP проверю YouTube. При сбое резерва после приёмки пакет остановится до повторной проверки.')
    ui.print('Публикация в подписке владельца. Назначения другим пользователям сохранятся.')
    if not ui.yes_no('Создать каскады ('+str(len(value['items']))+') с перезапуском Xray? да/нет',False):return
    if first_join:tx.atomic(SETTINGS,json.dumps({'enabled':True}).encode())
    token=prepare(value);ui.print('Операция: '+token)
    try:
        result=run(token,ui.print)
    except Exception:
        ui.print('Создание остановлено. Уже принятые каскады сохранены.')
        if any(t==token for t,_ in interrupted_warp()):
            ui.print('Проверьте доступность обеих нод, YouTube и комментариев через WARP.')
            ui.print('Откройте «Каскады → 6» и продолжите проверку WARP. Принятый маршрут сохранён.')
        else:
            ui.print('После отката снова откройте мастер. Он предложит только недостающие варианты.')
        ui.print('Номер операции для диагностики: '+token)
        raise
    ui.print('Проверено и опубликовано: '+str(result['count']))


if __name__=='__main__':
    import sys
    if os.geteuid()!=0:raise SystemExit('Нужен административный доступ')
    if len(sys.argv)==3 and sys.argv[1]=='run':print(json.dumps(run(sys.argv[2],lambda s:print(s,flush=True))))
    else:raise SystemExit('Используйте раздел Каскады → Автоматическое создание')
