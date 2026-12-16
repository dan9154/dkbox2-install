"""Resumable matching and mixed cascades for newly registered nodes.

Russian entries -> foreign exits; no RU/RU pair. New profiles belong to the
owner only. Personal assignments and existing routing are untouched.
Each item uses the existing leased cascade transaction and actual TCP/UDP
checks before acceptance/publication. Failed items stop and roll back.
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


def plan(inventories, new_nodes, records, *, warp=False):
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
            pairs += [(l,r) for l,r in MIXED if l in ls and r in rs]
            for left_transport,right_transport in pairs:
                transport=left_transport if left_transport==right_transport else left_transport+' → '+right_transport
                for family in FAMILIES:
                    addresses=right['relay']['ipv6']
                    if family in ('v6','auto') and (not addresses or not left['relay']['ipv6']):
                        skipped.append({'entry':entry,'exit':exit,'transport':transport,'family':family,'reason':'Нет подтверждённого IPv6 у входа или выхода'});continue
                    name=cascade_name(entry,exit,left_transport,right_transport,family)
                    spec={'name':name,'entry':entry,'source':ls[left_transport]['id'],
                          'hops':[{'node':exit,'source':rs[right_transport]['id'],'family':family,'ipv6':addresses[0] if family in ('v6','auto') else None}]}
                    if legacy_id(exit,left_transport,right_transport,family) in left['node'].get('warp',{}).get('legacy',[]):continue
                    old=existing.get(name)
                    if old:
                        if old.get('state') not in ('committed','removed'):
                            raise ValueError('Сначала завершите предыдущий каскад '+name)
                        if old['state']=='committed':continue
                    items.append({'spec':spec,'transport':transport,'exit_ipv4':right['relay']['ipv4'],'state':'pending'})
            if warp:
                from warp_test_templates import enrollment
                extra,missing=enrollment(entry,exit,left,right,ls.get('xhttp'),rs.get('xhttp'),existing)
                items.extend(extra);skipped.extend(missing)
    items.sort(key=lambda i:'warp_template' in i['spec'])
    return {'version':3 if warp else 2,'new_nodes':sorted(set(new_nodes)),'items':items,'skipped':skipped,'created':time.time()}


def preview(new_nodes):
    names=chains.inventory()['nodes']
    inventories={n:chains.inventory(n) for n in names}
    for n in names:
        inventories[n]['node']['warp']=chains.entry_call(n,{'action':'warp-inventory'})
    return plan(inventories,new_nodes,chains.records(),warp=True)


def path(token):return BASE/policy.identifier(token)


def save(token, value):tx.atomic(path(token)/'state.json',json.dumps(value,ensure_ascii=False).encode())


def prepare(value):
    token='batch-'+uuid.uuid4().hex
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    path(token).mkdir(mode=0o700)
    save(token,{**value,'state':'prepared'});return token


def publish_profile(operation):
    state=chains.read(operation)
    profile=chains.entry_call(state['nodes'][0],{'action':'profile','operation':operation})['profile']
    if profile.get('managed_route',{}).get('chain',{}).get('operation')!=operation:raise ValueError('Чужой профиль')
    import cluster_users
    if not cluster_users.enabled():
        from node_config import load_node
        if state['nodes'][0]!=load_node(required=True)['node']:
            raise ValueError('Общая подписка требует кластерного адаптера')
        return
    folder=cluster_users.CATALOG;folder.mkdir(parents=True,exist_ok=True,mode=0o700)
    target=folder/(policy.profile_id(state['name'])+'.json')
    if target.exists() and json.loads(target.read_text())!=profile:raise ValueError('Конфликт общего каталога')
    # Pin the actual entry, never substitute the current coordinator IP.
    tx.atomic(target,json.dumps(profile,ensure_ascii=False).encode())


def warp_probe(item):
    result=chains.entry_call(item['spec']['entry'],{'action':'warp-probe','operation':item['operation'],
                            'expected_ipv4':item['exit_ipv4'],'exit_warp':item['exit_warp']})
    if not (result.get('exit_verified') and result.get('tcp') and result.get('udp')
            and result.get('exit_warp') is item['exit_warp'] and result.get('youtube_api',{}).get('ok')
            and [c['http'] for c in result.get('checks',[])]==[200,204,200]):
        raise ValueError('WARP, YouTube или UDP не подтверждены')
    return result


def finish_warp(item):
    import chain_warp
    op=item['operation']
    for key,fn,args,idx in [('cross_reserve',chain_warp.reserve,(),0),('local_reserve',chain_warp.local_reserve,('ipv6-only',),-1)]:
        if not item[key]:continue
        if not chain_warp.status(op)['stages'][idx]['reserve']:
            preview=fn(op,True,*args)
            fn(op,True,*args,expected=preview['expected'])
        if not chain_warp.status(op)['stages'][idx]['reserve']:raise ValueError('Резерв не подтверждён')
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
            for index,item in enumerate(value['items']):
                if item['state']=='committed':continue
                spec=item['spec'];hop=spec['hops'][0]
                progress(f"{index+1}/{len(value['items'])}: {spec['entry'].upper()} → {hop['node'].upper()} · {item.get('transport','')} · {FAMILIES[hop['family']]}")
                # Durable recovery after losing the create reply: reconcile the
                # unique planned name before ever creating another lease.
                if not item.get('operation'):
                    matches=[r for r in chains.records() if r.get('name')==spec['name'] and r.get('intent')=='create' and r['state'] not in ('rolled_back','removed')]
                    if len(matches)>1:raise ValueError('Неоднозначная операция')
                    result=matches[0] if matches else chains.create(spec)
                    item['operation']=result['operation'];save(token,value)
                operation=item['operation'];current=chains.read(operation)
                if current.get('spec')!=spec:raise ValueError('План каскада изменился')
                if 'warp_template' in spec:
                    if current['state']=='awaiting_acceptance':
                        item['probe']=warp_probe(item);save(token,value)
                        current=chains.accept(operation,True)
                    if current['state']!='committed':raise ValueError('Нужен повторный план WARP')
                    finish_warp(item)
                if current['state']=='committed':
                    publish_profile(operation);item['state']='committed';save(token,value);continue
                if current['state']!='awaiting_acceptance':raise ValueError('Нужен новый предпросмотр после отката')
                result=chains.entry_call(spec['entry'],{'action':'probe','operation':operation,'expected_ipv4':item['exit_ipv4']})
                if not all(result.get(k) for k in ('tcp','udp')) or result.get('https')!=200:raise ValueError('Трафик не подтверждён')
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
                if item.get('operation') and item['state']!='committed':
                    current=chains.read(item['operation'])
                    if current['state'] not in ('committed','rolled_back'):
                        try:chains.recover(item['operation'])
                        except Exception:value['recovery_required']=True
            save(token,value);raise


def menu(ui,new_node=None):
    ui.title('🔀 Автоматическое создание каскадов')
    ui.print('Российские входы → зарубежные выходы. Шесть одинаковых транспортов и смешанные XHTTP TLS → REALITY / ML-KEM. IPv4, доступный IPv6 и AUTO IPv6→IPv4. Без RU↔RU и тройных цепочек. До шести схем WARP на направление. Только подписка владельца, личные назначения сохраняются.')
    settings=json.loads(SETTINGS.read_text()) if SETTINGS.exists() else {'enabled':False}
    if new_node and not settings['enabled']:
        if not ui.yes_no('Создавать этот набор при добавлении новых нод? да/нет',True):return
        tx.atomic(SETTINGS,json.dumps({'enabled':True}).encode())
    if new_node is None:
        nodes=chains.inventory()['nodes']
        new_node=ui.select_items('Для какой добавленной ноды создать недостающие каскады?',[{'id':n,'label':ui.console.node_label(n)} for n in nodes])
        if new_node is None:return
    value=preview([new_node])
    groups={}
    for item in value['items']:
        s=item['spec'];h=s['hops'][0];groups.setdefault((s['entry'],h['node']),[]).append(item)
    for (entry,exit),items in groups.items():
        families='/'.join(FAMILIES[f] for f in FAMILIES if f in {i['spec']['hops'][0]['family'] for i in items})
        ui.print(ui.console.node_label(entry)+' → '+ui.console.node_label(exit)+': '+str(len(items))+' подключений · '+families)
    tests=[i for i in value['items'] if 'warp_template' in i['spec']]
    ui.print(f"Всего новых {len(value['items'])}, из них WARP {len(tests)}. Пропущено {len(value['skipped'])}.")
    if value['items']:
        ui.print('На прямых участках IPv4 и IPv6 задают предпочтение. Резерв требует второго подтверждённого адреса и поддержки на входе. У WARP свой режим.')
    for item in tests:
        ui.print(item['metadata']['label'])
        via=item['spec']['hops'][0].get('via_warp')
        if via:ui.print('  Между нодами: '+('AUTO IPv4 → IPv6' if via=='auto' else 'только WARP IPv4, без резерва'))
        if item.get('no_local_reserve'):ui.print('  ⚠ На выходе нет исправного запасного WARP IPv6')
    for s in value['skipped']:
        if 'transport' not in s:ui.print(f"{s['entry']} → {s['exit']} · WARP {s.get('number','')}: {s['reason']}")
    if not value['items']:return
    ui.print('⚠ Xray входной и выходной ноды перезапускается для каждого каскада. Проверю выход, HTTPS, UDP и для WARP — YouTube. При ошибке до приёмки текущий каскад откатится. После приёмки при сбое резерва пакет остановится до повторной проверки.')
    if not ui.yes_no('Создать и проверить показанный набор сейчас? да/нет',False):return
    token=prepare(value);ui.print('Операция: '+token)
    try:
        result=run(token,ui.print)
    except Exception:
        ui.print('Пакет остановлен. Номер для проверки и продолжения: '+token)
        raise
    ui.print('Проверено и опубликовано: '+str(result['count']))


if __name__=='__main__':
    import sys
    if os.geteuid()!=0:raise SystemExit('Нужен административный доступ')
    if len(sys.argv)==3 and sys.argv[1]=='run':print(json.dumps(run(sys.argv[2],lambda s:print(s,flush=True))))
    else:raise SystemExit('Используйте раздел Каскады → Автоматическое создание')
