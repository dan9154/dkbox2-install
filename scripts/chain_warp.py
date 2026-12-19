"""Primary control of one independently scoped stage of a managed chain."""
import json
import re
import chain_management as chains
import warp_chain_model as policy


def state(operation):
    value=chains.read(operation)
    if value['intent'] not in ('create','adopt') or value['state']!='committed':raise ValueError('Нужен принятый каскад')
    if value['intent']=='create':
        from connection_policy import profile_id
        for path in chains.BASE.glob('*/state.json'):
            other=json.loads(path.read_bytes())
            if other.get('intent')=='adopt' and other['state']=='committed' and other['nodes'][0]==value['nodes'][0] and other['profile']==profile_id(value['name']):
                raise ValueError('Каскад уже переведён под отдельное управление; откройте его актуальную карточку')
    if any(chains.read(p.parent.name).get('chain_operation')==operation and chains.read(p.parent.name)['state']=='removed' for p in chains.BASE.glob('*/state.json')):
        raise ValueError('Каскад удалён')
    return value


def call(value,node,action,params=None):
    nodes=value['nodes']
    if node not in nodes:raise ValueError('Этой ноды нет в выбранном каскаде')
    index=nodes.index(node)
    if index==0:
        if value['intent']=='adopt':action='existing-'+action
        return chains.entry_call(node,{'action':action,'operation':value['operation'],**(params or {})})
    if 'warp' not in value['spec']:raise ValueError('Сначала требуется преобразование вложенной цепочки в серверные ступени')
    return chains.relay_call(node,{'action':action,'operation':value['leases'][index-1],**(params or {})})


def status(operation):
    value=state(operation);rows=[]
    for i,node in enumerate(value['nodes']):
        if i and 'warp' not in value['spec']:
            rows.append({'node':node,'available':False,'reason':'Вложенная цепочка: требуется отдельное преобразование','choice':None});continue
        result=call(value,node,'warp-status')
        hops=value['spec'].get('hops',[])
        rows.append({'node':node,'available':True,'choice':result['choice'],'reserve':result.get('reserve',False),
            'region_observed':result.get('region_observed',{}),
            'region':result.get('region','auto'),'region_default':result.get('region_default'),
            'display':result.get('display',{}),'target_family':hops[i].get('family') if i<len(hops) else None,
            'youtube_path':result.get('youtube_path'),'channel':result.get('channel',{}),
            'next_node':value['nodes'][i+1] if i+1<len(value['nodes']) else None,
            'via_warp':(result.get('link') or hops[i].get('via_warp','off')) if i<len(hops) else 'off'})
    from connection_policy import profile_id
    return {'operation':operation,'name':value['name'],'stages':rows,'intent':value['intent'],
        'profile':value.get('profile') or profile_id(value['name']),
        'scope':'Меняется выбранная ступень этого каскада. Трафик, вышедший в WARP здесь, не идёт на следующую ноду.'}


def sync_label(operation):
    value=state(operation)
    downstream=any(call(value,node,'warp-status')['choice']['traffic']!='off' for node in value['nodes'][1:]) or any(h.get('via_warp','off')!='off' for h in value.get('spec',{}).get('hops',[]))
    return call(value,value['nodes'][0],'warp-label',{'downstream':downstream})


def plan(operation,node,choice):
    value=state(operation)
    require_entry_path(value,node)
    entry=call(value,value['nodes'][0],'warp-status')
    family_only=(value.get('intent')=='create' and node==value['nodes'][0] and entry.get('reserve') and
                 entry.get('choice',{}).get('traffic')==choice.get('traffic')=='youtube' and
                 choice.get('family') in ('auto','ipv4-only','ipv6-only'))
    if not family_only and (entry.get('reserve') or any(call(value,n,'warp-status').get('reserve') for n in value['nodes'][1:])):
        raise ValueError('С активным резервом можно менять режим IP входного WARP для YouTube. Для смены трафика сначала отключите резерв.')
    return call(state(operation),node,'warp-plan',{'choice':policy.choice(choice)})


def require_entry_path(value,node):
    if node not in value['nodes']:raise ValueError('Этой ноды нет в выбранном каскаде')
    if node==value['nodes'][0]:return
    route=call(value,value['nodes'][0],'warp-status').get('youtube_path')
    if not route or route.get('repair_required'):
        raise ValueError('Сначала проверьте маршрут YouTube на входе: в карточке каскада выберите «Передавать YouTube далее по каскаду». Настройки выхода не изменены.')


def youtube(operation,expected=None):
    value=state(operation);node=value['nodes'][0]
    with chains.relays.locked():
        if chains.pending() or chains.relays.pending():raise ValueError('Завершите предыдущую операцию')
        preview=call(value,node,'youtube-plan')
        if expected is None:return preview
        if expected!=preview['expected']:raise ValueError('Повторите предпросмотр маршрута')
        return call(value,node,'youtube-set',{'expected':expected})


def apply(operation,node,choice,expected):
    if not isinstance(expected,str) or not re.fullmatch('[a-f0-9]{64}',expected):raise ValueError('Повторите предпросмотр ступени')
    with chains.relays.locked():
        if chains.pending() or chains.relays.pending():raise ValueError('Сначала завершите предыдущую операцию каскада')
        plan(operation,node,choice)
        result=call(state(operation),node,'warp-set',{'choice':policy.choice(choice),'expected':expected})
        result['label']=sync_label(operation)
        return result


def reserve(operation,enabled,expected=None,node=None):
    if type(enabled) is not bool:raise ValueError('Выберите состояние резерва')
    value=state(operation)
    if 'warp' not in value['spec']:raise ValueError('Вложенная цепочка требует преобразования в серверные ступени')
    node=node or value['nodes'][0]
    if node not in value['nodes'][:-1]:raise ValueError('Выберите ступень перед последней')
    next_node=value['nodes'][value['nodes'].index(node)+1]
    with chains.relays.locked():
        if chains.pending() or chains.relays.pending():raise ValueError('Сначала завершите предыдущую операцию')
        if enabled:
            require_entry_path(value,next_node)
            first=call(value,node,'warp-status')['choice']
            last=call(value,next_node,'warp-status')['choice']
            if first['traffic']!='youtube' or last['traffic'] not in ('youtube','all'):raise ValueError('Настройте YouTube через WARP на входе и WARP YouTube/весь трафик на выходе')
            call(value,node,'warp-check');call(value,next_node,'warp-check')
        request={'enabled':enabled}
        p=call(value,node,'reserve-plan',request)
        if expected is None:return p
        if p['expected']!=expected:raise ValueError('Повторите предпросмотр резерва')
        return call(value,node,'reserve-set',{**request,'expected':expected})

def link(operation,family,expected=None):
    if family not in ('ipv4-only','auto'):raise ValueError('Выберите режим межнодового WARP')
    import cluster_users
    from connection_policy import profile_id
    with chains.relays.locked():
        if chains.pending() or chains.relays.pending():raise ValueError('Завершите предыдущую операцию')
        value=state(operation);node=value['nodes'][0]
        if value['intent']!='create' or len(value['nodes'])!=2:raise ValueError('Нужен управляемый каскад')
        path=cluster_users.CATALOG/(profile_id(value['name'])+'.json')
        raw=path.read_bytes() if cluster_users.enabled() else None
        if raw is not None:
            current=call(value,node,'profile')['profile']
            if current!=json.loads(raw):raise ValueError('Сначала синхронизируйте каталог каскадов')
        params={'family':family}
        if expected is None:return call(value,node,'link-plan',params)
        if not isinstance(expected,str) or not re.fullmatch('[a-f0-9]{64}',expected):raise ValueError('Повторите предпросмотр')
        receipt=call(value,node,'link-set',{**params,'expected':expected})
        if raw is not None:
            updated=call(value,node,'profile')['profile']
            if path.read_bytes()!=raw or updated['managed_route']['chain']['operation']!=operation:
                raise ValueError('Канал применён, каталог изменился. Проверьте синхронизацию')
            chains.tx.atomic(path,json.dumps(updated,ensure_ascii=False).encode())
        return receipt


def inspect_route(operation,probe=False):
    import connection_codec
    value=state(operation)
    if value['intent']!='create':raise ValueError('Нужен профиль управляемого каскада')
    profile=call(value,value['nodes'][0],'profile')['profile']
    if profile['managed_route']['chain']['operation']!=operation:raise ValueError('Профиль заменён')
    cfg=connection_codec.full_config(profile)
    if probe:
        from warp_chain_probe import probe_config
        result=probe_config(cfg,None,None,diagnostic=True)
        if profile['managed_route']['chain'].get('mode')=='server-forward':
            try:result['hop']=call(value,value['nodes'][0],'link-timing')
            except (OSError,ValueError,RuntimeError,TimeoutError):pass
        return result
    # Only public policy selectors. Never expose usernames or UUIDs.
    allowed={'proxy':'VPN','block':'Блокировка','direct':'Напрямую','dns-out':'DNS'}
    rules=[]
    for rule in cfg.get('routing',{}).get('rules',[]):
        action=allowed.get(rule.get('outboundTag'))
        if not action:continue
        for key in ('domain','ip','port','inboundTag'):
            values=rule.get(key,[])
            if not isinstance(values,list):values=[values]
            for item in values:
                rules.append({'action':action,'kind':key,'value':str(item)[:140]})
    return {'rules':rules}


def main():
    import argparse
    p=argparse.ArgumentParser();p.add_argument('action',choices=['region-plan','region-apply','probe','rules','link-plan','link-apply','status','plan','apply','reserve-plan','reserve-apply','local-reserve-plan','local-reserve-apply','youtube-plan','youtube-apply']);p.add_argument('--operation',required=True);p.add_argument('--node');p.add_argument('--family',choices=['ipv4-only','ipv6-only','auto'],default='ipv4-only');p.add_argument('--choice');p.add_argument('--enabled',choices=['yes','no']);p.add_argument('--expected');a=p.parse_args()
    if a.action.startswith('region-'):
        import warp_region
        region=warp_region.validate(a.choice)
        with chains.relays.locked():
            if chains.pending() or chains.relays.pending():raise ValueError('Завершите предыдущую операцию')
            value=state(a.operation);node=value['nodes'][-1]
            if region!='auto':require_entry_path(value,node)
            params={'region':region}
            result=call(value,node,'region-plan',params)
            if a.action=='region-apply':
                if not a.expected or a.expected!=result['expected']:raise ValueError('Повторите предпросмотр')
                result=call(value,node,'region-set',dict(params,expected=a.expected))
            print(json.dumps(result,ensure_ascii=False));return
    if a.action in ('probe','rules'):
        print(json.dumps(inspect_route(a.operation,a.action=='probe'),ensure_ascii=False));return
    if a.action.startswith('link-'):
        if a.action=='link-apply' and not a.expected:p.error('Повторите предпросмотр')
        print(json.dumps(link(a.operation,a.family,a.expected),ensure_ascii=False));return
    if a.action.startswith('youtube-'):
        print(json.dumps(youtube(a.operation,a.expected if a.action=='youtube-apply' else None),ensure_ascii=False));return
    result=local_reserve(a.operation,a.enabled=='yes',a.family,a.expected if a.action.endswith('apply') else None) if a.action.startswith('local-reserve-') else reserve(a.operation,a.enabled=='yes',a.expected if a.action=='reserve-apply' else None,a.node) if a.action.startswith('reserve-') else status(a.operation) if a.action=='status' else plan(a.operation,a.node,json.loads(a.choice)) if a.action=='plan' else apply(a.operation,a.node,json.loads(a.choice),a.expected)
    print(json.dumps(result,ensure_ascii=False))

def local_reserve(operation,enabled,family,expected=None):
    value=state(operation)
    if type(enabled) is not bool or family not in ('ipv4-only','ipv6-only','auto'):raise ValueError('Выберите отдельный резерв WARP')
    if 'warp' not in value['spec']:raise ValueError('Нужны серверные ступени')
    with chains.relays.locked():
        if chains.pending() or chains.relays.pending():raise ValueError('Завершите предыдущую операцию')
        node=value['nodes'][-1];params={'enabled':enabled,'family':family}
        if enabled:require_entry_path(value,node)
        plan=call(value,node,'local-reserve-plan',params)
        if expected is None:return plan
        if expected!=plan['expected']:raise ValueError('Повторите предпросмотр')
        return call(value,node,'local-reserve-set',{**params,'expected':expected})

def exit_with_reserve(operation,choice,family,expected=None):
    value=state(operation)
    if 'warp' not in value['spec']:raise ValueError('Нужны серверные ступени')
    params={'choice':policy.choice(choice),'family':family}
    with chains.relays.locked():
        if chains.pending() or chains.relays.pending():raise ValueError('Завершите предыдущую операцию')
        node=value['nodes'][-1];require_entry_path(value,node)
        preview=call(value,node,'warp-reserved-plan',params)
        if expected is None:return preview
        if expected!=preview['expected']:raise ValueError('Повторите предпросмотр')
        result=call(value,node,'warp-reserved-set',{**params,'expected':expected})
        result['label']=sync_label(operation)
        return result

if __name__=='__main__':main()
