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
            'next_node':value['nodes'][i+1] if i+1<len(value['nodes']) else None,
            'via_warp':hops[i].get('via_warp','off') if i<len(hops) else 'off'})
    return {'operation':operation,'name':value['name'],'stages':rows,
        'scope':'Меняется выбранная ступень этого каскада. Трафик, вышедший в WARP здесь, не идёт на следующую ноду.'}


def sync_label(operation):
    value=state(operation)
    downstream=any(call(value,node,'warp-status')['choice']['traffic']!='off' for node in value['nodes'][1:]) or any(h.get('via_warp','off')!='off' for h in value.get('spec',{}).get('hops',[]))
    return call(value,value['nodes'][0],'warp-label',{'downstream':downstream})


def plan(operation,node,choice):
    value=state(operation)
    if any(call(value,n,'warp-status').get('reserve') for n in value['nodes']):raise ValueError('Сначала отключите резервы YouTube в этой карточке')
    return call(state(operation),node,'warp-plan',{'choice':policy.choice(choice)})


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
            first=call(value,node,'warp-status')['choice']
            last=call(value,next_node,'warp-status')['choice']
            if first['traffic']!='youtube' or last['traffic'] not in ('youtube','all'):raise ValueError('Настройте YouTube через WARP на входе и WARP YouTube/весь трафик на выходе')
            call(value,node,'warp-check');call(value,next_node,'warp-check')
        request={'enabled':enabled}
        p=call(value,node,'reserve-plan',request)
        if expected is None:return p
        if p['expected']!=expected:raise ValueError('Повторите предпросмотр резерва')
        return call(value,node,'reserve-set',{**request,'expected':expected})

def main():
    import argparse
    p=argparse.ArgumentParser();p.add_argument('action',choices=['status','plan','apply','reserve-plan','reserve-apply','local-reserve-plan','local-reserve-apply']);p.add_argument('--operation',required=True);p.add_argument('--node');p.add_argument('--family',choices=['ipv4-only','ipv6-only','auto'],default='ipv4-only');p.add_argument('--choice');p.add_argument('--enabled',choices=['yes','no']);p.add_argument('--expected');a=p.parse_args()
    result=local_reserve(a.operation,a.enabled=='yes',a.family,a.expected if a.action.endswith('apply') else None) if a.action.startswith('local-reserve-') else reserve(a.operation,a.enabled=='yes',a.expected if a.action=='reserve-apply' else None,a.node) if a.action.startswith('reserve-') else status(a.operation) if a.action=='status' else plan(a.operation,a.node,json.loads(a.choice)) if a.action=='plan' else apply(a.operation,a.node,json.loads(a.choice),a.expected)
    print(json.dumps(result,ensure_ascii=False))

def local_reserve(operation,enabled,family,expected=None):
    value=state(operation)
    if type(enabled) is not bool or family not in ('ipv4-only','ipv6-only','auto'):raise ValueError('Выберите отдельный резерв WARP')
    if 'warp' not in value['spec']:raise ValueError('Нужны серверные ступени')
    with chains.relays.locked():
        if chains.pending() or chains.relays.pending():raise ValueError('Завершите предыдущую операцию')
        node=value['nodes'][-1];params={'enabled':enabled,'family':family}
        plan=call(value,node,'local-reserve-plan',params)
        if expected is None:return plan
        if expected!=plan['expected']:raise ValueError('Повторите предпросмотр')
        return call(value,node,'local-reserve-set',{**params,'expected':expected})

if __name__=='__main__':main()
