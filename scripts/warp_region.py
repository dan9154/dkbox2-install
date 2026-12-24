"""An explicit regional rule is owned by one WARP profile, never a shared slot."""
import copy
import re
from pathlib import Path
DEFAULT=Path('/var/lib/dkbox2/warp-region-default')

def default():
    return validate(DEFAULT.read_text().strip()) if DEFAULT.exists() else 'auto'

def set_default(value,previous):
    import native_transaction as tx
    value=validate(value)
    if value.startswith('all-'):raise ValueError('Глобально настраивается только предпочтение YouTube')
    if default()!=previous:raise ValueError('Регион изменился, обновите меню')
    tx.atomic(DEFAULT.with_suffix('.previous'),previous.encode())
    tx.atomic(DEFAULT,value.encode())
    if default()!=value:raise ValueError('Не удалось проверить сохранение')
    return {'region':value}

import warp_profiles as profiles

def validate(value):
    if not isinstance(value,str) or not re.fullmatch(r'(?:auto|(?:youtube|all)-[A-Z]{2})',value):
        raise ValueError('Выберите авто или двухбуквенный код страны')
    return value

def prefix(profile):
    return profiles.tag(profile)+'-geo-'

def current(config,profile):
    keys=[r['ruleTag'] for r in config['routing']['rules'] if r.get('ruleTag','').startswith(prefix(profile))]
    if not keys:return 'auto'
    if len(keys)!=1 or not keys[0].endswith('-reserve'):raise ValueError('Проверьте правила региона')
    return validate(keys[0][len(prefix(profile)):-8])

def parts(key,users,youtube,first):
    row=dict(type='field',ruleTag=key,user=users,network='tcp,udp',balancerTag=key)
    if youtube:row['domain']=profiles.YOUTUBE.copy()
    bal=dict(tag=key,selector=[key+'-primary'],strategy={'type':'random'})
    pair=['ipv4-only','ipv6-only']
    if first==19660:pair.reverse()
    return row,bal,[dict(profiles.outbound(f),tag=key+s) for f,s in zip(pair,('-primary','-fallback'))]

def change(config,profile,value,*,stage=False,first=19640):
    validate(value)
    old=current(config,profile)
    if value==old:return config
    result=copy.deepcopy(config)
    routing=result['routing'];rules=routing['rules'];outs=result['outbounds']
    base='dkbox-warp-'+profile+'-warp' if stage else profiles.tag(profile)
    matches=[r for r in rules if r.get('ruleTag')==base]
    if len(matches)!=1 or not matches[0].get('user'):raise ValueError('Сначала включите WARP для этого подключения')
    source=matches[0]
    profiles.slots.family_from_tag(source.get('outboundTag'))
    if source.get('domain') and (source['domain']!=profiles.YOUTUBE or value.startswith('all-')):
        raise ValueError('Для всего трафика сначала выберите соответствующий режим WARP')
    if old!='auto':
        key=prefix(profile)+old+'-reserve'
        import warp_region_pool
        warp_region_pool.normalize(result,key)
        warp_region_pool.detach(result,key)
        prim=next(o for o in outs if o['tag']==key+'-primary')
        row,bal,pair=parts(key,source['user'],old.startswith('youtube-'),prim['settings']['servers'][0]['port'])
        if old=='youtube-RU' and dict(tag=key,selector=[key+'-closed'],strategy={'type':'random'}) in routing.get('balancers',[]):
            bal['selector']=[key+'-closed']
            pair.append(dict(tag=key+'-closed',protocol='blackhole'))
        if ([r for r in rules if r.get('ruleTag')==key or r.get('balancerTag')==key or r.get('outboundTag','').startswith(key)]!=[row]
            or [b for b in routing['balancers'] if b['tag']==key]!=[bal]
            or {o['tag'] for o in outs if o['tag'].startswith(key)}!={o['tag'] for o in pair}
            or any(o not in outs for o in pair)):
            raise ValueError('Правило региона изменено вне управления')
        rules.remove(row);routing['balancers'].remove(bal)
        for o in pair:outs.remove(o)
        if not routing['balancers']:routing.pop('balancers')
    if value=='auto':return result
    key=prefix(profile)+value+'-reserve'
    row,bal,pair=parts(key,source['user'],value.startswith('youtube-'),first)
    groups=routing.setdefault('balancers',[])
    if (any(o['tag'].startswith(key) for o in outs) or any(b['tag']==key or any(key.startswith(s) for s in b['selector']) for b in groups)):
        raise ValueError('Конфликт меток региона')
    fallback=profiles.tag(profile)+'-reserve'
    pos=rules.index(source)
    if pos and rules[pos-1].get('ruleTag')==fallback:
        if not stage:raise ValueError('Не заменяйте межнодовый резерв локальным выбором региона')
        pos-=1
    if 'api' not in result:
        if any(i.get('port')==10095 for i in result.get('inbounds',[])):raise ValueError('Порт API занят')
        result['api']=dict(tag='dkbox-warp-reserve-api',listen='127.0.0.1:10095',services=['StatsService'])
        result.setdefault('stats',{})
    api=result['api']
    if not api.get('listen','').startswith('127.0.0.1:'):raise ValueError('Нужен локальный Xray API')
    if 'RoutingService' not in api.setdefault('services',[]):api['services'].append('RoutingService')
    rules.insert(pos,row);groups.append(bal);outs.extend(pair)
    if value.startswith('youtube-') or value=='all-RU':
        import warp_region_pool
        warp_region_pool.attach(result,key)
        # Search listeners are dynamic. Never pin one to the startup config:
        # only the observer may select it after verifying the live handler.
        live=first is None and value=='youtube-RU' and warp_region_pool.live_ports()
        if live:
            import json,time,warp_reserve_health as health
            samples=json.loads(health.STATE.read_bytes()).get('api_checks',{})
            if ('HandlerService' in api['services'] and
                    warp_region_pool.confirmed(samples,time.time(),'RU',live)):
                bal['selector']=[key+'-closed']
                outs.append(dict(tag=key+'-closed',protocol='blackhole'))
                return result
        warp_region_pool.seed(result,key,value[-2:],required=first is None)
        if first is None and not warp_region_pool.starting_port(result,bal):
            raise ValueError('Нет подтверждённого начального выхода YouTube')
    return result

def prepare(config,profile,value,*,stage=False):
    import warp_reserve_health as health,warp_slots,native_transaction as tx
    validate(value)
    if value=='auto' or current(config,profile)==value:return change(config,profile,value,stage=stage)
    tx.run(['systemctl','is-active','--quiet','dkbox2-warp-reserve-health.timer'])
    families=['ipv4-only','ipv6-only']
    installed=[warp_slots.PORTS[k] for k in families if warp_slots.status(k).get('installed')]
    if not installed or (len(installed)<2 and value!='youtube-RU'):
        raise ValueError('Проверьте установленные выходы WARP для выбранного режима')
    import json,time,warp_health
    try:samples=json.loads(health.STATE.read_bytes())['api_checks']
    except (OSError,ValueError,KeyError):samples={}
    now=time.time()
    choices=[]
    for port in installed:
        sample=health.local_sample(samples,str(port),now)
        if not warp_health.fresh_api(sample,now):
            import subprocess
            try:sample=warp_health.regional_probe(port)
            except (OSError,ValueError,subprocess.SubprocessError):continue
        if sample.get('ok') and warp_health.fresh_api(sample,time.time()):
            choices.append((sample.get('region')==value[-2:],-port))
    if not choices and (value.startswith('youtube-') or value=='all-RU'):
        return change(config,profile,value,stage=stage,first=None)
    if not choices:raise ValueError('Нет свежей успешной проверки YouTube. Настройки сохранены без изменений')
    return change(config,profile,value,stage=stage,first=-max(choices)[1])

if __name__=='__main__':
    import sys,json
    print(json.dumps(set_default(*sys.argv[1:]) if len(sys.argv)>1 else {'region':default()}))
