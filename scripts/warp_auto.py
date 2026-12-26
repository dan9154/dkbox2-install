"""Application-aware AUTO over independent WARP slots, no direct escape.

Existing WireGuard AUTO slots are never migrated implicitly. This module owns
only an explicitly installed loopback selector and its RoutingService override.
"""
import copy
import json
import subprocess
import time
from pathlib import Path
import warp_health
from warp_transaction import atomic

ROOT=Path('/var/lib/dkbox2/warp-slots/auto')
XRAY='/usr/local/lib/dkbox-xray/xray'
SOURCES={'ipv4-only':19640,'ipv6-only':19660}
TAGS={'ipv4-only':'auto-warp-ipv4','ipv6-only':'auto-warp-ipv6','blocked':'auto-blocked'}
GROUP='auto-youtube-aware'

def build(port=19680,api_port=19681):
    if any(type(p) is not int or not 1024<=p<=65535 for p in (port,api_port)) or port==api_port or port in SOURCES.values() or api_port in SOURCES.values():
        raise ValueError('Invalid AUTO loopback ports')
    return {'log':{'loglevel':'warning','access':'none'},
        'api':{'tag':'auto-control','listen':'127.0.0.1:'+str(api_port),'services':['RoutingService']},
        'inbounds':[{'tag':'slot','listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'auth':'noauth','udp':True}}],
        'outbounds':[{'tag':TAGS['blocked'],'protocol':'blackhole','settings':{}},
            *[{'tag':TAGS[f],'protocol':'socks','settings':{'servers':[{'address':'127.0.0.1','port':p}]}} for f,p in SOURCES.items()]],
        'routing':{'rules':[{'type':'field','inboundTag':['slot'],'balancerTag':GROUP}],
                   'balancers':[{'tag':GROUP,'selector':[TAGS['blocked']],'strategy':{'type':'random'}}]}}

NODE_GROUP='node-warp-default'
NODE_PORT=19492


def node_config(port=19680,api_port=19681):
    if NODE_PORT in (port,api_port):
        raise ValueError('Конфликт портов AUTO')
    result=build(port,api_port)
    result['inbounds'].append(dict(result['inbounds'][0],tag='node-default',port=NODE_PORT))
    result['routing']['rules'].append(dict(type='field',inboundTag=['node-default'],balancerTag=NODE_GROUP))
    result['routing']['balancers'].append(dict(result['routing']['balancers'][0],tag=NODE_GROUP))
    return result


def shared(folder=None):
    path=(folder or ROOT)/'config.json'
    return path.exists() and json.loads(path.read_bytes())==node_config()


def node_mode(folder=None):
    path=(folder or ROOT)/'default-mode'
    value=path.read_text().strip() if path.exists() else 'auto'
    if value not in (*SOURCES,'auto'):
        raise ValueError('Некорректный режим WARP ноды')
    return value


def node_plan(mode):
    import hashlib,warp_slots
    if mode not in (*SOURCES,'auto') or not shared():
        raise ValueError('Проверьте режим WARP и наличие AUTO')
    ready=warp_slots.status(mode)['healthy']
    return dict(allowed=ready,reasons=[] if ready else ['Выбранный выход сейчас не прошёл проверку.'],
        expected=hashlib.sha256((ROOT/'config.json').read_bytes()).hexdigest(),
        policy_revision=hashlib.sha256((node_mode()+'>'+mode).encode()).hexdigest(),
        scope='Только назначения «Настройки ноды». Явно выбранные IPv4, IPv6 и AUTO сохраняются.',
        interruption='Без перезапуска. Новый маршрут для новых соединений.')


def set_node_mode(mode,expected,revision):
    import uuid,warp_slots,warp_management
    with warp_slots.locked():
        plan=node_plan(mode)
        if not plan['allowed'] or expected!=plan['expected'] or revision!=plan['policy_revision']:
            raise ValueError('Обновите план смены режима WARP')
        before=node_mode()
        folder=warp_management.ROOT/'operations'/uuid.uuid4().hex
        folder.mkdir(parents=True,mode=0o700)
        result=dict(operation=folder.name,previous=before,mode=mode,applied=False)
        atomic(folder/'result.json',json.dumps(result).encode())
        try:
            atomic(ROOT/'default-mode',mode.encode())
            tick(ROOT)
            if not warp_slots.probe('node'):
                raise RuntimeError('Не подтверждён выход WARP')
            result.update(applied=True)
        except BaseException:
            atomic(ROOT/'default-mode',before.encode())
            tick(ROOT)
            result.update(rolled_back=True,rollback_verified=warp_slots.probe('node'))
        atomic(folder/'result.json',json.dumps(result).encode())
        return result


def managed(config):
    return isinstance(config,dict) and any(o.get('tag')==TAGS['blocked'] for o in config.get('outbounds',[]))

def validate(config):
    try:
        port=config['inbounds'][0]['port'];api_port=int(config['api']['listen'].rsplit(':',1)[1])
        if config!=build(port,api_port) and config!=node_config(port,api_port):raise ValueError()
        return port,api_port
    except (KeyError,IndexError,TypeError,ValueError):raise ValueError('AUTO selector changed outside management') from None

def decide(previous,samples,now=None):
    now=time.time() if now is None else now
    good={f:bool(warp_health.fresh_api(samples.get(f),now) and samples[f].get('ok')) for f in SOURCES}
    selected=previous.get('selected','blocked')
    if selected not in TAGS:selected='blocked'
    sample=(samples.get('ipv4-only') or {}).get('checked_at')
    successes=previous.get('ipv4_successes',0)
    if sample!=previous.get('ipv4_sample'):
        successes=successes+1 if good['ipv4-only'] else 0
    if not good['ipv4-only']:successes=0
    if good['ipv4-only'] and (selected!='ipv6-only' or not good['ipv6-only'] or successes>=3):
        selected='ipv4-only'
    elif good['ipv6-only']:selected='ipv6-only'
    # Both unavailable: retain the existing WARP choice; cold start stays blocked.
    status='healthy' if good.get(selected) else 'both_unhealthy'
    return {'selected':selected,'status':status,'ipv4_sample':sample,'ipv4_successes':successes,'sources_ok':good}

def source_samples():
    samples={}
    for family,port in SOURCES.items():
        try:
            state=json.loads((ROOT.parent/family/'health.json').read_text())
            if not state.get('healthy') or not 0<=time.time()-state.get('checked_at',0)<45:
                samples[family]=None;continue
            youtube=state.get('youtube') or {}
            api=warp_health.saved_api(port,youtube.get('api'))
            checks=youtube.get('checks') or []
            if api and api.get('ok') and (len(checks)!=2 or not all(isinstance(row,dict) and row.get('ok') is True for row in checks)):
                api={**api,'ok':False,'reason':'youtube_or_cdn_failed'}
            samples[family]=api
        except (OSError,ValueError,TypeError):samples[family]=None
    return samples

def tick(folder=ROOT):
    raw=(folder/'config.json').read_bytes();config=json.loads(raw);_,api_port=validate(config)
    state_path=folder/'selection.json'
    previous=json.loads(state_path.read_text()) if state_path.exists() else {}
    samples=source_samples()
    state=decide(previous,samples)
    if state['status']=='both_unhealthy' and state['selected'] in SOURCES:
        # A previous selection on disk does not prove that the restarted
        # selector has an active override. Never open a cold untested path.
        live=subprocess.run([XRAY,'api','bi','--server=127.0.0.1:'+str(api_port),GROUP],
                            capture_output=True,text=True,timeout=5)
        if live.returncode:raise RuntimeError('Cannot read live AUTO selection')
        head=live.stdout.partition('Selecting Override:')[2].partition('Selects:')[0]
        if TAGS[state['selected']] not in head.split():
            state['selected']='blocked'
    if (folder/'config.json').read_bytes()!=raw:raise ValueError('AUTO config changed during observation')
    # Reapply after a process restart too; the startup route is blocked by design.
    result=subprocess.run([XRAY,'api','bo','--server=127.0.0.1:'+str(api_port),'-b',GROUP,TAGS[state['selected']]],capture_output=True,timeout=5)
    if result.returncode:raise RuntimeError('AUTO route override not confirmed')
    if len(config['inbounds'])==2:
        mode=node_mode(folder)
        selected=state['selected'] if mode=='auto' else mode
        result=subprocess.run([XRAY,'api','bo','--server=127.0.0.1:'+str(api_port),'-b',NODE_GROUP,TAGS[selected]],capture_output=True,timeout=5)
        if result.returncode:raise RuntimeError('Не удалось применить выход WARP ноды')
        state.update(node_mode=mode,node_selected=selected)
    state.update(checked_at=time.time(),applied=True,samples=samples)
    atomic(state_path,json.dumps(state).encode())
    return state
