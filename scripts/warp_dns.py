"""Explicit DNS choice for the separate node WARP, never host/client DNS."""
import copy
import hashlib
import json
import secrets
import socket
import struct

from warp_dns_chain import PROVIDERS
CHOICES={**PROVIDERS,'cloudflare':'Cloudflare 1.1.1.1','oxidns':'Наш OxiDNS на этой ноде'}
LOCAL='tcp+local://127.0.0.1:5354'


def validate(value):
    if value not in CHOICES:raise ValueError('Выберите Cloudflare или наш OxiDNS')
    return value


def candidate(config, provider):
    validate(provider)
    if provider in PROVIDERS:raise ValueError('Нужен обработчик отдельных выходов')
    result=copy.deepcopy(config)
    result.setdefault('dns',{}).update(servers=[LOCAL] if provider=='oxidns' else ['1.1.1.1'],queryStrategy='UseIPv4')
    out=next(o for o in result['outbounds'] if o.get('tag')=='warp' and o.get('protocol')=='wireguard')
    if out.get('targetStrategy','AsIs') not in ('AsIs','ForceIPv4'):
        raise ValueError('У WARP отдельная стратегия DNS; требуется проверка перед заменой')
    # WireGuard remoteDNS is a different resolver inside its network stack.
    # Force resolution BEFORE dispatch; failed OxiDNS must not fall through
    # to the inner Cloudflare resolver or to a direct Internet connection.
    out['targetStrategy']='ForceIPv4' if provider=='oxidns' else 'AsIs'
    return result


def policy_hash(config):
    result=copy.deepcopy(config)
    next(o for o in result['outbounds'] if o.get('tag')=='warp')['settings']['peers'][0]['endpoint']='<endpoint>'
    return hashlib.sha256(json.dumps(result,sort_keys=True).encode()).hexdigest()


def recovery_state(before, after, previous):
    state=json.loads(previous) if previous is not None else {}
    if state.get('policy_hash',policy_hash(before))!=policy_hash(before):
        raise ValueError('Состояние восстановления не соответствует конфигурации WARP')
    state.update(policy_hash=policy_hash(after),status='checking_dns',time=0)
    state.pop('youtube',None)
    return json.dumps(state).encode()


def probe_local():
    """Fixed loopback TCP endpoint; never send a caller-controlled DNS query."""
    token=secrets.token_bytes(2)
    question=b'\x03www\x07youtube\x03com\x00\x00\x01\x00\x01'
    query=token+b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'+question
    def receive(sock,count):
        value=b''
        while len(value)<count:
            part=sock.recv(count-len(value))
            if not part:raise ValueError('Неполный ответ DNS')
            value+=part
        return value
    try:
        with socket.create_connection(('127.0.0.1',5354),timeout=4) as sock:
            sock.settimeout(4);sock.sendall(struct.pack('!H',len(query))+query)
            size=struct.unpack('!H',receive(sock,2))[0]
            if not 12<=size<=4096:return False
            data=receive(sock,size)
            return data[:2]==token and bool(data[2]&128) and not data[3]&15 and int.from_bytes(data[6:8],'big')>0
    except (OSError,ValueError):return False


def plan(provider):
    if provider in PROVIDERS:
        import warp_dns_chain
        return warp_dns_chain.prepare(provider)[0]
    import warp_apply as apply
    validate(provider)
    settings=apply.warp_settings.load(apply.ROOT/'warp-settings.json')
    result=apply.plan(settings)
    if 'from' not in result:return result
    # DNS selection must not change the active outer endpoint, including strict modes.
    result['to']=result['from']
    result['provider']=provider
    result['policy_revision']=apply.digest((apply.ROOT/'warp-settings.json').read_bytes()) if (apply.ROOT/'warp-settings.json').exists() else apply.digest(b'')
    if provider=='oxidns' and not probe_local():
        result['reasons'].append('Наш OxiDNS на 127.0.0.1:5354 не дал корректного ответа YouTube.')
        result['allowed']=False
    result['scope']='DNS общего WARP-выхода этой ноды. DNS клиентов, системы и независимых выходов не меняется.'
    result['interruption']='Изменение потребует перезапуска только общего WARP. Возможен перерыв тестовых WARP-подключений; при ошибке выполняется откат.'
    return result


def apply(provider, expected, revision):
    if provider in PROVIDERS:
        import warp_dns_chain
        return warp_dns_chain.apply(provider,expected,revision)
    import warp_apply as runtime
    p=plan(provider)
    if not p['allowed']:raise ValueError('; '.join(p['reasons']))
    if p['expected']!=expected or p['policy_revision']!=revision:raise ValueError('Повторите предпросмотр DNS WARP')
    return runtime.apply(expected,runtime.management.revision(),p['settings'],revision,dns_provider=provider)
