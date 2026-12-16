"""Fixed independent outer-family slots; no client or host routing changes."""
FAMILIES=('node','ipv4-only','ipv6-only','auto')
PORTS={'node':19492,'ipv4-only':19640,'ipv6-only':19660,'auto':19680}


def validate(family):
    if family not in FAMILIES:raise ValueError('Выберите режим ноды, IPv4, IPv6 или AUTO')
    return family


def outbound(family):
    validate(family)
    return {'tag':'dkbox-warp-local' if family=='node' else 'dkbox-warp-slot-'+family,
            'protocol':'socks','settings':{'servers':[{'address':'127.0.0.1','port':PORTS[family]}]}}


def family_from_tag(tag):
    for family in FAMILIES:
        if tag==outbound(family)['tag']:return family
    raise ValueError('Назначение использует неизвестный выход WARP')


def link_mode(value):
    if value != 'off':validate(value)
    return value


BRIDGE_TAG='dkbox-interhop-tls-auto'


def link_slot(relay,family,*,candidate=False):
    default=outbound(family)
    stream=relay.get('streamSettings',{})
    if family!='auto' or stream.get('security')!='tls' or stream.get('network') not in ('xhttp','ws','grpc','splithttp'):return default
    import json
    from warp_link_bridge import ACL,PORT
    if not ACL.exists():return default
    dest=relay['settings']['vnext'][0]
    if dest['port']!=443:return default
    if dest['address'] not in json.loads(ACL.read_bytes())['allowed']:
        if not candidate:return default
        from warp_link_bridge import UNIT,addresses
        if not UNIT.is_file() or not addresses({'outbounds':[relay]}):return default
    default['tag']=BRIDGE_TAG
    default['settings']['servers'][0]['port']=PORT
    return default


def attach_link(config, relay, family):
    """Wrap only this dedicated relay. Never alter host routes or add fallback."""
    link_mode(family)
    if family == 'off':return
    if relay.get('proxySettings') or relay.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy'):
        raise ValueError('Межсерверный транспорт уже использует другой туннель')
    out=link_slot(relay,family,candidate=True)
    present=[o for o in config['outbounds'] if o.get('tag')==out['tag']]
    if present and present != [out]:raise ValueError('Выход WARP изменён вне управления')
    selectors=[s for b in config.get('routing',{}).get('balancers',[]) for s in b.get('selector',[])]
    selectors+=config.get('observatory',{}).get('subjectSelector',[])
    if any(out['tag'].startswith(s) for s in selectors):
        raise ValueError('Чужая группа захватит межсерверный выход WARP')
    if not present:config['outbounds'].append(out)
    relay.setdefault('streamSettings',{}).setdefault('sockopt',{})['dialerProxy']=out['tag']


def redundant(slot):
    state=slot.get('selection',{})
    return bool(slot.get('healthy') and slot.get('transport')=='selector'
                and state.get('applied') and all(state.get('sources_ok',{}).get(f) is True
                for f in ('ipv4-only','ipv6-only')))


def check_redundant_link(address,port):
    import warp_slots
    if not redundant(warp_slots.status('auto')):
        raise ValueError('Для резерва нужны исправные WARP IPv4, IPv6 и управляемый AUTO')
    for family in ('ipv4-only','ipv6-only','auto'):
        check_link(family,address,port)


def probe_relay(relay,family):
    """Test the actual leased Xray transport, not just its TCP listener."""
    import copy,warp_chain_probe,subprocess
    out=copy.deepcopy(relay)
    out['tag']='proxy'
    slot=link_slot(out,family)
    out['streamSettings'].setdefault('sockopt',{})['dialerProxy']=slot['tag']
    try:
        sample=warp_chain_probe.probe_config({'outbounds':[out,slot]},None,None,link_only=True)
        if sample!={'https':204,'udp':True}:raise ValueError('Проверка не подтверждена')
    except (ValueError,OSError,RuntimeError,subprocess.SubprocessError) as err:
        raise ValueError('Канал WARP '+family+' не прошёл HTTPS/UDP. Проверьте путь до следующей ноды.') from err


def switch_link(config,profile,target):
    """Update just the first dedicated relay, preserving its ownership digest."""
    import copy,chain_model
    if target not in ('ipv4-only','auto'):raise ValueError('Нужен IPv4 или резерв AUTO')
    result=copy.deepcopy(config);updated=copy.deepcopy(profile)
    meta=updated['managed_route']['chain']
    if meta.get('mode')!='server-forward' or len(meta['hops'])!=1 or len(meta['owned_outbounds'])!=1:
        raise ValueError('Нужен двухступенчатый серверный каскад')
    hop=meta['hops'][0];old=hop.get('via_warp')
    if old not in ('ipv4-only','auto') or old==target:raise ValueError('Обновите схему межнодового WARP')
    owned=[o for o in result['outbounds'] if o['tag'] in meta['owned_outbounds']]
    if len(owned)!=1 or chain_model._digest(owned)!=meta['outbounds_hash'] or hop['tag']!=owned[0]['tag']:
        raise ValueError('Межнодовый выход изменён вне управления')
    relay=owned[0]
    previous=relay['streamSettings']['sockopt'].pop('dialerProxy')
    if previous!=outbound(old)['tag'] and not (old=='auto' and previous==BRIDGE_TAG):
        raise ValueError('Канал WARP изменён')
    attach_link(result,relay,target)
    hop['via_warp']=target
    meta['outbounds_hash']=chain_model._digest(owned)
    dest=relay['settings']['vnext'][0]
    return result,updated,(dest['address'],dest['port'])


def check_link(family, address, port, *, bridge=False):
    """Bounded SOCKS CONNECT to the registered next node; no payload sent.

    This verifies TCP reachability only. Full transport and end-to-end traffic
    still require the existing external acceptance step.
    """
    import ipaddress,socket,time
    link_mode(family)
    if family=='off':return
    ip=ipaddress.ip_address(address)
    if type(port) is not int or not 1<=port<=65535:raise ValueError('Некорректный порт следующей ноды')
    deadline=time.monotonic()+8
    local=PORTS[family]
    if bridge:
        from warp_link_bridge import PORT
        local=PORT
    with socket.create_connection(('127.0.0.1',local),timeout=3) as sock:
        def exact(size):
            data=b''
            while len(data)<size:
                remaining=deadline-time.monotonic()
                if remaining<=0:raise TimeoutError('Проверка межсерверного WARP превысила 8 секунд')
                sock.settimeout(remaining)
                chunk=sock.recv(size-len(data))
                if not chunk:raise ValueError('WARP закрыл соединение до следующей ноды')
                data+=chunk
            return data
        sock.sendall(b'\x05\x01\x00')
        if exact(2)!=b'\x05\x00':raise ValueError('WARP не подтвердил SOCKS-соединение')
        sock.sendall(b'\x05\x01\x00'+(b'\x01' if ip.version==4 else b'\x04')+ip.packed+port.to_bytes(2,'big'))
        header=exact(4)
        if header[:3]!=b'\x05\x00\x00' or header[3] not in (1,3,4):
            raise ValueError('Следующая нода недоступна через выбранный WARP')
        size=4 if header[3]==1 else 16 if header[3]==4 else exact(1)[0]
        exact(size+2)


def inherited_exit(config, tag, mode, slots, provider):
    """Preview a legacy local SOCKS migration, retaining the referenced tag."""
    import copy
    if mode not in ('ipv4-only','ipv6-only','auto') or tag not in ('warp','dkbox-warp-local'):
        raise ValueError('Неизвестный выход или режим WARP')
    old = outbound('node')
    old['tag'] = tag
    new = outbound(mode)
    new['tag'] = tag
    result = copy.deepcopy(config)
    matches = [o for o in result['outbounds'] if o.get('tag') == tag]
    if matches == [new]:
        return result
    if matches != [old]:
        raise ValueError('Общий выход отсутствует или изменён вручную')
    target = slots.get(mode, {})
    if not target.get('healthy') or target.get('port') != PORTS[mode]:
        raise ValueError('Выбранный выход WARP не проверен')
    if mode == 'auto' and not redundant(target):
        raise ValueError('Нет подтверждения обоих путей AUTO')
    for family in (('ipv4-only','ipv6-only') if mode == 'auto' else (mode,)):
        state = slots.get(family, {})
        if not state.get('healthy') or state.get('port') != PORTS[family]:
            raise ValueError('Выход WARP недоступен')
        if provider not in ('cloudflare','oxidns') or state.get('dns_provider') != provider:
            raise ValueError('Сначала перенесите настройки DNS на выбранные выходы')
    matches[0]['settings'] = new['settings']
    return result
