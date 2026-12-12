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


def attach_link(config, relay, family):
    """Wrap only this dedicated relay. Never alter host routes or add fallback."""
    link_mode(family)
    if family == 'off':return
    if relay.get('proxySettings') or relay.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy'):
        raise ValueError('Межсерверный транспорт уже использует другой туннель')
    out=outbound(family)
    present=[o for o in config['outbounds'] if o.get('tag')==out['tag']]
    if present and present != [out]:raise ValueError('Выход WARP изменён вне управления')
    selectors=[s for b in config.get('routing',{}).get('balancers',[]) for s in b.get('selector',[])]
    selectors+=config.get('observatory',{}).get('subjectSelector',[])
    if any(out['tag'].startswith(s) for s in selectors):
        raise ValueError('Чужая группа захватит межсерверный выход WARP')
    if not present:config['outbounds'].append(out)
    relay.setdefault('streamSettings',{}).setdefault('sockopt',{})['dialerProxy']=out['tag']


def check_link(family, address, port):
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
    with socket.create_connection(('127.0.0.1',PORTS[family]),timeout=3) as sock:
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
