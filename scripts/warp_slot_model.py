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
