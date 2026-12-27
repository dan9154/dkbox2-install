"""Compile a disposable server config, leaving management rules and IDs intact."""
import copy
import json
import re
import os
from pathlib import Path
import tempfile

YOUTUBE = ('geosite:youtube', 'domain:youtube.com', 'domain:googlevideo.com', 'domain:ytimg.com')


VIDEO_GROUP = 'dkbox-warp-profile-ru-youtube-reserve'


def regional_parts():
    group = dict(tag=VIDEO_GROUP, selector=[VIDEO_GROUP+'-primary'], strategy={'type':'random'})
    pair = [dict(tag=VIDEO_GROUP+suffix, protocol='socks',
                 settings=dict(servers=[dict(address='127.0.0.1', port=port)]))
            for suffix,port in (('-primary',19640),('-fallback',19660))]
    return group,pair


def prepare_fresh_ru(config):
    """Reserve only the two local video listeners before first start on a fresh RU."""
    if 'RoutingService' not in config.get('api',{}).get('services',[]):
        raise ValueError('Для резерва YouTube требуется локальное управление маршрутами')
    routing=config['routing']
    row,=[r for r in routing['rules'] if r.get('domain')==['geosite:youtube']
          and r.get('outboundTag')=='direct' and not r.get('user') and not r.get('inboundTag')]
    group,pair=regional_parts()
    if any(o['tag'].startswith(VIDEO_GROUP) for o in config['outbounds']+routing.get('balancers',[])):
        raise ValueError('Конфликт имён регионального выхода YouTube')
    config['outbounds'].extend(pair)
    routing.setdefault('balancers',[]).append(group)
    row.pop('outboundTag')
    row.update(domain=list(YOUTUBE),balancerTag=VIDEO_GROUP)


def _video_rules(result, rows, russian, standalone, *, terminal_pool=True):
    # Project only recognized video. A generic selector for one cascade must
    # keep its user scope, and must precede the node-wide RU direct default.
    scoped, defaults = [], []
    outs = result.get('outbounds', [])
    local = {o['tag'] for o in outs if o.get('protocol')=='socks' and
             any(s.get('address')=='127.0.0.1' and s.get('port') in (19640,19660,19680)
                 for s in o.get('settings',{}).get('servers',[]))}
    managed = local and not standalone and 'RoutingService' in result.get('api',{}).get('services',[])
    # A terminal AUTO stage can use the monitored local WARP pool for
    # YouTube only. Match both sides of the generated relay binding. Never
    # replace an intermediate hop, a pinned family or the general rule.
    auto=dict(tag='dkbox-warp-slot-auto',protocol='socks',
              settings=dict(servers=[dict(address='127.0.0.1',port=19680)]))
    terminal=set()
    if terminal_pool and managed and not russian and auto in outs:
        for route in rows:
            match=re.fullmatch(r'dkbox-warp-stage-([0-9a-f]{32})-next',route.get('ruleTag',''))
            if match and route==dict(type='field',ruleTag=match[0],user=['relay-'+match[1]+'@dkbox'],
                                     network='tcp,udp',outboundTag='direct'):
                terminal.add(match[1])
    def terminal_auto(row):
        match=re.fullmatch(r'dkbox-warp-stage-([0-9a-f]{32})-warp',row.get('ruleTag',''))
        if not match or match[1] not in terminal:return False
        expected=dict(type='field',ruleTag=match[0],user=['relay-'+match[1]+'@dkbox'],
                      network='tcp,udp',outboundTag=auto['tag'])
        return row==expected or row==dict(expected,domain=list(YOUTUBE))
    def warp(rule):
        rule.pop('outboundTag',None)
        if managed:
            rule['balancerTag']=VIDEO_GROUP
        else:
            # Never substitute direct RU on a node without regional WARP.
            rule['outboundTag']='block'
    # A later edit to a profile's general WARP policy cannot shadow its
    # explicit ordered YouTube exits. Leave unrelated rule order intact.
    for row in sorted(rows,key=lambda r:not r.get('ruleTag','').startswith('dkbox-video-')):
        # Generic failover must never be projected above GeoIP as a video rule.
        if row.get('ruleTag','').startswith('dkbox-fail-'):continue
        names=row.get('domain',[])
        if names:
            if not set(names).issubset(YOUTUBE):continue
        elif not row.get('user') or row.get('ip') or row.get('protocol'):
            continue
        projected=copy.deepcopy(row)
        projected.pop('ruleTag',None)
        if not names or 'geosite:youtube' in names:
            projected['domain']=list(YOUTUBE)
        out=projected.get('outboundTag')
        if out=='direct' and not russian:
            # Preserve the foreign direct exit only for non-Russian addresses.
            if managed and not projected.get('ip'):
                protected=dict(projected,ip=['geoip:ru'])
                warp(protected)
                scoped.append(protected)
            continue
        default=not row.get('user') and not row.get('inboundTag') and (
            out=='direct' or row.get('balancerTag')==VIDEO_GROUP)
        if default:
            # One node-wide decision is synthesized after every scoped rule.
            continue
        if (russian and (out=='direct' or (out in local and managed))) or (terminal and terminal_auto(row)):
            warp(projected)
        scoped.append(projected)
    if managed or russian:
        fallback=dict(type='field',domain=list(YOUTUBE),network='tcp,udp')
        if not russian:fallback['ip']=['geoip:ru']
        warp(fallback)
        defaults.append(fallback)
    if any(r.get('balancerTag')==VIDEO_GROUP for r in scoped+defaults):
        group,pair=regional_parts()
        existing=[o for o in outs if o['tag'].startswith(VIDEO_GROUP)]
        groups=[b for b in result['routing'].get('balancers',[]) if b['tag'].startswith(VIDEO_GROUP)]
        if existing or groups:
            if groups!=[group] or len(existing)!=2 or not all(o in existing for o in pair):
                raise ValueError('Конфликт имён регионального выхода YouTube')
            return scoped+defaults
        result['routing'].setdefault('balancers',[]).append(group)
        outs.extend(pair)
    return scoped+defaults


VIDEO6_MARKER='dkbox-video6-lease-'
VIDEO6_TAG='dkbox-video6-only'
VIDEO6_PORT=19946
VIDEO6_POOL=VIDEO6_TAG+'-pool'
# The last WARP tunnel uses IPv4 to reach its peer, but can carry an IPv6
# destination. Never relax ForceIPv6 on the YouTube connection itself.
VIDEO6_PORTS=(19660,19740,19741,19742,19743,19640)


def video6_outbound(port):
    if port not in VIDEO6_PORTS:raise ValueError('Неизвестный выход YouTube IPv6')
    return dict(tag=VIDEO6_TAG+'-warp-'+str(port),protocol='socks',targetStrategy='ForceIPv6',
                settings=dict(servers=[dict(address='127.0.0.1',port=port)]))


def video6_pool():
    return dict(tag=VIDEO6_POOL,selector=[video6_outbound(19660)['tag']],strategy=dict(type='random'))


def video6_enabled(config):
    return local_video6_requested(config) or any(
        (r.get('ruleTag') or '').startswith(VIDEO6_MARKER) for r in config.get('routing',{}).get('rules',[]))


def video6_marker(token):
    if not re.fullmatch('[a-f0-9]{32}',token):raise ValueError('Некорректный канал YouTube')
    # Uncompiled configurations must fail closed even if rendering is skipped.
    return dict(type='field',ruleTag=VIDEO6_MARKER+token,user=['relay-'+token+'@dkbox'],
                network='tcp,udp',outboundTag='block')


def local_video6_requested(config):
    for rule in config.get('routing',{}).get('rules',[]):
        label=rule.get('ruleTag') or ''
        if not label.startswith('dkbox-video-') or '.@6' not in label.partition(':')[2].split(','):continue
        ident=label.partition(':')[0].removeprefix('dkbox-video-')
        if (not re.fullmatch('[a-f0-9]{24}',ident) or not rule.get('user')
                or rule.get('domain')!=['geosite:youtube']
                or rule.get('balancerTag')!='dkbox-warp-profile-list-'+ident+'-reserve'):
            raise ValueError('Некорректная локальная привязка YouTube IPv6')
        return True
    return False


def video6_hop(ident):
    return dict(tag=VIDEO6_TAG,protocol='vless',settings=dict(vnext=[dict(
        address='127.0.0.1',port=VIDEO6_PORT,users=[dict(id=ident,encryption='none')])]))


VIDEO6_ID=Path('/etc/dkbox-xray/video6.id')
VIDEO6_CREDENTIAL='LoadCredential=video6.id:'+str(VIDEO6_ID)


def _identity(path, *, systemd=False):
    import uuid,stat
    meta=path.lstat()
    # DynamicUser may receive a read-only ACL, exposed as group mode 0440.
    denied=0o037 if systemd else 0o077
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid not in (0,os.geteuid()) or meta.st_mode & denied or meta.st_size!=36:
        raise ValueError('Неверные права внутреннего канала IPv6')
    raw=path.read_text('ascii')
    value=uuid.UUID(raw)
    if value.version!=4 or str(value)!=raw:raise ValueError('Неверный идентификатор внутреннего канала')
    return raw


def provision_video6(path=VIDEO6_ID):
    # Only for fresh provisioning. Never rotate an existing local credential.
    import uuid
    if not path.exists():
        with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
            tmp.write(str(uuid.uuid4()).encode('ascii'))
            tmp.flush()
            os.fsync(tmp.fileno())
            os.link(tmp.name,path)
    _identity(path)


def video6_identity():
    # Keep the runtime fingerprint stable across boots and offline previews.
    # An isolated renderer or an older installation can still use a temporary ID.
    import uuid
    folder=os.environ.get('CREDENTIALS_DIRECTORY')
    if folder and __name__=='__main__':
        credential=Path(folder)/VIDEO6_ID.name
        if credential.exists():return _identity(credential,systemd=True)
    elif hasattr(os,'geteuid') and os.geteuid()==0:
        try:return _identity(VIDEO6_ID)
        except FileNotFoundError:pass
    return str(uuid.uuid4())


def _video6(result,users):
    """Only tagged relay users can request a second SNI lookup. No global sniffing changes."""
    if not users and not local_video6_requested(result):return result
    route=result['routing']
    tag=VIDEO6_TAG
    ins=result['inbounds']
    if (len(users)!=len(set(users)) or
        any(str(i.get('port'))==str(VIDEO6_PORT) for i in ins) or
        any(o.get('tag','').startswith(tag) for o in ins+result['outbounds']+route.get('balancers',[])) or
        any(tag.startswith(s) for b in route.get('balancers',[]) for s in b['selector']) or
        any(tag.startswith(s) for k in ('observatory','burstObservatory')
            for s in result.get(k,{}).get('subjectSelector',[]))):
        raise ValueError('Конфликт локального канала YouTube IPv6')
    if not any(o.get('tag')=='block' and o['protocol']=='blackhole' for o in result['outbounds']):
        raise ValueError('Нужна блокировка при отказе YouTube IPv6')
    actual=[c.get('email') for i in ins if i['protocol']=='vless'
            for c in i.get('settings',{}).get('clients',[])]
    if any(actual.count(user)!=1 for user in users):raise ValueError('Не найден отдельный пользователь канала')
    # The loopback identity is never part of a client or lease response.
    ident=video6_identity()
    ins.append(dict(tag=tag+'-in',protocol='vless',listen='127.0.0.1',port=VIDEO6_PORT,
                    settings=dict(decryption='none',clients=[dict(id=ident)]),
                    sniffing=dict(enabled=True,destOverride=['tls','quic'],routeOnly=False)))
    hop=video6_hop(ident)
    if 'RoutingService' in result.get('api',{}).get('services',[]):
        # Only the fixed IPv6 listener is selected until the monitor has verified
        # a dedicated WARP-only slot and its player and comments over IPv6.
        result['outbounds'].extend(video6_outbound(p) for p in VIDEO6_PORTS[1:])
        route.setdefault('balancers',[]).append(video6_pool())
        destination=dict(balancerTag=VIDEO6_POOL)
    else:
        destination=dict(outboundTag=video6_outbound(19660)['tag'])
    result['outbounds'].extend([hop,video6_outbound(19660)])
    inside=dict(type='field',inboundTag=[tag+'-in'],network='tcp,udp')
    scoped=dict(type='field',user=users,network='tcp,udp')
    route['rules'][1:1]=[
        dict(inside,ip=['geoip:private'],outboundTag='block'),
        dict(inside,port='443',domain=list(YOUTUBE),**destination),
        dict(inside,outboundTag='block')]
    if users:
        route['rules'][4:4]=[dict(scoped,port='443',outboundTag=tag),dict(scoped,outboundTag='block')]
    return result


def compile_routes(source, *, terminal_pool=True):
    result = copy.deepcopy(source)
    routing = result['routing']
    rules = routing['rules']
    users=[]
    for rule in rules[:]:
        label=rule.get('ruleTag','')
        if not label.startswith(VIDEO6_MARKER):continue
        if rule!=video6_marker(label[len(VIDEO6_MARKER):]):
            raise ValueError('Изменена привязка YouTube IPv6')
        users.extend(rule['user'])
        rules.remove(rule)
    anchors = [i for i, r in enumerate(rules) if 'geoip:ru' in r.get('ip', []) and not r.get('user')
               and not str(r.get('ruleTag','')).startswith('dkbox-custom-')]
    if len(anchors) != 1 or routing.get('domainStrategy') != 'IPIfNonMatch':
        raise ValueError('Ожидалась стандартная политика DKBOX с одним правилом GeoIP RU')
    pos = anchors[0]
    if (rules[0].get('inboundTag') != ['server-dns'] or rules[0].get('outboundTag') != 'direct'
            or source['dns'].get('tag') != 'server-dns'
            or not any('geoip:private' in r.get('ip', []) and r.get('outboundTag') == 'block'
                       for r in rules[:pos])):
        raise ValueError('Не найдены исключение DNS или защита локальных сетей')
    return _video6(_finish(result,pos,terminal_pool=terminal_pool),users)


def compile_auxiliary(source, own_zones):
    """Prepare a copy of a standalone WARP test. Keep its health/API and relay identities."""
    result=copy.deepcopy(source)
    rules=result['routing']['rules']
    if not own_zones or any(not re.fullmatch(r'[a-z0-9][a-z0-9.-]+[a-z0-9]',z) for z in own_zones):
        raise ValueError('Не подтверждены собственные зоны')
    private,=[i for i,r in enumerate(rules) if 'geoip:private' in r.get('ip',[]) and r.get('outboundTag')=='block']
    domestic,=[r for r in rules if 'domain:ru' in r.get('domain',[]) and not r.get('user')]
    guard,=[r for r in rules if 'geoip:ru' in r.get('ip',[]) and not r.get('user')]
    vless={i['tag'] for i in result['inbounds'] if i.get('protocol')=='vless'}
    if (not vless or any(not r.get('inboundTag') or vless.intersection(r['inboundTag']) for r in rules[:private])
            or any(set(r)-{'type','domain','ip','outboundTag','ruleTag'} for r in (domestic,guard))
            or domestic.get('outboundTag') not in ('block','direct')
            or guard.get('outboundTag')!=domestic.get('outboundTag')):
        raise ValueError('Неизвестный порядок правил тестового подключения')
    # Recognize the original installer prefix only. Never remove a custom rule.
    prefix=rules[private:private+4]
    if (len(prefix)!=4 or prefix[1].get('protocol')!=['bittorrent']
            or prefix[2].get('port')!='25,465,587'
            or any(r.get('outboundTag')!='block' for r in prefix[:3])
            or prefix[3].get('outboundTag')!='direct'
            or set(prefix[3])-{'type','domain','outboundTag'}
            or not prefix[3].get('domain') or any(not v.startswith('domain:') for v in prefix[3]['domain'])):
        raise ValueError('Не удалось выделить системные исключения')
    prefix[3]['domain']=['domain:'+z for z in dict.fromkeys(own_zones)]
    rest=[r for r in rules[private+4:] if r is not domestic and r is not guard]
    if len(rest)!=len(rules)-private-6:raise ValueError('Неизвестная позиция правил РФ')
    rules[private+4:]=[domestic,guard,*rest]
    # These cores must never inherit an implicit direct exit if DNS fails.
    if rules[-1].get('outboundTag')!='block' or rules[-1].get('network')!='tcp,udp':
        rules.append(dict(type='field',network='tcp,udp',outboundTag='block'))
    return _finish(result,private+5,standalone=True)


def _finish(result,pos,standalone=False,*,terminal_pool=True):
    routing=result['routing']
    rules=routing['rules']
    russian=rules[pos].get('outboundTag')=='direct'
    priority=_video_rules(result,rules[pos+1:],russian,standalone,terminal_pool=terminal_pool)
    # Keep private networks, own names and system denies intact. Route
    # recognized YouTube before both the domestic site list and GeoIP.
    before=pos
    if pos and ('domain:ru' in rules[pos-1].get('domain',[]) or
                'geosite:category-ru' in rules[pos-1].get('domain',[])):
        before-=1
    # Keep projected video policy ahead of explicit site exceptions too.
    if not russian:
        while before and rules[before-1].get('ruleTag','').startswith('dkbox-custom-') and rules[before-1].get('outboundTag')=='direct':
            before-=1
    any_ip = ['0.0.0.0/0', '::/0']
    for row in rules[pos+1:]:
        if not row.get('ip') and row.get('outboundTag') != 'block':
            row['ip'] = any_ip.copy()
    last = rules[-1]
    if not (last.get('outboundTag') == 'block' and last.get('network') == 'tcp,udp'
            and set(last) <= {'network', 'type', 'outboundTag', 'ruleTag'}):
        exits = result.get('outbounds', [])
        if not exits or exits[0].get('tag') != 'direct' or not any(
                x.get('tag') == 'block' and x.get('protocol') == 'blackhole' for x in exits):
            raise ValueError('Не подтверждены прямой выход и блокировка')
        rules.extend([dict(type='field', network='tcp,udp', ip=any_ip, outboundTag='direct'),
                      dict(type='field', network='tcp,udp', outboundTag='block')])
    rules[before:before] = priority
    routing['domainStrategy'] = 'IPOnDemand'
    return result


def render(source, dest):
    cfg = compile_routes(json.loads(Path(source).read_bytes()))
    dest = Path(dest)
    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as f:
        try:
            f.write(json.dumps(cfg, ensure_ascii=False).encode())
            f.flush()
            os.replace(f.name, dest)
        finally:
            Path(f.name).unlink(missing_ok=True)


SERVICE = """RuntimeDirectory=dkbox-xray-routing
RuntimeDirectoryMode=0700
LoadCredential=server_routing.py:/opt/dkbox2/scripts/server_routing.py
ExecStartPre=/usr/bin/python3 -I %d/server_routing.py %d/server.json %t/dkbox-xray-routing/server.json
ExecStartPre=/usr/local/lib/dkbox-xray/xray run -test -config %t/dkbox-xray-routing/server.json
ExecStart=
ExecStart=/usr/local/lib/dkbox-xray/xray run -config %t/dkbox-xray-routing/server.json
"""


if __name__ == '__main__':
    import sys
    render(*sys.argv[1:])
