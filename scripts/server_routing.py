"""Compile a disposable server config, leaving management rules and IDs intact."""
import copy
import json
import os
from pathlib import Path
import tempfile

YOUTUBE = ('geosite:youtube', 'domain:youtube.com', 'domain:googlevideo.com', 'domain:ytimg.com')


def compile_routes(source):
    result = copy.deepcopy(source)
    routing = result['routing']
    rules = routing['rules']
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
    # Replay only YouTube decisions in their original order. In particular a
    # cascade selector may precede the global direct YouTube fallback on RU.
    # Do not move an unrestricted user/WARP catch-all above the RU policy.
    priority = []
    for row in rules[pos+1:]:
        domains = row.get('domain', [])
        if domains:
            if not set(domains).issubset(YOUTUBE):
                continue
        elif not row.get('user') or row.get('ip') or row.get('protocol'):
            continue
        projected = copy.deepcopy(row)
        projected.pop('ruleTag', None)
        projected.setdefault('domain', list(YOUTUBE))
        priority.append(projected)
    # A user catch-all would match unresolved domains even with IPOnDemand.
    # Require a usable address for generic exits. Explicit domain exceptions
    # (including the YouTube projections above) retain their own policy.
    any_ip = ['0.0.0.0/0', '::/0']
    for row in rules[pos+1:]:
        if not row.get('domain') and not row.get('ip') and row.get('outboundTag') != 'block':
            row['ip'] = any_ip.copy()
    last = rules[-1]
    if not (last.get('outboundTag') == 'block' and last.get('network') == 'tcp,udp'
            and set(last) <= {'network', 'type', 'outboundTag', 'ruleTag'}):
        exits = source.get('outbounds', [])
        if not exits or exits[0].get('tag') != 'direct' or not any(
                x.get('tag') == 'block' and x.get('protocol') == 'blackhole' for x in exits):
            raise ValueError('Не подтверждены прямой выход и блокировка')
        rules.extend([dict(type='field', network='tcp,udp', ip=any_ip, outboundTag='direct'),
                      dict(type='field', network='tcp,udp', outboundTag='block')])
    rules[pos:pos] = priority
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
