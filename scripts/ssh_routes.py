"""Exact public SSH destinations shared by Xray and JSON subscriptions."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import tempfile

FILE = Path('/etc/dkbox2/ssh-routes.json')
RUNTIME = Path('/run/dkbox-xray-pairs/config.json')
PREFIX = 'dkbox-ssh-'


def address(value):
    if not isinstance(value, str) or '%' in value:
        raise ValueError('Некорректный адрес ноды')
    ip = ipaddress.ip_address(value)
    if (not ip.is_global or ip.is_multicast or ip.is_reserved
            or getattr(ip, 'ipv4_mapped', None)):
        raise ValueError('Требуется публичный адрес ноды')
    return ip


def ports(values):
    if (not isinstance(values, list) or not 1 <= len(values) <= 2 or
            any(type(n) is not int or (n != 22 and not 1024 <= n <= 65535) for n in values)):
        raise ValueError('Ожидался порт SSH или два порта во время перехода')
    return sorted(set(values))


def rules(table):
    if not isinstance(table, dict) or len(table) > 18:
        raise ValueError('Некорректное число адресов')
    groups = {}
    seen = set()
    for value, numbers in table.items():
        ip = address(value)
        if ip in seen:
            raise ValueError('Повтор адреса')
        seen.add(ip)
        for port in ports(numbers):
            groups.setdefault(port, []).append(str(ip) + '/' + str(ip.max_prefixlen))
    result = []
    for port, ips in sorted(groups.items()):
        fingerprint = hashlib.sha256(','.join(sorted(ips)).encode()).hexdigest()[:16]
        result.append(dict(type='field', network='tcp', port=str(port), ip=sorted(ips),
                           outboundTag='direct', ruleTag=f'{PREFIX}{port}-{fingerprint}'))
    return result


def read(path=FILE):
    try:
        s = path.lstat()
        if path.is_symlink() or not path.is_file() or s.st_uid or s.st_mode & 0o022 or s.st_size > 8192:
            return []
        return rules(json.loads(path.read_bytes()))
    except (OSError, ValueError, TypeError):
        return []


def apply(config, extra, *, client=False):
    """Preserve system DNS, private-network and account denials."""
    rows = config['routing']['rules']
    kept = [r for r in rows if not r.get('ruleTag', '').startswith(PREFIX)]
    if not extra:
        if len(kept) != len(rows):
            rows[:] = kept
        return config
    if not any(o.get('tag') == 'direct' and o.get('protocol') == 'freedom'
               for o in config.get('outbounds', [])):
        raise ValueError('Нет прямого выхода')
    if client:
        pos = next((i for i, r in enumerate(kept) if not r.get('inboundTag')
                    and r.get('outboundTag') in ('direct', 'proxy')), len(kept))
    else:
        pos, = [i+1 for i, r in enumerate(kept) if r.get('outboundTag') == 'block'
                and 'geoip:private' in r.get('ip', []) and not r.get('user')
                and not r.get('inboundTag')]
        while pos < len(kept) and kept[pos].get('outboundTag') == 'block' and (
                kept[pos].get('protocol') == ['bittorrent'] or kept[pos].get('port') == '25,465,587'):
            pos += 1
        if any(r.get('ruleTag','').startswith('ip-seat-') for r in kept[pos:]):
            raise ValueError('Неверный приоритет ограничений')
    rows[:] = kept[:pos] + extra + kept[pos:]
    return config


def render(path=RUNTIME):
    # Runs as the service user before Xray starts, on a disposable config only.
    if not path.exists():
        return
    if path.is_symlink() or not path.is_file():
        raise ValueError('Invalid runtime file')
    before = path.read_bytes()
    config = json.loads(before)
    extra = read()
    if not extra:
        return
    apply(config, extra)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(json.dumps(config, ensure_ascii=False).encode())
    os.replace(f.name, path)


if __name__ == '__main__':
    render()
