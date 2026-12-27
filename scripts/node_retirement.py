"""Conservative node retirement inventory. Never deletes credentials or services.

Removal is intentionally gated on an empty dependency report from every peer.
Unknown, missing or unsupported inventory is a blocker, not an empty result.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid
import peer_registration as peer
import native_transaction as tx

ROLE = Path('/etc/dkbox2/management.json')
ARCHIVE = Path('/var/lib/dkbox2/node-retirement')
PATTERNS = (
    'etc/dkbox-xray/*.json', 'etc/dkbox2/*.json',
    'etc/dkbox2-*/*.json', 'var/lib/dkbox2/users/*.json',
    'var/lib/dkbox2/users/catalog/*client.json',
    'var/lib/dkbox2/chain-management/*/state.json',
    'var/lib/dkbox2/relay-management/*/state.json',
    'var/lib/dkbox2/warp*/*.json', 'var/lib/dkbox-warp*/*.json',
    'var/lib/dkbox2/warp-slots/*/config.json',
    'var/lib/dkbox2/dns-devices/registry.json',
    'var/lib/dkbox2/subscriber-dns/*/state.json',
    'etc/nginx/sites-enabled/*', 'etc/nginx/conf.d/*',
    'opt/lampac/init.conf', 'opt/lampac/users.json',
)


def validate_identity(value):
    if not isinstance(value, dict) or not {'node', 'ipv4', 'site', 'address'} <= value.keys():
        raise ValueError('Неполная идентичность ноды')
    peer.identifier(value['node'])
    import ipaddress
    ipaddress.IPv4Address(value['ipv4'])
    if set(value) - {'node', 'ipv4', 'site', 'address', 'dns_host', 'role', 'primary', 'backend', 'ipv6', 'country_code'}:
        raise ValueError('Неизвестные поля идентичности')
    if 'country_code' in value and (not isinstance(value['country_code'], str)
                                    or not re.fullmatch('[A-Z]{2}', value['country_code'])):
        raise ValueError('Некорректный код страны')
    if not isinstance(value.get('ipv6', []), list) or len(value.get('ipv6', [])) > 32:
        raise ValueError('Некорректный список IPv6')
    for address in value.get('ipv6', []):
        ipaddress.IPv6Address(address)
    for key in ('site', 'address', 'dns_host'):
        if key in value and (not isinstance(value[key], str) or not re.fullmatch(r'[a-zA-Z0-9.-]{1,253}', value[key])):
            raise ValueError('Некорректное имя сервера')
    return value


def aliases(data):
    """Only exact, single-name Host blocks can be detached safely."""
    found = {}
    current = None
    for line in data.decode().splitlines(keepends=True):
        parts = line.split('#', 1)[0].split()
        if parts and parts[0].lower() in ('include', 'match'):
            raise ValueError('SSH Include/Match требует отдельной проверки')
        if parts and parts[0].lower() == 'host':
            if len(parts) != 2 or not re.fullmatch(r'dkbox2-[a-z][a-z0-9-]{0,20}', parts[1]):
                raise ValueError('Неоднозначный SSH Host; удаление запрещено')
            current = parts[1][7:]
            if current in found:
                raise ValueError('Повторяющийся SSH Host')
            found[current] = ''
        if current:
            found[current] += line
        elif parts:
            raise ValueError('Глобальные SSH-настройки требуют отдельной проверки')
    return found


def scan(identity, root=Path('/')):
    """Bounded read-only scan; returns paths/counts/hashes, never config values."""
    identity = validate_identity(identity)
    local = json.loads((root / 'etc/dkbox2/management.json').read_text())['node']
    own = local == identity['node']
    values = {identity[k].lower() for k in ('node', 'ipv4', 'site', 'address', 'dns_host') if identity.get(k)}
    values.update(address.lower() for address in identity.get('ipv6', []))
    matcher = re.compile(r'(?<![a-z0-9])(?:' + '|'.join(re.escape(v) for v in sorted(values, key=len, reverse=True)) + r')(?![a-z0-9])', re.I)
    files = sorted({p for pattern in PATTERNS for p in root.glob(pattern) if p.is_file() or p.is_symlink()})
    required = [root / 'etc/dkbox-xray/server.json', root / 'etc/dkbox2/management.json']
    problems = [{'path': str(p.relative_to(root)), 'reason': 'Нет обязательного источника'} for p in required if not p.is_file()]
    dependencies = []
    historical = []
    unit_text = '\n'.join(p.read_text(errors='replace') for pattern in
        ('etc/systemd/system/*.service','etc/systemd/system/*.service.d/*.conf')
        for p in root.glob(pattern) if p.is_file())
    hashes = []
    for path in files:
        relative = str(path.relative_to(root))
        if relative == 'etc/dkbox2/management.json':
            continue
        try:
            if path.stat().st_size > 8 * 1024 * 1024:
                raise ValueError('Слишком большой источник')
            raw = path.read_bytes()
            hashes.append((relative, tx.digest(raw)))
            text = raw.decode('utf-8')
            if ('/dkbox-warp-tests/' in '/'+relative and
                    (path.name.startswith('before-') or '.before-' in path.name) and
                    '/'+relative not in unit_text):
                historical.append(relative)
                continue
            if path.suffix == '.json':
                data = json.loads(text)
                if '/subscriber-dns/' in relative and data.get('state') in ('revoked','rolled_back'):
                    historical.append(relative)
                    continue
                if relative == 'var/lib/dkbox2/warp-interhop-tests/receipt.json' and data.get('state') in ('accepted','rolled_back'):
                    historical.append(relative)
                    continue
                # Completed rollback history is not a live dependency.
                if '/chain-management/' in relative or '/relay-management/' in relative:
                    if data.get('state') in ('removed', 'rolled_back'):
                        continue
                if relative == 'etc/dkbox-xray/server.json' and own:
                    entries = data.get('inbounds', [])
                    if entries:
                        dependencies.append({'path': relative, 'reason': 'Входы Xray на удаляемой ноде', 'count': len(entries)})
            count = len(matcher.findall(text))
            if count:
                dependencies.append({'path': relative, 'reason': 'Ссылки на ноду / её адреса', 'count': count})
            elif own and relative != 'etc/dkbox-xray/server.json' and relative.startswith(('etc/dkbox-xray/', 'etc/dkbox2-dns/', 'etc/dkbox2-torrserver/', 'etc/dkbox2-mtproto/', 'var/lib/dkbox2/users/', 'opt/lampac/')):
                dependencies.append({'path': relative, 'reason': 'Локальная конфигурация требует вывода из эксплуатации', 'count': 1})
        except (OSError, ValueError, UnicodeError):
            problems.append({'path': relative, 'reason': 'Источник не удалось полностью проверить'})
    # External DNS, clients and unregistered servers cannot be inferred locally.
    return {'version': 1, 'node': local, 'at': time.time(), 'dependencies': dependencies, 'historical':historical,
            'problems': problems, 'fingerprint': tx.digest(json.dumps(hashes).encode()),
            'scope': 'local DKBOX configuration references; not external DNS or offline clients'}


def rpc(node, action, params=None):
    result = subprocess.run(['ssh', '-F', str(peer.SSH_CONFIG), '-o', 'BatchMode=yes',
                             '-o', 'ConnectTimeout=8', 'dkbox2-' + peer.identifier(node), 'control'],
                            input=json.dumps({'action': action, 'params': params or {}}),
                            capture_output=True, text=True, timeout=60)
    if result.returncode or len(result.stdout) > 1024 * 1024:
        raise ValueError('Нода недоступна или ответ слишком большой')
    outer = json.loads(result.stdout)
    if outer.get('ok') is not True:
        raise ValueError('Нода не поддерживает проверку вывода')
    return json.loads(outer['output'])


def plan(node, retiring=False):
    node = peer.identifier(node)
    role = json.loads(ROLE.read_text())
    if role['role'] != 'primary' or node in (role['node'], role['primary']):
        raise ValueError('Главную ноду нельзя удалить этим мастером')
    original = peer.SSH_CONFIG.read_bytes()
    nodes = aliases(original)
    if node not in nodes:
        raise ValueError('Нода не зарегистрирована')
    cache = ARCHIVE/'identities'/(node+'.json')
    try:
        identity = validate_identity(rpc(node, 'node-identity'))
        if retiring:
            cache.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            tx.atomic(cache,json.dumps({'identity':identity,'ssh_hash':tx.digest(original)}).encode())
    except (ValueError,OSError,subprocess.SubprocessError):
        if not retiring or not cache.exists():raise
        cached=json.loads(cache.read_text())
        if cached['ssh_hash']!=tx.digest(original):raise ValueError('Реестр изменился; идентичность недоступной ноды требует проверки')
        identity=validate_identity(cached['identity'])
    if identity['node'] != node or identity.get('primary') != role['node']:
        raise ValueError('Идентичность ноды не совпадает с реестром')
    reports = [scan(identity)]
    if 'ipv6' not in identity:
        reports[0]['problems'].append({'path': '', 'reason': 'Нода не предоставила перечень IPv6; обновите компонент проверки'})
    for name in sorted(nodes):
        if retiring and name==node:continue
        try:
            report = rpc(name, 'node-retirement-scan', {'identity': identity})
            if report.get('node') != name or report.get('version') != 1:
                raise ValueError('Неверная версия или идентичность отчёта')
            if not isinstance(report.get('dependencies'), list) or not isinstance(report.get('problems'), list) or not re.fullmatch('[a-f0-9]{64}', report.get('fingerprint', '')):
                raise ValueError('Неполный отчёт')
            if not 0 <= time.time() - report['at'] <= 120:
                raise ValueError('Устаревший отчёт или часы ноды не синхронизированы')
            reports.append(report)
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
            reports.append({'node': name, 'dependencies': [], 'problems': [{'path': '', 'reason': 'Нет подтверждённого свежего отчёта'}]})
    result = {'node': node, 'at': time.time(), 'ssh_hash': tx.digest(original), 'reports': reports,
              'blocked': any(r['dependencies'] or r['problems'] for r in reports),
              'external_review_required': True}
    stable = {'node': node, 'ssh_hash': result['ssh_hash'], 'reports': [{k: v for k, v in r.items() if k != 'at'} for r in reports]}
    result['fingerprint'] = tx.digest(json.dumps(stable, sort_keys=True).encode())
    return result


def detach(node, expected, external_review=False, backup_sha256=None):
    """Remove only a dependency-free management registration. Keys stay intact."""
    if not external_review:
        raise ValueError('Нужна проверка внешних DNS-записей, клиентов и резервов')
    with peer.locked():
        if backup_sha256 is not None and not re.fullmatch('[a-f0-9]{64}',backup_sha256):raise ValueError('Нужен SHA256 проверенного архива уходящей VPS')
        current = plan(node,retiring=True) if backup_sha256 is not None else plan(node)
        if current['blocked']:
            raise ValueError('Сначала устраните зависимости и неизвестные состояния')
        if current['fingerprint'] != expected:
            raise ValueError('Данные изменились; повторите предпросмотр')
        before = peer.SSH_CONFIG.read_bytes()
        block = aliases(before)[node].encode()
        after = before.replace(block, b'', 1)
        if node in aliases(after) or tx.digest(before) != current['ssh_hash']:
            raise ValueError('Реестр изменился; удаление отменено')
        ARCHIVE.mkdir(parents=True, exist_ok=True, mode=0o700)
        folder = ARCHIVE / uuid.uuid4().hex
        folder.mkdir(mode=0o700)
        tx.atomic(folder / 'before', before)
        tx.atomic(folder / 'after', after)
        state = {'node': node, 'state': 'prepared', 'before': tx.digest(before), 'after': tx.digest(after), 'at': time.time(), 'plan': current, 'verified_archive_sha256':backup_sha256}
        tx.atomic(folder / 'state.json', json.dumps(state).encode())
        peer.audit('node-detach-prepared', {'node': node, 'operation': folder.name})
        if peer.SSH_CONFIG.read_bytes() != before:
            raise ValueError('Реестр изменился; удаление отменено')
        try:
            tx.atomic(peer.SSH_CONFIG, after, peer.SSH_CONFIG.stat())
            if peer.SSH_CONFIG.read_bytes() != after:
                raise ValueError('Не подтверждена запись реестра')
            state['state'] = 'detached'
            tx.atomic(folder / 'state.json', json.dumps(state).encode())
            peer.audit('node-detached', {'node': node, 'operation': folder.name})
        except BaseException:
            if peer.SSH_CONFIG.read_bytes() == after:
                tx.atomic(peer.SSH_CONFIG, before, peer.SSH_CONFIG.stat())
            raise
        return folder.name


def restore(operation):
    if not re.fullmatch('[a-f0-9]{32}', operation):
        raise ValueError('Некорректный архив')
    with peer.locked():
        folder = ARCHIVE / operation
        state = json.loads((folder / 'state.json').read_text())
        before = (folder / 'before').read_bytes()
        current = peer.SSH_CONFIG.read_bytes()
        if tx.digest(before) != state['before'] or tx.digest(current) not in (state['before'], state['after']):
            raise ValueError('Архив повреждён или реестр изменён; автоматический откат запрещён')
        tx.atomic(peer.SSH_CONFIG, before, peer.SSH_CONFIG.stat())
        state['state'] = 'restored'
        tx.atomic(folder / 'state.json', json.dumps(state).encode())
        peer.audit('node-registration-restored', {'node': state['node'], 'operation': operation})
        return state['node']


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--identity', required=True)
    args = parser.parse_args()
    print(json.dumps(scan(json.loads(args.identity)), ensure_ascii=False))
