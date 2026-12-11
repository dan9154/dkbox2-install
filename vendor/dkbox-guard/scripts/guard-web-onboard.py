#!/usr/bin/env python3
"""Add the scoped web scanner jail to an existing DKBOX node.

The independent systemd timer can restore the exact files if confirmation
does not arrive. This tool never edits a firewall or a VLESS location.
"""

from __future__ import annotations

import argparse
import base64
import difflib
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = pathlib.Path('/etc/nginx/conf.d/20-dkbox-services.conf')
MANIFEST = pathlib.Path('/var/lib/dkbox-guard/web-onboard.json')
BAN = 'if ($dkbox_guard_web_banned) { return 403; }'
UNIT = 'dkbox-guard-web-onboard-rollback'
FILES = {
    '/etc/nginx/conf.d/10-dkbox-web-guard-zone.conf': 'templates/nginx/dkbox-web-guard-zone.conf',
    '/etc/nginx/conf.d/11-dkbox-guard-geo.conf': 'templates/nginx/dkbox-guard-geo.conf',
    '/etc/nginx/dkbox-web-guard/server.conf': 'templates/nginx/dkbox-web-guard-server.conf',
    '/etc/fail2ban/filter.d/dkbox-nginx-scanner.conf': 'templates/fail2ban/dkbox-nginx-scanner.conf',
    '/etc/fail2ban/action.d/dkbox-nginx-only.conf': 'templates/fail2ban/dkbox-nginx-only.conf',
    '/etc/fail2ban/jail.d/dkbox-nginx-scanner.local': 'templates/fail2ban/dkbox-nginx-scanner.local',
    '/usr/local/sbin/dkbox-nginx-ban.py': 'scripts/dkbox-nginx-ban.py',
}
EMPTY = {
    '/etc/nginx/dkbox-web-guard/blocked.map': b'',
    '/etc/nginx/dkbox-web-guard/blocked.json': b'[]\n',
    '/var/log/nginx/dkbox-scanners.log': b'',
}


def run(*args: str, timeout: int = 25) -> str:
    value = subprocess.run(args, check=True, capture_output=True, text=True, timeout=timeout)
    return value.stdout


def candidate_services(before: str) -> str:
    if BAN in before or 'dkbox-web-guard/server.conf' in before:
        raise ValueError('веб-правило уже есть: требуется отдельная проверка существующей конфигурации')
    if before.count('    real_ip_header proxy_protocol;\n') != 4:
        raise ValueError('ожидались четыре HTTPS-сервера DKBOX с PROXY protocol')
    if before.count('    location / {\n') != 4:
        raise ValueError('ожидались четыре обычных веб-маршрута')
    # The include contains scanner paths only. The ban belongs to ordinary
    # website routes, never to the server scope or VLESS transport includes.
    result = (before.replace('    real_ip_header proxy_protocol;\n',
                           '    real_ip_header proxy_protocol;\n'
                           '    include /etc/nginx/dkbox-web-guard/server.conf;\n')
                  .replace('    location / {\n', '    location / {\n        ' + BAN + '\n'))
    return re.sub(r'server \{\n.*?\n\}',
                  lambda m: m[0].replace(BAN, '')
                  if 'proxy_pass $dkbox_subscription_backend;' in m[0] else m[0],
                  result, flags=re.S)


def expected() -> dict[str, bytes]:
    services = SERVICES.read_text(encoding='utf-8')
    result = {str(SERVICES): candidate_services(services).encode('utf-8')}
    result.update({path: (ROOT / source).read_bytes() for path, source in FILES.items()})
    result.update(EMPTY)
    if BAN.encode() in result['/etc/nginx/dkbox-web-guard/server.conf']:
        raise ValueError('веб-бан в серверном include затронет VLESS')
    return result


def inventory() -> dict:
    after = expected()
    records = {}
    for name, content in after.items():
        path = pathlib.Path(name)
        old = path.read_bytes() if path.is_file() else None
        if name != str(SERVICES) and old is not None:
            raise ValueError(f'файл уже существует; не перезаписываю: {name}')
        records[name] = {
            'before': None if old is None else base64.b64encode(old).decode('ascii'),
            'after': base64.b64encode(content).decode('ascii'),
            'sha256': hashlib.sha256(content).hexdigest(),
            'mode': (old and (path.stat().st_mode & 0o777)) if old is not None else
                    0o755 if name.endswith('dkbox-nginx-ban.py') else
                    0o640 if name.endswith(('.map', '.json')) else 0o644,
        }
    return {'schema_version': 1, 'operation': 'web-onboard', 'committed': False,
            'records': records}


def plan() -> dict:
    manifest = inventory()
    before = SERVICES.read_text(encoding='utf-8')
    after = base64.b64decode(manifest['records'][str(SERVICES)]['after']).decode('utf-8')
    diff = ''.join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                        fromfile=str(SERVICES) + ' before',
                                        tofile=str(SERVICES) + ' after'))
    return {'files_created': [name for name in manifest['records'] if name != str(SERVICES)],
            'nginx_diff': diff, 'firewall_changes': False, 'vless_locations_changed': False,
            'rollback_seconds': 180}


def atomic(path: pathlib.Path, content: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('wb', dir=path.parent, prefix='.guard-web-', delete=False) as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
        temporary = pathlib.Path(stream.name)
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def decode(value: str | None) -> bytes | None:
    return None if value is None else base64.b64decode(value, validate=True)


def bans() -> dict[str, set[str]]:
    status = run('/usr/bin/fail2ban-client', 'status')
    match = re.search(r'Jail list:\s*([^\n]+)', status)
    if match is None:
        raise ValueError('Fail2Ban не сообщил список действующих правил')
    result = {}
    for jail in (item.strip() for item in match.group(1).split(',')):
        if not jail:
            continue
        details = run('/usr/bin/fail2ban-client', 'status', jail)
        listed = re.search(r'Banned IP list:\s*([^\n]*)', details)
        if listed is None:
            raise ValueError(f'Fail2Ban не сообщил баны для {jail}')
        result[jail] = set(listed.group(1).split())
    return result


def preserve_bans(before: dict[str, set[str]]) -> None:
    after = bans()
    for jail, addresses in before.items():
        if jail not in after:
            raise RuntimeError(f'после перезагрузки Fail2Ban исчезло правило {jail}')
        for address in sorted(addresses - after[jail]):
            run('/usr/bin/fail2ban-client', 'set', jail, 'banip', address)


def restore(manifest: dict) -> None:
    before_bans = bans()
    # Restore the service configuration first; then optional includes can go.
    names = [str(SERVICES), *(name for name in manifest['records'] if name != str(SERVICES))]
    for name in names:
        record = manifest['records'][name]
        path = pathlib.Path(name)
        old = decode(record['before'])
        if old is None:
            if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == record['sha256']:
                path.unlink()
        else:
            atomic(path, old, record['mode'])
    run('/usr/sbin/nginx', '-t')
    run('/bin/systemctl', 'reload', 'nginx')
    run('/usr/bin/fail2ban-client', '-t')
    run('/usr/bin/fail2ban-client', 'reload')
    preserve_bans(before_bans)


def rollback() -> dict:
    if not MANIFEST.is_file():
        return {'status': 'no-transaction'}
    manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
    if manifest.get('schema_version') != 1 or manifest.get('operation') != 'web-onboard':
        raise ValueError('неизвестный план отката')
    if manifest.get('committed'):
        return {'status': 'committed-noop'}
    restore(manifest)
    return {'status': 'restored'}


def apply() -> dict:
    if os.geteuid() != 0:
        raise ValueError('нужен root')
    if MANIFEST.exists():
        raise ValueError('уже есть незавершённый или выполненный план')
    manifest = inventory()
    before_bans = bans()
    # Store the complete, fsynced rollback plan before the independent timer.
    atomic(MANIFEST, (json.dumps(manifest, sort_keys=True) + '\n').encode(), 0o600)
    try:
        run('/bin/systemd-run', '--unit=' + UNIT, '--on-active=180s',
            '/usr/bin/python3', str(pathlib.Path(__file__).resolve()), 'rollback')
        for name, record in manifest['records'].items():
            atomic(pathlib.Path(name), decode(record['after']), record['mode'])
        run('/usr/sbin/nginx', '-t')
        run('/usr/bin/fail2ban-client', '-t')
        run('/bin/systemctl', 'reload', 'nginx')
        run('/usr/bin/fail2ban-client', 'reload')
        run('/usr/bin/fail2ban-client', 'status', 'dkbox-nginx-scanner')
        preserve_bans(before_bans)
        if run('/bin/systemctl', 'is-active', 'nginx').strip() != 'active':
            raise RuntimeError('Nginx неактивен')
        return {'applied': True, 'rollback_armed': True, 'verify_then_commit': True}
    except Exception:
        restore(manifest)
        raise


def commit() -> dict:
    manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
    if manifest.get('committed'):
        return {'committed': True}
    mutable = set(EMPTY)
    if any(hashlib.sha256(pathlib.Path(name).read_bytes()).hexdigest() != record['sha256']
           for name, record in manifest['records'].items() if name not in mutable):
        raise ValueError('файлы изменились после применения')
    run('/usr/sbin/nginx', '-t')
    run('/usr/bin/fail2ban-client', 'status', 'dkbox-nginx-scanner')
    manifest['committed'] = True
    atomic(MANIFEST, (json.dumps(manifest, sort_keys=True) + '\n').encode(), 0o600)
    run('/bin/systemctl', 'stop', UNIT + '.timer')
    return {'committed': True}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('plan', 'apply', 'rollback', 'commit'))
    action = parser.parse_args().action
    result = {'plan': plan, 'apply': apply, 'rollback': rollback, 'commit': commit}[action]()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print('Guard: операция остановлена: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
