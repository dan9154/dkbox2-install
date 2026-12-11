#!/usr/bin/env python3
"""Move the project Nginx web ban from server scope to ordinary web locations."""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import pathlib
import subprocess
import tempfile


SERVER = pathlib.Path('/etc/nginx/dkbox-web-guard/server.conf')
SERVICES = pathlib.Path('/etc/nginx/conf.d/20-dkbox-services.conf')
TRANSACTION = pathlib.Path('/var/lib/dkbox-guard/web-scope-migration-20261120')
BAN = 'if ($dkbox_guard_web_banned) { return 403; }'


def candidate(server: str, services: str) -> tuple[str, str]:
    if server.count(BAN) != 1 or services.count('    location / {\n') < 1:
        raise ValueError('ожидаемый веб-бан или обычные веб-маршруты не найдены')
    new_server = server.replace(BAN + '\n', '', 1)
    new_server = new_server.replace(
        '# Web-only bans; VPN stream is outside this server.',
        '# Scanner paths only; web bans live in ordinary web locations.',
        1,
    )
    new_services = services.replace('    location / {\n',
                                    '    location / {\n        ' + BAN + '\n')
    return new_server, exempt_subscription(new_services)


def exempt_subscription(config: str) -> str:
    """Exclude only the DKBOX subscription virtual host, not scanner detection."""
    return re.sub(r'server \{\n.*?\n\}',
                  lambda m: m[0].replace(BAN, '')
                  if 'proxy_pass $dkbox_subscription_backend;' in m[0] else m[0],
                  config, flags=re.S)


def atomic(path: pathlib.Path, data: bytes) -> None:
    with tempfile.NamedTemporaryFile('wb', dir=path.parent, prefix='.web-scope-', delete=False) as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
        temporary = pathlib.Path(stream.name)
    os.chmod(temporary, path.stat().st_mode & 0o777)
    os.replace(temporary, path)


def nginx_check_reload() -> None:
    subprocess.run(['/usr/sbin/nginx', '-t'], check=True, capture_output=True, timeout=15)
    subprocess.run(['/bin/systemctl', 'reload', 'nginx'], check=True, capture_output=True, timeout=15)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('plan', 'prepare', 'apply', 'rollback', 'commit'))
    action = parser.parse_args().action
    if action in {'plan', 'prepare'}:
        server, services = SERVER.read_text(), SERVICES.read_text()
        new_server, new_services = candidate(server, services)
        if action == 'plan':
            for name, before, after in ((str(SERVER), server, new_server),
                                        (str(SERVICES), services, new_services)):
                print(''.join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                                   fromfile=name + ' before', tofile=name + ' after')))
            return 0
        TRANSACTION.mkdir(parents=True, exist_ok=False)
        (TRANSACTION / 'server.before').write_text(server)
        (TRANSACTION / 'services.before').write_text(services)
        (TRANSACTION / 'server.after').write_text(new_server)
        (TRANSACTION / 'services.after').write_text(new_services)
        print(json.dumps({'prepared': str(TRANSACTION), 'rollback': True}))
        return 0
    if action == 'rollback':
        if (TRANSACTION / 'committed').exists():
            print(json.dumps({'rollback': 'committed-noop'}))
            return 0
        for path, name in ((SERVER, 'server'), (SERVICES, 'services')):
            atomic(path, (TRANSACTION / (name + '.before')).read_bytes())
        nginx_check_reload()
        print(json.dumps({'rollback': 'restored'}))
        return 0
    if action == 'commit':
        if SERVER.read_text() != (TRANSACTION / 'server.after').read_text() or \
                SERVICES.read_text() != (TRANSACTION / 'services.after').read_text():
            raise ValueError('текущий Nginx не совпадает с проверенным планом')
        (TRANSACTION / 'committed').write_text('yes\n')
        print(json.dumps({'committed': True}))
        return 0
    if SERVER.read_text() != (TRANSACTION / 'server.before').read_text() or \
            SERVICES.read_text() != (TRANSACTION / 'services.before').read_text():
        raise ValueError('конфигурация изменилась после создания плана')
    try:
        atomic(SERVER, (TRANSACTION / 'server.after').read_bytes())
        atomic(SERVICES, (TRANSACTION / 'services.after').read_bytes())
        nginx_check_reload()
    except Exception:
        for path, name in ((SERVER, 'server'), (SERVICES, 'services')):
            atomic(path, (TRANSACTION / (name + '.before')).read_bytes())
        nginx_check_reload()
        raise
    print(json.dumps({'applied': True, 'rollback': 'armed-externally'}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
