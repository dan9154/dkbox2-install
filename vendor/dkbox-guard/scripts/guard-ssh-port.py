#!/usr/bin/env python3
"""SSH port migration shared by DKBOX and standalone Guard.

Stage keeps the old listener. One confirmation over the new port closes the
old listener with independent rollback armed throughout application.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import uuid


POLICY = pathlib.Path('/etc/dkbox-guard/policy.json')
SSH_DROPIN = pathlib.Path('/etc/ssh/sshd_config.d/00-dkbox-ssh-port.conf')
SOCKET_DROPIN = pathlib.Path('/etc/systemd/system/ssh.socket.d/dkbox-port.conf')
F2B_DROPIN = pathlib.Path('/etc/fail2ban/jail.d/zz-dkbox-guard.local')
ROOT = pathlib.Path('/var/lib/dkbox-guard/ssh-port')
SELF = pathlib.Path('/usr/local/lib/dkbox-guard/guard-ssh-port.py')
PATHS = (POLICY, SSH_DROPIN, SOCKET_DROPIN, F2B_DROPIN)


def run(*args: str, check: bool = True) -> str:
    result = subprocess.run(args, capture_output=True, text=True, timeout=35)
    if check and result.returncode:
        raise RuntimeError(f'{args[0]}: {(result.stderr or result.stdout).strip()}')
    return result.stdout.strip()


def write(path: pathlib.Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
        temporary = pathlib.Path(stream.name)
    temporary.chmod(0o600)
    os.replace(temporary, path)


def encoded(data: bytes | None) -> str | None:
    return None if data is None else base64.b64encode(data).decode('ascii')


def current_files() -> dict[str, bytes | None]:
    return {str(path): path.read_bytes() if path.is_file() else None for path in PATHS}


def policy_ports(value: dict) -> list[int]:
    return sorted({int(port) for service in value['services'] if service['id'] == 'ssh'
                   and service['enabled'] for port in service['ports']})


def connected_port() -> int | None:
    parts = os.environ.get('SSH_CONNECTION', '').split()
    return int(parts[3]) if len(parts) == 4 and parts[3].isdigit() else None


def connection_id() -> str:
    return os.environ.get('SSH_CONNECTION', '')


def listener_ports() -> set[int]:
    output = run('ss', '-H', '-ltn')
    ports = set()
    for line in output.splitlines():
        local = line.split()[3]
        port = local.rsplit(':', 1)[-1]
        if port.isdigit():
            ports.add(int(port))
    return ports


def unsupported_ssh_overrides() -> list[str]:
    files = [pathlib.Path('/etc/ssh/sshd_config'),
             *pathlib.Path('/etc/ssh/sshd_config.d').glob('*.conf')]
    found = []
    for path in files:
        if path == SSH_DROPIN or not path.is_file():
            continue
        for line in path.read_text(errors='replace').splitlines():
            if re.match(r'^\s*(Port|ListenAddress)\s+', line, re.I):
                found.append(str(path))
                break
    return found


def status() -> dict:
    value = json.loads(POLICY.read_text())
    effective = [int(match) for match in re.findall(r'^port\s+(\d+)$',
                  run('sshd', '-T'), re.M)]
    stage_path = ROOT / 'stage.json'
    pending_path = ROOT / 'pending.json'
    return {'configured_ports': policy_ports(value), 'sshd_ports': sorted(set(effective)),
            'listening_ports': sorted(set(effective) & listener_ports()),
            'connected_port': connected_port(),
            'stage': json.loads(stage_path.read_text()) if stage_path.is_file() else None,
            'pending': json.loads(pending_path.read_text()) if pending_path.is_file() else None}


def candidate(ports: list[int], before: dict[str, bytes | None],
              socket_mode: bool = True) -> dict[str, bytes]:
    value = json.loads(before[str(POLICY)])
    ssh = [service for service in value['services'] if service['id'] == 'ssh' and service['enabled']]
    if len(ssh) != 1:
        raise ValueError('В политике Guard должна быть одна включённая служба SSH')
    ssh[0]['ports'] = ports
    f2b = (before[str(F2B_DROPIN)] or b'[sshd]\n').decode('utf-8')
    if re.search(r'^\[(?!sshd\])[^]]+\]\s*$', f2b, re.M):
        raise RuntimeError('Файл Guard содержит другие правила Fail2Ban; автоматическая правка порта остановлена')
    if not re.search(r'^\[sshd\]\s*$', f2b, re.M):
        f2b += '\n[sshd]\n'
    if re.search(r'^\s*port\s*=.*$', f2b, re.M):
        f2b = re.sub(r'^\s*port\s*=.*$', 'port = ' + ','.join(map(str, ports)), f2b,
                     count=1, flags=re.M)
    else:
        f2b += 'port = ' + ','.join(map(str, ports)) + '\n'
    changed = {
        str(POLICY): (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode(),
        str(SSH_DROPIN): ('# DKBOX Guard managed SSH ports\n' +
                          ''.join(f'Port {port}\n' for port in ports)).encode(),
        str(F2B_DROPIN): f2b.encode(),
    }
    if socket_mode:
        changed[str(SOCKET_DROPIN)] = ('[Socket]\nListenStream=\nBindIPv6Only=ipv6-only\n' +
            ''.join(f'ListenStream=0.0.0.0:{port}\nListenStream=[::]:{port}\n'
                    for port in ports)).encode()
    return changed


def firewall_backend() -> str:
    """Never add an accept rule ahead of Guard bans or enable a second firewall.

    The native layout uses default-accept input chains and address-scoped bans.
    Unknown chains/default-deny require a dedicated adapter, not an unsafe bypass.
    New-session confirmation still verifies the provider firewall and real path.
    """
    if shutil.which('ufw') and run('ufw', 'status').startswith('Status: active'):
        return 'ufw'
    if not shutil.which('nft'):
        raise RuntimeError('Не найден поддерживаемый firewall: UFW или nftables')
    ruleset = json.loads(run('nft', '-j', 'list', 'ruleset'))
    expected = {('inet', 'dkbox_guard', 'input'),
                ('inet', 'f2b-table', 'f2b-chain'),
                ('inet', 'dkbox_ts_local', 'input')}
    found = set()
    for item in ruleset.get('nftables', []):
        chain = item.get('chain', {})
        if chain.get('hook') not in {'input', 'prerouting', 'ingress'}:
            continue
        key = (chain.get('family'), chain.get('table'), chain.get('name'))
        if key not in expected or chain.get('hook') != 'input' or chain.get('policy') != 'accept':
            raise RuntimeError('Неизвестная или закрывающая входящие порты цепочка nftables; автоматическая смена остановлена')
        found.add(key)
    if ('inet', 'dkbox_guard', 'input') not in found:
        raise RuntimeError('Не подтверждена входная цепочка DKBOX Guard')
    return 'nftables-native'


def ssh_ban_action() -> str:
    actions = [name.strip() for name in run('fail2ban-client', 'get', 'sshd', 'actions').splitlines()[1:] if name.strip()]
    if len(actions) != 1 or actions[0] not in {'nftables', 'nftables-multiport'}:
        raise RuntimeError('Для смены порта нужен проверенный SSH-бан Fail2Ban nftables или nftables-multiport')
    return actions[0]


def plan(new_port: int) -> dict:
    if not 1024 <= new_port <= 65535:
        raise ValueError('Выберите TCP-порт от 1024 до 65535')
    state = status()
    current = state['configured_ports']
    if len(current) != 1 or state['sshd_ports'] != current or current[0] not in state['listening_ports']:
        raise RuntimeError('Порт SSH, политика Guard и работающий сервер расходятся; изменение остановлено')
    if new_port == current[0]:
        raise ValueError(f'SSH уже использует порт {new_port}. Выберите другой порт.')
    if new_port in listener_ports():
        raise ValueError(f'TCP-порт {new_port} занят: уже используется службой на сервере. '
                         'Выберите другой порт. Настройки не изменены.')
    if state['stage'] or state['pending'] or unsupported_ssh_overrides():
        raise RuntimeError('Найдены незавершённый переход или другие настройки порта SSH')
    backend = firewall_backend()
    ssh_ban_action()
    socket_mode = run('systemctl', 'is-enabled', 'ssh.socket', check=False) == 'enabled'
    if socket_mode and run('systemctl', 'is-active', 'ssh.socket') != 'active':
        raise RuntimeError('ssh.socket включён, но сейчас не работает')
    if not socket_mode and run('systemctl', 'is-active', 'ssh.service') != 'active':
        raise RuntimeError('SSH-служба не работает')
    old = current[0]
    return {'old_port': old, 'new_port': new_port, 'socket_mode': socket_mode, 'firewall_backend': backend,
            'changes': [f"SSH{' и systemd socket' if socket_mode else ''}: {old} → {old}, {new_port}",
                        (f'UFW: разрешить TCP/{new_port}; старое правило сохранить' if backend == 'ufw'
                         else 'nftables: текущая политика разрешает вход; адресные блокировки сохраняются, обходящих их разрешений не добавляем'),
                        f'Fail2Ban и Guard: защищать оба порта',
                        'Старый порт будет закрыт только после входа по новому',
                        'Обновите порт в Termius и учёте нод главного сервера; автоматической синхронизации клиентов нет'],
            'rollback': 'Независимый таймер 5 минут; исходные файлы сохранены',
            'plan_id': hashlib.sha256(POLICY.read_bytes() + str(new_port).encode() + backend.encode()).hexdigest()[:24]}


def arm(before: dict[str, bytes | None], changed: dict[str, bytes], phase: str,
        socket_mode: bool) -> tuple[str, str]:
    identifier = uuid.uuid4().hex
    unit = 'dkbox-ssh-port-rollback-' + identifier
    manifest = {'phase': phase, 'socket_mode': socket_mode,
                'before': {key: encoded(value) for key, value in before.items()},
                'candidate_hashes': {key: hashlib.sha256(value).hexdigest() for key, value in changed.items()},
                'committed': False}
    write(ROOT / (identifier + '.json'), (json.dumps(manifest) + '\n').encode())
    run('systemd-run', '--unit=' + unit, '--on-active=300s', '/usr/bin/python3',
        str(SELF), 'rollback', '--id', identifier)
    if run('systemctl', 'is-active', unit + '.timer') != 'active':
        raise RuntimeError('Независимый откат не запустился')
    return identifier, unit


def restore(identifier: str) -> dict:
    if not re.fullmatch(r'[0-9a-f]{32}', identifier):
        raise ValueError('Неверный номер отката')
    path = ROOT / (identifier + '.json')
    manifest = json.loads(path.read_text())
    if manifest['committed']:
        return {'restored': False, 'reason': 'уже подтверждено'}
    for filename, digest in manifest['candidate_hashes'].items():
        current = pathlib.Path(filename).read_bytes() if pathlib.Path(filename).is_file() else None
        previous = manifest['before'][filename]
        if current is not None and hashlib.sha256(current).hexdigest() != digest and encoded(current) != previous:
            raise RuntimeError('Файл изменён извне; автоматический откат не перезаписывает его: ' + filename)
    for filename in manifest['candidate_hashes']:
        original = manifest['before'][filename]
        target = pathlib.Path(filename)
        if original is None:
            target.unlink(missing_ok=True)
        else:
            write(target, base64.b64decode(original, validate=True))
    run('systemctl', 'daemon-reload')
    run('systemctl', 'reset-failed', 'ssh.service', 'ssh.socket')
    if manifest['socket_mode']:
        run('systemctl', 'restart', 'ssh.socket')
    run('systemctl', 'restart', 'ssh.service')
    run('fail2ban-client', 'reload', '--restart', 'sshd')
    run('/usr/local/bin/dkbox-guard', 'enforcement', '--action', 'sync')
    manifest['committed'] = True
    manifest['restored'] = True
    write(path, (json.dumps(manifest) + '\n').encode())
    pending = ROOT / 'pending.json'
    if pending.is_file() and json.loads(pending.read_text()).get('id') == identifier:
        pending.unlink()
    stage_path = ROOT / 'stage.json'
    if stage_path.is_file() and json.loads(stage_path.read_text()).get('id') == identifier:
        stage_path.unlink()
    return {'restored': True}


def apply_files(changed: dict[str, bytes], ports: list[int], socket_mode: bool) -> None:
    for filename, content in changed.items():
        write(pathlib.Path(filename), content)
    run('sshd', '-t')
    run('fail2ban-client', '-t')
    run('systemctl', 'daemon-reload')
    if socket_mode:
        run('systemctl', 'restart', 'ssh.socket')
    run('systemctl', 'restart', 'ssh.service')
    run('fail2ban-client', 'reload', '--restart', 'sshd')
    action = ssh_ban_action()
    f2b_ports = run('fail2ban-client', 'get', 'sshd', 'action', action, 'port')
    if {p.strip() for p in f2b_ports.split(',')} != {str(port) for port in ports}:
        raise RuntimeError('Fail2Ban не подхватил новые порты SSH')
    run('/usr/local/bin/dkbox-guard', 'validate-policy')
    run('/usr/local/bin/dkbox-guard', 'enforcement', '--action', 'sync')
    runtime = json.loads(run('/usr/local/bin/dkbox-guard', 'ssh-runtime'))
    if runtime.get('state') not in {'configured', 'kernel-rule'}:
        raise RuntimeError('Fail2Ban не подтвердил действие SSH-бана на новых портах: ' +
                           str(runtime.get('reason', 'неизвестная причина')))
    actual = status()
    if actual['configured_ports'] != ports or actual['sshd_ports'] != ports or not set(ports) <= set(actual['listening_ports']):
        raise RuntimeError('Новые порты не подтверждены работающим SSH')
    if run('systemctl', 'is-active', 'ssh.service', check=False) != 'active':
        raise RuntimeError('SSH-служба остановилась после смены порта')
    for port in ports:
        if not run('ssh-keyscan', '-T', '5', '-p', str(port), '127.0.0.1', check=False):
            raise RuntimeError(f'SSH не выдаёт ответ на порту {port}')


def commit(identifier: str) -> None:
    path = ROOT / (identifier + '.json')
    manifest = json.loads(path.read_text())
    manifest['committed'] = True
    write(path, (json.dumps(manifest) + '\n').encode())
    run('systemctl', 'stop', 'dkbox-ssh-port-rollback-' + identifier + '.timer')


def stage(new_port: int, plan_id: str) -> dict:
    proposed = plan(new_port)
    if proposed['plan_id'] != plan_id:
        raise RuntimeError('Настройки изменились; откройте новый план')
    old = proposed['old_port']
    before = current_files()
    socket_mode = proposed['socket_mode']
    ports = sorted([old, new_port])
    changed = candidate(ports, before, socket_mode)
    identifier, _ = arm(before, changed, 'stage', socket_mode)
    try:
        if proposed['firewall_backend'] == 'ufw':
            run('ufw', 'allow', str(new_port) + '/tcp', 'comment', 'DKBOX SSH migration')
        apply_files(changed, ports, socket_mode)
        write(ROOT / 'stage.json', (json.dumps({'old_port': old, 'new_port': new_port,
             'socket_mode': socket_mode, 'id': identifier}) + '\n').encode())
    except Exception:
        restore(identifier)
        raise
    return {'staged': True, 'old_port': old, 'new_port': new_port,
            'rollback_seconds': 300,
            'next': f'Откройте новую SSH-сессию на порту {new_port} за 5 минут; иначе старые настройки восстановятся автоматически.'}


def finalize() -> dict:
    state = status()
    step = state['stage']
    if not step or state['pending']:
        raise RuntimeError('Нет подготовленного перехода или завершение уже ожидает подтверждения')
    old, new = step['old_port'], step['new_port']
    if connected_port() != new:
        raise RuntimeError(f'Сначала подключитесь по SSH к порту {new}; старый порт пока доступен')
    if state['configured_ports'] != sorted([old, new]):
        raise RuntimeError('Настройки портов изменились; завершение остановлено')
    if run('systemctl', 'is-active', 'dkbox-ssh-port-rollback-' + step['id'] + '.timer',
           check=False) != 'active':
        raise RuntimeError('Таймер отката подготовительного этапа остановился; переход остановлен')
    before = current_files()
    socket_mode = step['socket_mode']
    changed = candidate([new], before, socket_mode)
    identifier, _ = arm(before, changed, 'finalize', socket_mode)
    try:
        apply_files(changed, [new], socket_mode)
        write(ROOT / 'pending.json', (json.dumps({'id': identifier, 'old_port': old,
             'new_port': new, 'finalize_connection': connection_id(),
             'expires_in_seconds': 300}) + '\n').encode())
        commit(step['id'])
    except Exception:
        restore(identifier)
        raise
    return {'pending_confirmation': True, 'new_port': new, 'rollback_seconds': 300,
            'next': 'Подтвердите переход в текущей SSH-сессии на новом порту.'}


def confirm() -> dict:
    # A new authenticated connection to the staged port is the administrator's
    # proof of reachability. Keep rollback armed while closing the old listener.
    if not (ROOT / 'pending.json').is_file():
        finalize()
    pending = json.loads((ROOT / 'pending.json').read_text())
    new = pending['new_port']
    if connected_port() != new:
        raise RuntimeError('Подтвердить можно только из SSH-сессии на новом порту')
    state = status()
    if state['configured_ports'] != [new] or state['sshd_ports'] != [new] or new not in state['listening_ports']:
        raise RuntimeError('Новый SSH-порт не подтверждён')
    commit(pending['id'])
    (ROOT / 'pending.json').unlink()
    (ROOT / 'stage.json').unlink()
    return {'confirmed': True, 'ssh_port': new,
            'note': 'Старый SSH-порт закрыт. Обновите порт в SSH-клиентах и учёте нод. Если использовался UFW, старое разрешение оставлено для проверки.'}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('status', 'plan', 'stage', 'finalize', 'confirm', 'rollback'))
    parser.add_argument('--port', type=int)
    parser.add_argument('--plan-id')
    parser.add_argument('--id')
    args = parser.parse_args()
    if os.name != 'posix' or os.geteuid() != 0:
        raise ValueError('Изменение SSH-порта доступно только root на Linux')
    result = {'status': status, 'plan': lambda: plan(args.port),
              'stage': lambda: stage(args.port, args.plan_id), 'finalize': finalize,
              'confirm': confirm, 'rollback': lambda: restore(args.id)}[args.action]()
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
