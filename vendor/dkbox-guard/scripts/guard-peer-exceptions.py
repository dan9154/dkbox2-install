#!/usr/bin/env python3
"""Keep registered management peers out of the SSH and web Fail2Ban jails."""

from __future__ import annotations

import argparse
import base64
import difflib
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import uuid


POLICY = pathlib.Path('/etc/dkbox-guard/policy.json')
# This file must sort after zz-dkbox-guard.local and
# zz-dkbox-guard-web.local; later Fail2Ban files override ignoreip.
CONFIG = pathlib.Path('/etc/fail2ban/jail.d/zzzz-dkbox-guard-peers.local')
MANIFEST = pathlib.Path('/var/lib/dkbox-guard/peer-exceptions-transaction.json')
UNIT = 'dkbox-guard-peer-exceptions-rollback'
JAILS = ('sshd', 'dkbox-nginx-scanner')


def run(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=25).stdout


def ignored(jail: str) -> set[str]:
    output = run('/usr/bin/fail2ban-client', 'get', jail, 'ignoreip')
    values = set()
    for part in re.findall(r'[0-9a-fA-F:.]+(?:/\d+)?', output):
        try:
            values.add(str(ipaddress.ip_network(part, strict=False)))
        except ValueError:
            pass
    return values


def banned(jail: str) -> set[str]:
    output = run('/usr/bin/fail2ban-client', 'status', jail)
    match = re.search(r'Banned IP list:\s*([^\n]*)', output)
    if match is None:
        raise ValueError(f'невозможно прочитать баны {jail}')
    return set(match.group(1).split())


def candidate_policy(peer_ip: str | None = None) -> tuple[dict, bytes, bytes]:
    original = POLICY.read_bytes()
    policy = json.loads(original)
    changed = False
    if peer_ip is not None:
        address = ipaddress.ip_address(peer_ip)
        if not address.is_global:
            raise ValueError('служебная нода должна иметь публичный IP')
        peer = str(ipaddress.ip_network(f'{address}/{address.max_prefixlen}'))
        current = policy['trusted']['management_cidrs']
        if peer not in current:
            policy['trusted']['management_cidrs'] = [*current, peer]
            changed = True
    updated = (json.dumps(policy, ensure_ascii=False, indent=2) + '\n').encode() if changed else original
    return policy, original, updated


def desired(policy: dict | None = None) -> tuple[bytes, dict[str, set[str]]]:
    policy = policy if policy is not None else candidate_policy()[0]
    management = {str(ipaddress.ip_network(v, strict=False))
                  for v in policy['trusted']['management_cidrs']}
    if not management:
        raise ValueError('в политике Guard нет адресов управляющих нод')
    peers = management | {str(ipaddress.ip_network(v, strict=False))
                          for v in policy['trusted'].get('allow_cidrs', [])}
    existing = {jail: ignored(jail) for jail in JAILS}
    lines = ['# Managed by DKBOX Guard: service peers and existing exclusions.']
    for jail in JAILS:
        values = sorted(existing[jail] | peers | {'127.0.0.0/8', '::1/128'})
        lines += [f'[{jail}]', 'ignoreip = ' + ' '.join(values), '']
    return ('\n'.join(lines) + '\n').encode(), existing


def plan(peer_ip: str | None = None) -> dict:
    policy, policy_before, policy_after = candidate_policy(peer_ip)
    content, existing = desired(policy)
    before = CONFIG.read_text(encoding='utf-8') if CONFIG.is_file() else ''
    return {'policy_diff': list(difflib.unified_diff(
                policy_before.decode().splitlines(), policy_after.decode().splitlines(),
                fromfile='политика сейчас', tofile='политика после', lineterm='')),
            'diff': list(difflib.unified_diff(before.splitlines(), content.decode().splitlines(),
                                              fromfile='сейчас', tofile='после', lineterm='')),
            'jails': list(JAILS), 'previous_exclusions': {j: sorted(v) for j, v in existing.items()},
            'firewall_changes': False, 'rollback_seconds': 120}


def atomic(path: pathlib.Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('wb', dir=path.parent, prefix='.guard-peers-', delete=False) as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
        temporary = pathlib.Path(stream.name)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def restore_bans(saved: dict[str, list[str]]) -> None:
    for jail, addresses in saved.items():
        missing = set(addresses) - banned(jail)
        for address in sorted(missing):
            run('/usr/bin/fail2ban-client', 'set', jail, 'banip', address)


def rollback() -> dict:
    if not MANIFEST.is_file():
        return {'status': 'no-transaction'}
    item = json.loads(MANIFEST.read_text(encoding='utf-8'))
    if item.get('schema_version') != 1 or item.get('operation') != 'peer-exceptions':
        raise ValueError('неизвестный план отката')
    if item.get('committed'):
        return {'status': 'committed-noop'}
    if item.get('rolled_back'):
        return {'status': 'already-restored'}
    old = item['before']
    previous_config = None if old is None else base64.b64decode(old, validate=True)
    current_config = CONFIG.read_bytes() if CONFIG.is_file() else None
    candidate_hash = item['candidate_sha256']
    candidate_present = current_config is not None and hashlib.sha256(current_config).hexdigest() == candidate_hash
    if current_config not in (previous_config, None) and not candidate_present:
        raise ValueError('конфигурация исключений изменена извне; автоматический откат остановлен')
    if previous_config is not None and current_config is None:
        raise ValueError('конфигурация исключений удалена извне; автоматический откат остановлен')
    original_policy = item.get('policy_before')
    if original_policy is not None:
        candidate_hash = item.get('policy_candidate_sha256')
        if not isinstance(candidate_hash, str):
            raise ValueError('нет контрольной суммы политики')
        if POLICY.is_file() and hashlib.sha256(POLICY.read_bytes()).hexdigest() == candidate_hash:
            atomic(POLICY, base64.b64decode(original_policy, validate=True))
    if old is None:
        if candidate_present:
            CONFIG.unlink()
    elif candidate_present:
        atomic(CONFIG, previous_config)
    run('/usr/bin/fail2ban-client', '-t')
    now = {jail: sorted(banned(jail)) for jail in JAILS}
    run('/usr/bin/fail2ban-client', 'reload')
    restore_bans(now)
    item['rolled_back'] = True
    atomic(MANIFEST, (json.dumps(item, sort_keys=True) + '\n').encode())
    return {'status': 'restored'}


def archive_completed_transaction(path: pathlib.Path) -> None:
    if not path.exists():
        return
    previous = json.loads(path.read_text(encoding='utf-8'))
    if not previous.get('committed') and not previous.get('rolled_back'):
        raise ValueError('предыдущая транзакция ещё не завершена')
    if previous.get('rolled_back'):
        unit = previous.get('unit')
        if unit is not None:
            if not isinstance(unit, str) or not re.fullmatch(r'dkbox-guard-peer-exceptions-rollback-[0-9a-f]{8}', unit):
                raise ValueError('неизвестный таймер отката')
            try:
                run('/bin/systemctl', 'stop', unit + '.timer')
            except subprocess.CalledProcessError:
                # A fired transient timer may already be unloaded by systemd.
                try:
                    run('/bin/systemctl', 'is-active', '--quiet', unit + '.timer')
                except subprocess.CalledProcessError:
                    pass
                else:
                    raise RuntimeError('не удалось остановить прежний таймер отката')
    path.rename(path.with_name('peer-exceptions-' + uuid.uuid4().hex + '.json'))


def apply(peer_ip: str | None = None) -> dict:
    if os.geteuid() != 0:
        raise ValueError('нужен root')
    for transaction in (MANIFEST.parent / 'exception-transactions').glob('*.json'):
        pending = json.loads(transaction.read_text())
        if not pending.get('committed') and not pending.get('rolled_back'):
            raise ValueError('Сначала завершите или откатите изменение доверенного адреса')
    policy, policy_before, policy_after = candidate_policy(peer_ip)
    content, _ = desired(policy)
    if CONFIG.is_file() and CONFIG.read_bytes() == content and policy_before == policy_after:
        return {'changed': False, 'reason': 'уже настроено'}
    archive_completed_transaction(MANIFEST)
    old = CONFIG.read_bytes() if CONFIG.is_file() else None
    saved = {jail: sorted(banned(jail)) for jail in JAILS}
    unit = UNIT + '-' + uuid.uuid4().hex[:8]
    item = {'schema_version': 1, 'operation': 'peer-exceptions', 'committed': False,
            'before': None if old is None else base64.b64encode(old).decode(),
            'candidate_sha256': hashlib.sha256(content).hexdigest(), 'bans': saved,
            'unit': unit,
            'policy_before': base64.b64encode(policy_before).decode(),
            'policy_candidate_sha256': hashlib.sha256(policy_after).hexdigest()}
    atomic(MANIFEST, (json.dumps(item, sort_keys=True) + '\n').encode())
    try:
        run('/bin/systemd-run', '--unit=' + unit, '--on-active=120s',
            '/usr/bin/python3', str(pathlib.Path(__file__).resolve()), 'rollback')
        if POLICY.read_bytes() != policy_before:
            raise RuntimeError('политика Guard изменилась после создания плана')
        if policy_before != policy_after:
            atomic(POLICY, policy_after)
            run('/usr/local/bin/dkbox-guard', 'validate-policy')
        atomic(CONFIG, content)
        run('/usr/bin/fail2ban-client', '-t')
        run('/usr/bin/fail2ban-client', 'reload')
        restore_bans(saved)
        for jail in JAILS:
            trusted = json.loads(POLICY.read_text())['trusted']
            wanted = {str(ipaddress.ip_network(v, strict=False))
                      for v in [*trusted['management_cidrs'], *trusted.get('allow_cidrs', [])]}
            if not wanted <= ignored(jail):
                raise RuntimeError(f'исключения {jail} не применились')
        return {'changed': True, 'rollback_armed': True}
    except Exception:
        rollback()
        raise


def commit() -> dict:
    item = json.loads(MANIFEST.read_text(encoding='utf-8'))
    if hashlib.sha256(CONFIG.read_bytes()).hexdigest() != item['candidate_sha256']:
        raise ValueError('конфигурация изменилась после плана')
    if item.get('policy_candidate_sha256') and hashlib.sha256(POLICY.read_bytes()).hexdigest() != item['policy_candidate_sha256']:
        raise ValueError('политика изменилась после плана')
    for jail in JAILS:
        run('/usr/bin/fail2ban-client', 'status', jail)
    item['committed'] = True
    atomic(MANIFEST, (json.dumps(item, sort_keys=True) + '\n').encode())
    unit = item.get('unit')
    if not isinstance(unit, str) or not re.fullmatch(r'dkbox-guard-peer-exceptions-rollback-[0-9a-f]{8}', unit):
        raise ValueError('неизвестный таймер отката')
    run('/bin/systemctl', 'stop', unit + '.timer')
    return {'committed': True}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('plan', 'apply', 'rollback', 'commit', 'sync'))
    parser.add_argument('--peer-ip')
    args = parser.parse_args()
    # Same lock as the Guard controller and user-exception recovery. Keep it
    # throughout sync's apply+commit, including Fail2Ban reload.
    import fcntl
    MANIFEST.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    mutation_lock = (MANIFEST.parent / 'mutation.lock').open('a')
    fcntl.flock(mutation_lock, fcntl.LOCK_EX)
    if args.action == 'sync':
        preview = plan(args.peer_ip)
        result = apply(args.peer_ip)
        if result.get('changed'):
            result.update(commit())
        result['plan'] = preview
    else:
        result = {'plan': lambda: plan(args.peer_ip), 'apply': lambda: apply(args.peer_ip),
                  'rollback': rollback, 'commit': commit}[args.action]()
    print(json.dumps(result,
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print('Guard: операция остановлена: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
