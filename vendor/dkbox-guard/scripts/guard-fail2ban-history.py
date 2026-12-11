#!/usr/bin/env python3
"""Persist at least 30 days of Fail2ban history, without reloading any jail."""
import argparse
import base64
import json
import os
import re
from pathlib import Path
import subprocess
import uuid

TARGET = Path('/etc/fail2ban/fail2ban.d/99-dkbox-history.local')
ROOT = Path('/var/lib/dkbox-guard/history-transactions')
MINIMUM = 30 * 86400


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=30).stdout.strip()


def atomic(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.tmp')
    tmp.write_bytes(content)
    tmp.chmod(0o600)
    os.replace(tmp, path)


def configured_age():
    # Ask Fail2ban's own parser, including all administrator overrides.
    import ast
    for line in run('fail2ban-client', '-d').splitlines():
        try:
            value = ast.literal_eval(line)
        except (ValueError, SyntaxError):
            continue
        if isinstance(value, list) and value[:2] == ['set', 'dbpurgeage']:
            from fail2ban.server.mytime import MyTime
            return int(MyTime.str2seconds(value[2]))
    raise RuntimeError('Fail2ban не сообщил срок хранения истории')


def runtime_age():
    text = run('fail2ban-client', 'get', 'dbpurgeage')
    if text.isdigit():
        return int(text)
    match = re.search(r"`-\s*(\d+)seconds\s*$", text)
    if not match:
        raise RuntimeError('Не удалось прочитать срок истории Fail2ban')
    return int(match[1])


def plan():
    current = runtime_age()
    persistent = configured_age()
    desired = max(current, persistent, MINIMUM)
    return {'runtime_before': current, 'persistent_before': persistent, 'seconds': desired,
            'changed': current != desired or persistent != desired,
            'target': str(TARGET), 'restart': False, 'ban_changes': False}


def restore(path):
    saved = json.loads(path.read_text())
    if saved.get('committed') or saved.get('restored'):
        return
    before = base64.b64decode(saved['before']) if saved['before'] is not None else None
    after = saved['after'].encode()
    current = TARGET.read_bytes() if TARGET.exists() else None
    if current not in (before, after):
        raise RuntimeError('Файл изменён извне; откат не перезаписывает изменения')
    if before is None:
        TARGET.unlink(missing_ok=True)
    else:
        atomic(TARGET, before)
    run('fail2ban-client', 'set', 'dbpurgeage', str(saved['runtime_before']))
    saved['restored'] = True
    atomic(path, json.dumps(saved).encode())


def apply():
    proposal = plan()
    if not proposal['changed']:
        return proposal
    identifier = uuid.uuid4().hex
    manifest = ROOT / (identifier + '.json')
    content = '[Definition]\n# DKBOX: retain offence history; never reload jails here.\ndbpurgeage = %d\n' % proposal['seconds']
    saved = {**proposal, 'before': base64.b64encode(TARGET.read_bytes()).decode() if TARGET.exists() else None,
             'after': content, 'committed': False}
    atomic(manifest, json.dumps(saved).encode())
    unit = 'dkbox-guard-history-' + identifier
    run('systemd-run', '--unit=' + unit, '--on-active=120s', '/usr/bin/python3',
        str(Path(__file__).resolve()), '--rollback', str(manifest))
    run('systemctl', 'is-active', '--quiet', unit + '.timer')
    try:
        atomic(TARGET, content.encode())
        run('fail2ban-client', '-t')
        if configured_age() != proposal['seconds']:
            raise RuntimeError('Другая настройка перекрывает срок истории DKBOX')
        run('fail2ban-client', 'set', 'dbpurgeage', str(proposal['seconds']))
        if runtime_age() != proposal['seconds']:
            raise RuntimeError('Срок хранения не применён')
        if json.loads(manifest.read_text()).get('restored'):
            raise RuntimeError('Сработал автоматический откат')
        saved['committed'] = True
        atomic(manifest, json.dumps(saved).encode())
    except Exception:
        restore(manifest)
        raise
    finally:
        run('systemctl', 'stop', unit + '.timer')
    return {**proposal, 'verified': True, 'backup': str(manifest)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--rollback', type=Path)
    args = parser.parse_args()
    result = restore(args.rollback) if args.rollback else apply() if args.apply else plan()
    print(json.dumps(result, ensure_ascii=False))
