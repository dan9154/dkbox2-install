"""Coordinate the approved primary ingress meter with native Xray changes.

Called under the configuration transaction lock. No discovery or registration
of new subscribers. Never adopt a fingerprint from an unverified running file.
"""
from contextlib import closing
from copy import deepcopy
import json
import logging
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import time

import ingress_meter as meter
import native_transaction as tx

APPROVED = Path('/var/lib/dkbox2-ingress-observation/approved.json')


def fingerprint(config):
    return meter.digest(json.dumps(config, sort_keys=True))


def read_pin():
    info = APPROVED.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o022 or APPROVED.parent.is_symlink()):
        raise ValueError('Небезопасный файл настроек учёта')
    return APPROVED.read_bytes(), info


def expected(before, after, running):
    """Match an existing startup pipeline exactly, then replay it for the candidate."""
    approved = fingerprint(running)
    if fingerprint(before) == approved:
        return after
    import dual_links
    import ingress_ip
    import server_routing
    import ssh_routes

    # Discover already paired listeners only. Do not opt new listeners in.
    ports = {i['port'] for i in running['inbounds'] if i.get('protocol') == 'vless'
             and i.get('streamSettings', {}).get('sockopt', {}).get(
                 'trustedXForwardedFor') == [ingress_ip.MARKER]}
    extra = ssh_routes.read()

    # The installer supports routing alone, pairing alone or both. SSH is
    # the last overlay. Compare the entire old output, never merge differences.
    def paired(cfg):
        return dual_links.compile_links(cfg)[0]

    def overlay(cfg):
        return ingress_ip.render_overlay(meter.prepare(cfg), ports)

    def existing_overlay(cfg):
        # Older nodes render an already metered configuration at startup.
        # Its internal relay identities are not subscriber labels. Verify the
        # whole output and the existing meter plan, without enrolling anyone.
        return ingress_ip.render_overlay(cfg, ports)

    def ssh(cfg):
        return ssh_routes.apply(cfg, extra)

    for pipeline in ((server_routing.compile_routes, paired, existing_overlay), (paired, existing_overlay),
                     (server_routing.compile_routes, paired, overlay), (paired, overlay)):
        base = before
        for i, transform in enumerate(pipeline):
            try:
                base = transform(base)
            except (ValueError, KeyError):
                break
            with_ssh = fingerprint(base) != approved
            if with_ssh and (not extra or fingerprint(ssh(deepcopy(base))) != approved):
                continue
            result = after
            for step in pipeline[:i+1]:
                result = step(result)
            return ssh(result) if with_ssh else result
    raise ValueError('Запущенная конфигурация не соответствует исходной. Проверьте запуск Xray')


def bindings(config, plan):
    meter.inventory(config)
    meter.bind(config, plan)
    return {meter.digest(c['id']): (tag, c['email']) for tag, c in meter.clients(config)
            if meter.digest(c['id']) in plan}


def stage(folder, before, after):
    try:
        raw, _ = read_pin()
    except FileNotFoundError:
        if APPROVED.is_symlink() or (APPROVED.parent/'observed.db').exists():
            raise ValueError('Не найдена карта действующего учёта')
        return None
    pin = json.loads(raw)
    epoch, running = meter.running()
    if not epoch or fingerprint(running) != pin['config']:
        raise ValueError('Конфигурация Xray уже расходится с учётом. Изменения остановлены')
    proposed = expected(before, after, running)
    if bindings(running, pin['plan']) != bindings(proposed, pin['plan']):
        raise ValueError('Изменились привязки пользователей. Требуется отдельное обновление учёта')
    updated = dict(pin, config=fingerprint(proposed))
    updated.pop('previous_handler_epoch', None)
    data = json.dumps(updated).encode() if updated != pin else raw
    tx.atomic(folder/'meter-before.json', raw)
    tx.atomic(folder/'meter-after.json', data)
    return dict(before=tx.digest(raw), after=tx.digest(data), epoch=epoch)


def backup(folder, receipt, side):
    data = (folder/f'meter-{side}.json').read_bytes()
    if tx.digest(data) != receipt[side]:
        raise RuntimeError('Повреждена копия настроек учёта')
    return data


def publish(folder, receipt, side):
    data = backup(folder, receipt, side)
    current, info = read_pin()
    if tx.digest(current) not in (receipt['before'], receipt['after']):
        raise RuntimeError('Карта учёта изменилась вне операции. Перезапись запрещена')
    if current != data:
        tx.atomic(APPROVED, data, info)


def cursors(source):
    path = APPROVED.parent/'observed.db'
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True, timeout=1)) as db:
        return {key: (epoch, stamp) for key, epoch, stamp in db.execute(
            'SELECT user_id,epoch,observed FROM ingress_cursor WHERE source=?', (source,))}


def check_ready(receipt):
    if tx.digest(read_pin()[0]) != receipt['before'] or meter.running()[0] != receipt['epoch']:
        raise RuntimeError('Состояние учёта изменилось после проверки')


def close_candidate(receipt):
    """Best effort before a delayed rollback, never prevent service recovery."""
    try:
        raw, _ = read_pin()
        epoch, cfg = meter.running()
        if (epoch != receipt['epoch'] and tx.digest(raw) == receipt['after']
                and fingerprint(cfg) == json.loads(raw)['config']):
            sample(receipt, 'after', epoch)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, sqlite3.Error,
            subprocess.SubprocessError):
        logging.warning('Перед откатом нет подтверждённого замера. Расход может быть неполным.')


def sample(receipt, side, epoch):
    """A skipped systemd unit is successful too. Check actual SQLite progress."""
    raw, _ = read_pin()
    if tx.digest(raw) != receipt[side]:
        raise RuntimeError('Карта учёта изменилась перед замером')
    pin = json.loads(raw)
    ids = set(pin['plan'].values())
    identity = meter.digest(epoch + json.dumps(pin['plan'], sort_keys=True))
    previous = cursors(pin['source'])
    latest = max((previous[k][1] for k in ids if k in previous), default=0)
    # The ledger ignores a second write in the same whole UTC second.
    wait = latest + 1 - time.time()
    if wait > 1:
        raise RuntimeError('Время последнего замера опережает системные часы')
    if wait > 0:
        time.sleep(wait)
    start = int(time.time())
    if meter.running()[0] != epoch:
        raise RuntimeError('Процесс Xray изменился перед замером')
    tx.run(['systemctl', 'start', 'dkbox2-ingress-sample.service'])
    rows = cursors(pin['source'])
    if (not ids or any(k not in rows or rows[k][0] != identity
                       or not start <= rows[k][1] <= int(time.time()) for k in ids)
            or read_pin()[0] != raw or meter.running()[0] != epoch):
        raise RuntimeError('Нет подтверждения записи свежего замера для всех пользователей')


def verify(folder, receipt, side):
    pin = json.loads(backup(folder, receipt, side))
    epoch, cfg = meter.running()
    if epoch == receipt['epoch'] or fingerprint(cfg) != pin['config']:
        raise RuntimeError('После запуска Xray не подтверждена ожидаемая конфигурация')
    bindings(cfg, pin['plan'])
    publish(folder, receipt, side)
    for attempt in range(3):
        try:
            sample(receipt, side, epoch)
            return
        except subprocess.CalledProcessError:
            if attempt == 2:
                raise
            time.sleep(0.5)
