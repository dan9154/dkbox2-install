#!/usr/bin/env python3
"""Fixed-path WARP profile RPC. Planning never changes the running core."""
import argparse
import json
from pathlib import Path
import tempfile
import native_transaction as tx
import warp_profiles as policy
from warp_profiles import load_catalog


def revision(raw, catalog):
    return tx.digest(raw + b'\0' + json.dumps(catalog, sort_keys=True, separators=(',', ':')).encode())


def prepare(profile, mode, expected=None, family='node', provision=False, region=None):
    import warp_slot_model
    warp_slot_model.validate(family)
    raw = Path(tx.TARGETS['xray'][0]).read_bytes()
    config = json.loads(raw)
    catalog = load_catalog(Path('/etc/dkbox-xray'))
    if expected is not None and revision(raw, catalog) != expected:
        raise ValueError('Конфигурация или каталог изменились: повторите предпросмотр')
    import warp_region
    if region is None:
        region=warp_region.current(config,profile) if mode!='off' else 'auto'
    region=warp_region.validate(region)
    if region!='auto' and mode=='off':raise ValueError('Выберите трафик WARP')
    updated = policy.candidate(config, catalog, profile, mode, family)
    if catalog[profile].get('managed_route',{}).get('chain',{}).get('mode')=='server-forward':
        from warp_chain_model import entry_youtube
        updated=entry_youtube(updated,catalog,profile)
    if mode != 'off' and family!='node':
        import warp_slots
        if family=='ipv6-only' and not warp_slots.ipv6_available():raise ValueError('На ноде нет маршрута IPv6')
        state=warp_slots.status(family)
        if not state['installed'] and provision:
            with warp_slots.locked():state=warp_slots.install(family)
        if provision and state['installed'] and warp_slots.rejected(state):
            raise ValueError('YouTube отклонил запрос. Туннель сохранён, назначение не изменено.')
        if state['installed'] and (not state.get('active') or not warp_slots.probe(family)):raise ValueError('Отдельный выход WARP не прошёл проверку; рабочий профиль сохранён')
        if provision and not state['installed']:raise ValueError('Отдельный выход WARP не подготовлен')
    if mode != 'off' and family=='node':
        import warp_management
        state = warp_management.status()
        if not state['installed'] or state['service'] != 'active' or state['unit'] != ('dkbox2-warp-slot-auto' if state.get('shared') else 'dkbox-warp-egress'):
            raise ValueError('На ноде нет работающего отдельного выхода WARP')
        if not warp_management.health().get('warp_ok'):
            raise ValueError('Выход WARP не прошёл проверку')
    # Trace alone cannot prove application traffic works (DE incident 06.12).
    # Never attach a selected profile to an unhealthy WARP exit.
    if mode != 'off' and (family=='node' or state['installed']):
        import warp_health
        if not warp_health.youtube(warp_slot_model.PORTS[family],api=True)['ok']:
            raise ValueError('WARP отвечает, но проверка YouTube/CDN не прошла; назначение сохранено без изменений')
    if region!='auto':
        updated=warp_region.prepare(updated,profile,region)
    with tempfile.TemporaryDirectory(prefix='dkbox-warp-plan-') as tmp:
        path = Path(tmp)/'candidate.json'
        tx.atomic(path, json.dumps(updated).encode())
        tx.validate('xray', path)
    return raw, config, updated, catalog


def main():
    p = argparse.ArgumentParser()
    p.add_argument('action', choices=['list', 'plan', 'apply'])
    p.add_argument('--family',choices=policy.slots.FAMILIES,default='node'); p.add_argument('--profile'); p.add_argument('--mode', choices=list(policy.MODES)); p.add_argument('--expected')
    p.add_argument('--region')
    a = p.parse_args()
    if a.action == 'list':
        config = json.loads(Path(tx.TARGETS['xray'][0]).read_bytes())
        result = {'region_default':__import__('warp_region').default(),'profiles': policy.inventory(config, load_catalog(Path('/etc/dkbox-xray'))),
                  'scope': 'WARP на выбранной ноде. Выбранный трафик выходит здесь и не идёт дальше по каскаду. WARP на следующей ноде здесь не назначается.'}
    else:
        if not a.profile or not a.mode:
            raise ValueError('Выберите профиль и режим')
        if a.action == 'apply' and not a.expected:
            raise ValueError('Требуется подтверждённый предпросмотр')
        raw, config, updated, catalog = prepare(a.profile, a.mode, a.expected, a.family, a.action=='apply', a.region)
        result = {'profile': a.profile, 'mode': a.mode, 'expected': revision(raw, catalog),
                  'family':a.family,'slot_preparation_required': a.family!='node' and a.mode!='off' and not __import__('warp_slots').status(a.family)['installed'],
                  'changed': config != updated, 'core_validated': True,
                  'accounts': len(policy.identities(config, catalog, a.profile)),
                  'interruption': 'Применение перезапустит основной Xray этой ноды. Активные соединения могут оборваться.',
                  'scope': 'Меняется только выбранный профиль. Выбранный трафик выходит через WARP этой ноды и не идёт дальше по каскаду. Защита и прямые исключения сохраняются. При отказе WARP автоматического выхода напрямую нет.'}
        if a.action == 'apply':
            result['transaction'] = tx.apply('xray', updated, tx.digest(raw))
            if result['transaction'].get('verified'):
                try:result['label'] = __import__('warp_labels').update(a.profile,prepared=catalog)
                except (OSError,KeyError,ValueError):
                    result['label'] = {'ok':False}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
