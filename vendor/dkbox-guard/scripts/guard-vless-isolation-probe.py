#!/usr/bin/env python3
"""Probe the five direct VLESS transports from a separate project node.

The exporter writes only to a private SSH pipe. The receiver never logs the
links and prints profile types rather than credentials or transport paths.
"""

from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import pathlib
import sys


VERIFY = pathlib.Path('/opt/dkbox-infra/scripts/guard-vless-verify-20261120.py')
STATE = pathlib.Path('/var/lib/dkbox-installer/state.json')
SECRETS = pathlib.Path('/var/lib/dkbox-installer/secrets.json')
XRAY = pathlib.Path('/usr/local/x-ui/bin/xray-linux-amd64')


def verifier():
    spec = importlib.util.spec_from_file_location('dkbox_vless_isolation_verify', VERIFY)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def select_links(module, state: dict, links: list[str]) -> list[str]:
    selected = {}
    for link in module.local_node_links(state, links):
        key = module.link_profile_key(link)
        if key in module.PROFILE_ORDER and key not in selected:
            selected[key] = link
    if set(selected) != set(module.PROFILE_ORDER):
        raise ValueError('подписка не содержит всех пяти прямых профилей')
    return [selected[key] for key in module.PROFILE_ORDER]


def export() -> int:
    module = verifier()
    state = module.load_object(STATE)
    secrets = module.load_object(SECRETS)
    if state.get('role') != 'primary':
        raise ValueError('экспорт разрешён только с проектной главной ноды')
    links = select_links(module, state, module.fetch_subscription(state, secrets))
    expected = module.node_public_addresses(state['server_ip'])
    print(json.dumps({'schema_version': 1, 'target': state['server_ip'],
                      'expected_egress': sorted(expected), 'links': links}))
    return 0


def verify(expected_target: str) -> int:
    data = sys.stdin.buffer.read(65537)
    if len(data) > 65536:
        raise ValueError('слишком большой пакет проверки')
    value = json.loads(data)
    if value.get('schema_version') != 1 or value.get('target') != expected_target:
        raise ValueError('пакет предназначен для другого сервера')
    module = verifier()
    links = value.get('links')
    expected = value.get('expected_egress')
    if not isinstance(links, list) or len(links) != 5 or not all(isinstance(v, str) for v in links):
        raise ValueError('нужны пять VLESS-профилей')
    if not isinstance(expected, list) or not expected:
        raise ValueError('не указаны ожидаемые адреса выхода')
    expected = {str(ipaddress.ip_address(v)) for v in expected}
    if expected_target not in expected:
        raise ValueError('ожидаемый адрес выхода не включает главную ноду')
    results = []
    for key, link in zip(module.PROFILE_ORDER, links, strict=True):
        if module.link_profile_key(link) != key:
            raise ValueError('порядок или тип VLESS-профилей не совпадает')
        try:
            probe = module.verify_link(XRAY, link, expected)
            results.append({'profile': '/'.join(key), 'ok': probe.get('ok') is True,
                            'egress_ip': probe.get('egress_ip')})
        except (OSError, ValueError, RuntimeError) as error:
            results.append({'profile': '/'.join(key), 'ok': False,
                            'error_type': type(error).__name__})
    passed = all(row['ok'] for row in results)
    print(json.dumps({'verified': passed, 'profiles': results}, ensure_ascii=False))
    return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('export', 'verify'))
    parser.add_argument('--expected-target', default='')
    args = parser.parse_args()
    if args.action == 'export':
        return export()
    expected = str(ipaddress.ip_address(args.expected_target))
    return verify(expected)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
        print('VLESS-проверка остановлена: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
