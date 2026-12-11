#!/usr/bin/env python3
"""Install the observation-only Guard baseline during a fresh DKBOX setup."""

from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import pathlib
import sys
import os
import subprocess


ROOT = pathlib.Path(__file__).resolve().parents[1]
POLICY_TEMPLATE = ROOT / "inventory/guardian-policy.example.json"
INSTALLER = ROOT / "scripts/install-dkbox-guard.py"


def policy_for_state(state: dict) -> dict:
    role = state.get("role")
    if role not in {"primary", "entry", "exit", "direct"}:
        raise ValueError("неизвестная роль DKBOX для установки Guard")
    address = ipaddress.ip_address(state["server_ip"])
    template = json.loads(POLICY_TEMPLATE.read_text(encoding="utf-8"))
    template["mode"] = "observe"
    template["node"] = {
        "id": "dkbox-" + role + "-" + address.compressed.replace(":", "-"),
        "role": "dkbox-primary" if role == "primary" else "dkbox-additional",
    }
    # Explicit administrator IPs are needed when the installer is launched
    # through systemd-run, which does not inherit SSH_CONNECTION.
    template["trusted"]["management_cidrs"] = [
        str(ipaddress.ip_network(f'{ip}/{ipaddress.ip_address(ip).max_prefixlen}'))
        for ip in state.get("management_ips", [])
    ]
    return template


def installer_module():
    spec = importlib.util.spec_from_file_location("dkbox_fresh_guard_installer", INSTALLER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    parser = argparse.ArgumentParser(description="Guard в режиме наблюдения для новой ноды DKBOX")
    parser.add_argument("--state", type=pathlib.Path, required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    state = json.loads(args.state.read_text(encoding="utf-8"))
    policy = policy_for_state(state)
    installer = installer_module()
    core = installer.core_module()
    # Trust exact current management addresses, never a geographic subnet.
    # SSH_CONNECTION belongs to the authenticated installing session.
    # A raw TCP connection to port 22 is NOT proof of administrator identity.
    connection = os.environ.get('SSH_CONNECTION', '').split()
    peers = {str(ipaddress.ip_address(connection[0]))} if len(connection) == 4 else set()
    peers.update(state.get('management_ips', []))
    policy['trusted']['management_cidrs'] = sorted(
        str(ipaddress.ip_network(f'{ip}/{ipaddress.ip_address(ip).max_prefixlen}')) for ip in peers)
    core.validate_policy(policy)
    if not args.apply:
        print(json.dumps({"mode": "observe", "node": policy["node"],
                          "firewall_changes": False, "operation": "preview"}, ensure_ascii=False))
        return 0
    policy_path = args.state.parent / "guard-initial-policy.json"
    installer.core_module().atomic_json(policy_path, policy)
    try:
        plan = installer.plan("dkbox", policy_path, False)
        result = installer.install(plan)
        if policy['trusted']['management_cidrs']:
            subprocess.run(['/usr/bin/python3', str(installer.PEER_EXCEPTIONS_TARGET), 'sync'], check=True, capture_output=True)
    finally:
        policy_path.unlink(missing_ok=True)
    print(json.dumps({"installed": result["installed"], "mode": "observe",
                      "node": policy["node"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError) as error:
        print(f"Guard не установлен: {error}", file=sys.stderr)
        raise SystemExit(1)
