#!/usr/bin/env python3
"""Measure project nodes from the primary and queue authenticated Guard reports."""

from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import pathlib
import re
import subprocess
import sys


ROOT = pathlib.Path(__file__).resolve().parents[1]
PROBE = ROOT / "scripts/guard-external-probe.py"
JOBS = ROOT / "scripts/manage-node-jobs.py"
DEFAULT_CONFIG = pathlib.Path("/etc/dkbox-guard/external-observers.json")
REGISTRY = pathlib.Path("/var/lib/dkbox-installer/nodes.json")
STATE = pathlib.Path("/var/lib/dkbox-installer/state.json")


def manager():
    spec = importlib.util.spec_from_file_location("dkbox_guard_sync_jobs", JOBS)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def validate_config(value: object) -> dict:
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise ValueError("неверный формат настроек внешней проверки Guard")
    observer = value.get("observer")
    targets = value.get("targets")
    if not isinstance(observer, str) or not 1 <= len(observer) <= 64:
        raise ValueError("не указано имя проверяющей ноды")
    if not isinstance(targets, list) or not 1 <= len(targets) <= 10:
        raise ValueError("нужен список из 1–10 проверяемых нод")
    normalized = []
    seen = set()
    for item in targets:
        if not isinstance(item, dict) or set(item) != {"node_id", "address", "ports", "tls_host"}:
            raise ValueError("неверное описание проверяемой ноды")
        node_id = item["node_id"]
        if not isinstance(node_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,95}", node_id):
            raise ValueError("неверный ID проверяемой ноды")
        address = str(ipaddress.ip_address(item["address"]))
        ports = item["ports"]
        if (not isinstance(ports, list) or not 1 <= len(ports) <= 10
                or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)
                or len(set(ports)) != len(ports)):
            raise ValueError("неверный список TCP-портов")
        tls_host = item["tls_host"]
        if (not isinstance(tls_host, str) or (tls_host and not re.fullmatch(
                r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", tls_host))
                or (tls_host and 443 not in ports)):
            raise ValueError("неверное имя TLS-сайта")
        if node_id in seen:
            raise ValueError("нода повторяется в настройках")
        seen.add(node_id)
        normalized.append({"node_id": node_id, "address": address,
                           "ports": sorted(ports), "tls_host": tls_host})
    return {"observer": observer, "targets": normalized}


def registered_config(registry: dict, state: dict) -> dict:
    """Use only signed, enabled node registrations when no explicit config exists."""
    if state.get("role") != "primary":
        raise ValueError("автоматическая внешняя проверка работает только на главной ноде")
    targets = []
    for node in registry.get("nodes", []):
        if (not isinstance(node, dict) or node.get("id") == "primary"
                or not node.get("enabled", True)
                or node.get("source") != "one-time-enrollment"
                or not (node.get("identity") or {}).get("public_key")):
            continue
        address = node.get("ipv4")
        host = (node.get("domains") or {}).get("camouflage")
        try:
            if not ipaddress.ip_address(address).is_global or not host:
                continue
            target = {"node_id": node["id"], "address": address,
                      "ports": [22, 443], "tls_host": host}
            validate_config({"schema_version": 1, "observer": "project-primary", "targets": [target]})
        except (KeyError, TypeError, ValueError):
            continue
        targets.append(target)
    if not targets:
        return {"observer": "project-primary", "targets": []}
    return validate_config({"schema_version": 1, "observer": "project-primary",
                            "targets": targets[:10]})


def run(config: dict, jobs_path: pathlib.Path | None = None) -> list[dict]:
    queue = manager()
    output = []
    for item in config["targets"]:
        arguments = [sys.executable, str(PROBE), "--observer", config["observer"],
                     "--target", item["address"]]
        for port in item["ports"]:
            arguments.extend(["--port", str(port)])
        if item["tls_host"]:
            arguments.extend(["--tls-host", item["tls_host"]])
        result = subprocess.run(arguments, capture_output=True, text=True, check=False, timeout=90)
        if result.returncode:
            output.append({"node_id": item["node_id"], "queued": False,
                           "error": (result.stderr or "внешняя проверка не выполнилась")[-300:]})
            continue
        report = json.loads(result.stdout)
        job = queue.create(item["node_id"], "guard-external-observation",
                           {"report": report}, jobs_path)
        output.append({"node_id": item["node_id"], "queued": True,
                       "job_id": job["id"], "checked_at": report["checked_at"]})
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description="Внешняя проверка проектных нод Guard")
    parser.add_argument("--config", type=pathlib.Path, default=DEFAULT_CONFIG)
    args = parser.parse_args()
    if args.config.is_file():
        config = validate_config(json.loads(args.config.read_text(encoding="utf-8")))
    elif args.config == DEFAULT_CONFIG:
        config = registered_config(json.loads(REGISTRY.read_text(encoding="utf-8")) if REGISTRY.is_file()
                                   else {"nodes": []}, json.loads(STATE.read_text(encoding="utf-8")))
    else:
        raise ValueError("указанный файл настроек внешней проверки не найден")
    result = run(config)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if all(item["queued"] for item in result) else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print(f"Ошибка внешней проверки Guard: {error}", file=sys.stderr)
        raise SystemExit(1)
