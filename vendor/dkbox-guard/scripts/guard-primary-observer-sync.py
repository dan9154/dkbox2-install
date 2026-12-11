#!/usr/bin/env python3
"""Ask a registered node to probe the primary and import its signed result."""

from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time


ROOT = pathlib.Path(__file__).resolve().parents[1]
JOBS = ROOT / "scripts/manage-node-jobs.py"
CONFIG = pathlib.Path("/etc/dkbox-guard/primary-observer.json")
STATE = pathlib.Path("/var/lib/dkbox-installer/state.json")
REGISTRY = pathlib.Path("/var/lib/dkbox-installer/nodes.json")
GUARD = pathlib.Path("/usr/local/bin/dkbox-guard")
GUARD_STATE = pathlib.Path("/var/lib/dkbox-guard")


def manager():
    spec = importlib.util.spec_from_file_location("guard_primary_observer_jobs", JOBS)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def validate_config(value: object) -> dict:
    if not isinstance(value, dict) or set(value) != {"schema_version", "node_id", "observer_ip"} \
            or value["schema_version"] != 1:
        raise ValueError("неверные настройки проверяющей ноды")
    node_id = value["node_id"]
    if not isinstance(node_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,95}", node_id):
        raise ValueError("неверный ID проверяющей ноды")
    observer_ip = str(ipaddress.ip_address(value["observer_ip"]))
    if not ipaddress.ip_address(observer_ip).is_global:
        raise ValueError("нужен публичный адрес проверяющей ноды")
    return {"node_id": node_id, "observer_ip": observer_ip}


def registered_observer(registry: dict) -> dict | None:
    """Choose one signed, enabled IPv4 node as the primary's observer."""
    for node in registry.get("nodes", []):
        if (not isinstance(node, dict) or node.get("id") == "primary"
                or not node.get("enabled", True)
                or node.get("source") != "one-time-enrollment"
                or not (node.get("identity") or {}).get("public_key")):
            continue
        try:
            return validate_config({"schema_version": 1, "node_id": node["id"],
                                    "observer_ip": node["ipv4"]})
        except (KeyError, TypeError, ValueError):
            continue
    return None


def validate_report(report: object, config: dict, primary_ip: str) -> dict:
    if not isinstance(report, dict) or report.get("schema_version") != 1:
        raise ValueError("нода не вернула отчёт внешней проверки")
    if (report.get("observer") != config["node_id"]
            or report.get("observer_ip") != config["observer_ip"]
            or report.get("target") != primary_ip):
        raise ValueError("отчёт не соответствует проверяющей и главной нодам")
    return report


def run(config: dict, *, wait_seconds: int = 45) -> dict:
    primary = json.loads(STATE.read_text(encoding="utf-8"))
    primary_ip = str(ipaddress.ip_address(primary["server_ip"]))
    if primary.get("role") != "primary":
        raise ValueError("внешняя проверка главной ноды запущена не на главной ноде")
    jobs = manager()
    created = jobs.create(config["node_id"], "guard-observe-primary", {})
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        job = jobs.get(created["id"])
        if job.get("status") == "failed":
            raise RuntimeError(str((job.get("result") or {}).get("error", "нода не выполнила проверку"))[:200])
        if job.get("status") == "completed":
            report = validate_report((job.get("result") or {}).get("report"), config, primary_ip)
            GUARD_STATE.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json",
                                             prefix=".primary-observer-", dir=GUARD_STATE,
                                             delete=False) as handle:
                json.dump(report, handle, ensure_ascii=False)
                path = pathlib.Path(handle.name)
            try:
                result = subprocess.run([str(GUARD), "external-reachability", "--import-file", str(path)],
                                        capture_output=True, text=True, timeout=15, check=False)
                if result.returncode:
                    raise RuntimeError((result.stderr or result.stdout).strip()[:200])
                return {"node_id": config["node_id"], "checked_at": report["checked_at"],
                        "imported": True}
            finally:
                path.unlink(missing_ok=True)
        time.sleep(2)
    raise RuntimeError("проверяющая нода не ответила за 45 секунд")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=pathlib.Path, default=CONFIG)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.config.is_file():
        config = validate_config(json.loads(args.config.read_text(encoding="utf-8")))
    elif args.config == CONFIG:
        config = registered_observer(json.loads(REGISTRY.read_text(encoding="utf-8"))
                                     if REGISTRY.is_file() else {"nodes": []})
    else:
        raise ValueError("указанный файл проверяющей ноды не найден")
    if config is None:
        print(json.dumps({"status": "waiting-for-registered-node"}, ensure_ascii=False))
        return 0
    result = run(config) if args.apply else {"operation": "preview", **config}
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError,
            subprocess.TimeoutExpired) as error:
        print(f"Ошибка обратной проверки Guard: {error}", file=sys.stderr)
        raise SystemExit(1)
