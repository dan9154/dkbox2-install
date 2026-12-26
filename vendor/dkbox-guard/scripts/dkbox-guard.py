#!/usr/bin/env python3
"""DKBOX Guard engine for standalone and integrated installations.

Read-only commands report observations and executor state. Explicit mutation
commands can change Guard-managed rules or Fail2Ban settings; callers must not
infer live protection from a saved decision alone.
"""

from __future__ import annotations

import argparse
import base64
from bisect import bisect_right
import difflib
import gzip
import hashlib
import ipaddress
import importlib.util
import types
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable


DEFAULT_POLICY = pathlib.Path("/etc/dkbox-guard/policy.json")
BOOT_ID_PATH = pathlib.Path('/proc/sys/kernel/random/boot_id')
DEFAULT_STATE = pathlib.Path("/var/lib/dkbox-guard")
ENFORCEMENT_RULES = pathlib.Path("/etc/dkbox-guard/firewall.nft")
ENFORCEMENT_UNIT = pathlib.Path("/etc/systemd/system/dkbox-guard-firewall.service")
ENFORCEMENT_TABLE = "dkbox_guard"
MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024
EVENT_KINDS = {"http", "auth", "connection", "scanner", "bot", "custom"}
OUTCOMES = {"ok", "failed", "denied", "unknown"}
MODULE_MODES = {"inherit", "off", "learn", "observe", "soft", "strict"}
PROFILES = {"audit", "cautious", "balanced", "strict", "custom", "emergency-off"}
MODULE_CATALOG = {
    "web_scanners": {"title": "Веб-сканеры", "services": ["public-web", "panel", "subscription"]},
    "ssh_bruteforce": {"title": "Подбор SSH", "services": ["ssh"]},
    "government_networks": {"title": "Репутация: известные государственные сети", "services": ["public-web", "panel", "subscription", "ssh"]},
    "threat_feeds": {"title": "Репутация: открытые списки", "services": ["public-web", "panel", "subscription", "ssh"]},
    "request_rate": {"title": "Частота запросов", "services": ["public-web", "panel", "subscription"]},
    "known_bots": {"title": "Известные и подозрительные боты", "services": ["public-web"]},
    "temporary_bans": {"title": "Временные автоматические блокировки", "services": ["all"]},
    "manual_rules": {"title": "Ручные блокировки и исключения", "services": ["all"]},
}
REASON_MODULES = {
    "known-scanner-path": "web_scanners",
    "exchange-probe": "web_scanners",
    "path-scan-threshold": "web_scanners",
    "auth-failure-threshold": "ssh_bruteforce",
    "known-bot-agent": "known_bots",
    "watch-list": "threat_feeds",
    "deny-list": "manual_rules",
    "rate-threshold": "request_rate",
}
PROFILE_MODES = {
    "audit": {
        "web_scanners": "observe", "ssh_bruteforce": "observe",
        "government_networks": "observe", "threat_feeds": "observe",
        "request_rate": "learn", "known_bots": "learn",
        "temporary_bans": "off", "manual_rules": "observe",
    },
    "cautious": {
        "web_scanners": "soft", "ssh_bruteforce": "soft",
        "government_networks": "observe", "threat_feeds": "observe",
        "request_rate": "soft", "known_bots": "observe",
        "temporary_bans": "soft", "manual_rules": "strict",
    },
    "balanced": {
        "web_scanners": "soft", "ssh_bruteforce": "strict",
        "government_networks": "observe", "threat_feeds": "soft",
        "request_rate": "soft", "known_bots": "observe",
        "temporary_bans": "soft", "manual_rules": "strict",
    },
    "strict": {identifier: "strict" for identifier in MODULE_CATALOG},
    "emergency-off": {identifier: "off" for identifier in MODULE_CATALOG},
}
NGINX_COMBINED = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^]]+)]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+HTTP/[^\"]+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)\s+"[^"]*"\s+"(?P<agent>[^"]*)"'
)
SCANNER_PATH_MARKERS = (
    "/.env", "/.git", "/wp-admin", "/wp-login", "/xmlrpc.php",
    "/actuator", "/phpmyadmin", "/cgi-bin", "/vendor/phpunit",
    "/autodiscover", "/ews/", "/owa/", "/ecp/", "/mapi/",
    "/remote/login", "/server-status", "/solr/", "/jenkins/",
)
EXCHANGE_PATH_MARKERS = ("/autodiscover", "/ews/", "/owa/", "/ecp/", "/mapi/")
BOT_AGENT_MARKERS = (
    " bot", "bot/", "crawler", "spider", "curl/", "wget/",
    "python-requests", "go-http-client", "zgrab", "masscan",
    "nuclei", "sqlmap", "nikto",
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime | None = None) -> str:
    return (value or utc_now()).astimezone(timezone.utc).isoformat()


def atomic_json(path: pathlib.Path, value: object, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        pathlib.Path(temporary).unlink(missing_ok=True)


def atomic_text(path: pathlib.Path, value: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(value)
            if value and not value.endswith("\n"):
                stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        pathlib.Path(temporary).unlink(missing_ok=True)


def load_object(path: pathlib.Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path}: корень JSON должен быть объектом")
    return value


def positive_int(value: object, label: str, *, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{label} должен быть положительным целым числом")
    if maximum is not None and value > maximum:
        raise ValueError(f"{label} не должен превышать {maximum}")
    return value


def cidr_list(value: object, label: str, *, forbid_any: bool = True) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{label} должен быть списком CIDR")
    result: list[str] = []
    for raw in value:
        if not isinstance(raw, str):
            raise ValueError(f"{label}: CIDR должен быть строкой")
        try:
            network = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError as error:
            raise ValueError(f"{label}: некорректная сеть {raw!r}") from error
        if forbid_any and network.prefixlen == 0:
            raise ValueError(f"{label}: сеть /0 запрещена")
        text = str(network)
        if text not in result:
            result.append(text)
    return result


def validate_policy(value: dict) -> dict:
    if value.get("schema_version") != 1:
        raise ValueError("поддерживается только schema_version=1")
    mode = str(value.get("mode", "observe"))
    if mode not in {"observe", "enforce"}:
        raise ValueError("mode должен быть observe или enforce")
    profile = str(value.get("profile", "audit"))
    if profile not in PROFILES:
        raise ValueError("неизвестный профиль Guard")
    configured_modules = value.get("modules") or {}
    if not isinstance(configured_modules, dict):
        raise ValueError("modules должен быть объектом")
    unknown_modules = sorted(set(configured_modules) - set(MODULE_CATALOG))
    if unknown_modules:
        raise ValueError("неизвестные модули Guard: " + ", ".join(unknown_modules))
    normalized_modules = {}
    for identifier, configured in configured_modules.items():
        if isinstance(configured, str):
            configured = {"mode": configured}
        if not isinstance(configured, dict):
            raise ValueError(f"modules.{identifier} должен быть объектом или строкой")
        module_mode = str(configured.get("mode", "inherit"))
        if module_mode not in MODULE_MODES:
            raise ValueError(f"modules.{identifier}.mode имеет неизвестное значение")
        services = configured.get("services", [])
        if not isinstance(services, list) or any(not isinstance(item, str) or not item for item in services):
            raise ValueError(f"modules.{identifier}.services должен быть списком")
        normalized_modules[identifier] = {"mode": module_mode, "services": list(dict.fromkeys(services))}
    node = value.get("node") or {}
    if not isinstance(node, dict):
        raise ValueError("node должен быть объектом")
    node_id = str(node.get("id", "")).strip()
    if not node_id or len(node_id) > 128:
        raise ValueError("node.id обязателен и должен быть короче 129 символов")
    thresholds = value.get("thresholds") or {}
    if not isinstance(thresholds, dict):
        raise ValueError("thresholds должен быть объектом")
    normalized_thresholds = {
        "window_seconds": positive_int(thresholds.get("window_seconds", 60), "thresholds.window_seconds", maximum=86400),
        "max_events_per_ip": positive_int(thresholds.get("max_events_per_ip", 120), "thresholds.max_events_per_ip", maximum=1_000_000),
        "max_auth_failures": positive_int(thresholds.get("max_auth_failures", 8), "thresholds.max_auth_failures", maximum=100_000),
        "max_distinct_paths": positive_int(thresholds.get("max_distinct_paths", 40), "thresholds.max_distinct_paths", maximum=100_000),
        "temporary_block_seconds": positive_int(thresholds.get("temporary_block_seconds", 3600), "thresholds.temporary_block_seconds", maximum=2_592_000),
    }
    trusted = value.get("trusted") or {}
    if not isinstance(trusted, dict):
        raise ValueError("trusted должен быть объектом")
    normalized_trusted = {
        "allow_cidrs": cidr_list(trusted.get("allow_cidrs", []), "trusted.allow_cidrs"),
        "management_cidrs": cidr_list(trusted.get("management_cidrs", []), "trusted.management_cidrs"),
    }
    inline = value.get("inline_lists") or {}
    if not isinstance(inline, dict):
        raise ValueError("inline_lists должен быть объектом")
    normalized_inline = {
        "allow_cidrs": cidr_list(inline.get("allow_cidrs", []), "inline_lists.allow_cidrs"),
        "deny_cidrs": cidr_list(inline.get("deny_cidrs", []), "inline_lists.deny_cidrs"),
    }
    services = value.get("services") or []
    if not isinstance(services, list):
        raise ValueError("services должен быть списком")
    normalized_services = []
    service_ids: set[str] = set()
    for index, service in enumerate(services):
        if not isinstance(service, dict):
            raise ValueError(f"services[{index}] должен быть объектом")
        identifier = str(service.get("id", "")).strip()
        if not identifier or identifier in service_ids:
            raise ValueError(f"services[{index}].id обязателен и должен быть уникальным")
        service_ids.add(identifier)
        ports = service.get("ports") or []
        if not isinstance(ports, list) or any(
            isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
            for port in ports
        ):
            raise ValueError(f"services[{index}].ports должен содержать корректные порты")
        normalized_services.append({
            "id": identifier,
            "kind": str(service.get("kind", "custom")),
            "ports": sorted(set(ports)),
            "enabled": bool(service.get("enabled", True)),
        })
    lists = value.get("lists") or {}
    if not isinstance(lists, dict):
        raise ValueError("lists должен быть объектом")
    sources = lists.get("sources") or []
    if not isinstance(sources, list):
        raise ValueError("lists.sources должен быть списком")
    normalized_sources = []
    source_ids: set[str] = set()
    for index, source in enumerate(sources):
        if not isinstance(source, dict):
            raise ValueError(f"lists.sources[{index}] должен быть объектом")
        identifier = str(source.get("id", "")).strip()
        if not identifier or identifier in source_ids or not identifier.replace("-", "").replace("_", "").isalnum():
            raise ValueError(f"lists.sources[{index}].id некорректен или не уникален")
        source_ids.add(identifier)
        url = str(source.get("url", "")).strip()
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError(f"lists.sources[{index}].url должен быть публичным HTTPS URL без учётных данных")
        license_name = str(source.get("license", "")).strip()
        if not license_name:
            raise ValueError(f"lists.sources[{index}].license обязателен")
        sha256 = str(source.get("sha256", "")).strip().lower()
        if sha256 and (len(sha256) != 64 or any(ch not in "0123456789abcdef" for ch in sha256)):
            raise ValueError(f"lists.sources[{index}].sha256 должен быть SHA-256 в hex")
        normalized_sources.append({
            "id": identifier,
            "url": url,
            "format": "cidr-lines",
            "license": license_name,
            "effect": str(source.get("effect", "observe")),
            "module": str(source.get("module", "threat_feeds")),
            "enabled": bool(source.get("enabled", True)),
            "sha256": sha256,
            "min_entries": positive_int(source.get("min_entries", 1), f"lists.sources[{index}].min_entries", maximum=10_000_000),
            "max_entries": positive_int(source.get("max_entries", 2_000_000), f"lists.sources[{index}].max_entries", maximum=10_000_000),
            "max_age_hours": positive_int(source.get("max_age_hours", 48), f"lists.sources[{index}].max_age_hours", maximum=8760),
        })
        if normalized_sources[-1]["effect"] not in {"observe", "deny"}:
            raise ValueError(f"lists.sources[{index}].effect должен быть observe или deny")
        if normalized_sources[-1]["module"] not in MODULE_CATALOG:
            raise ValueError(f"lists.sources[{index}].module содержит неизвестный модуль")
        if normalized_sources[-1]["min_entries"] > normalized_sources[-1]["max_entries"]:
            raise ValueError(f"lists.sources[{index}]: min_entries больше max_entries")
    return {
        "schema_version": 1,
        "mode": mode,
        "profile": profile,
        "modules": normalized_modules,
        "node": {"id": node_id, "role": str(node.get("role", "standalone"))},
        "thresholds": normalized_thresholds,
        "trusted": normalized_trusted,
        "inline_lists": normalized_inline,
        "services": normalized_services,
        "lists": {"sources": normalized_sources},
    }


def effective_modules(policy: dict) -> list[dict]:
    policy = validate_policy(policy)
    profile = policy["profile"]
    defaults = PROFILE_MODES.get(profile, PROFILE_MODES["audit"])
    result = []
    for identifier, definition in MODULE_CATALOG.items():
        configured = policy["modules"].get(identifier, {"mode": "inherit", "services": []})
        requested = configured["mode"]
        if profile == "custom" and requested == "inherit":
            effective = "observe"
        else:
            effective = defaults.get(identifier, "observe") if requested == "inherit" else requested
        result.append({
            "id": identifier, "title": definition["title"],
            "configured_mode": requested, "effective_mode": effective,
            "services": configured["services"] or definition["services"],
        })
    return result


def module_modes(policy: dict) -> dict[str, str]:
    return {item["id"]: item["effective_mode"] for item in effective_modules(policy)}


def decision_action(global_mode: str, module_mode: str, *, force_observe: bool = False) -> str:
    if module_mode == "off":
        return "allow"
    if module_mode == "learn":
        return "learn"
    if module_mode == "observe" or force_observe:
        return "observe"
    if module_mode == "soft":
        return "would_limit" if global_mode == "observe" else "limit"
    return "would_block" if global_mode == "observe" else "block"


def observation_details(value: dict) -> dict:
    """Describe what an address actually did, separately from reputation."""
    kind = str(value.get("kind") or "unknown")
    outcome = str(value.get("outcome") or "unknown")
    path = str(value.get("path") or "")
    lowered = path.casefold()
    if kind == "auth" and outcome == "failed":
        return {
            "id": "ssh-login-failure", "module": "ssh_bruteforce",
            "title": "неудачная попытка входа SSH", "activity": True,
            "severity": "warning",
        }
    if any(marker in lowered for marker in EXCHANGE_PATH_MARKERS):
        return {
            "id": "exchange-probe", "module": "web_scanners",
            "title": "поиск Microsoft Exchange/Autodiscover", "activity": True,
            "severity": "danger",
        }
    if kind == "scanner" or any(marker in lowered for marker in SCANNER_PATH_MARKERS):
        return {
            "id": "web-probe", "module": "web_scanners",
            "title": "поиск служебных файлов или уязвимых панелей", "activity": True,
            "severity": "danger",
        }
    if kind == "bot":
        return {
            "id": "automated-client", "module": "known_bots",
            "title": "автоматизированный HTTP-клиент", "activity": True,
            "severity": "warning",
        }
    if kind == "http":
        return {
            "id": "web-request", "module": "", "title": "обычный HTTP-запрос",
            "activity": False, "severity": "info",
        }
    return {
        "id": "legacy-connection", "module": "",
        "title": "старый журнал — подробности обращения не сохранены",
        "activity": False, "severity": "info",
    }


def update_policy_setting(
    policy_path: pathlib.Path, state_root: pathlib.Path, *,
    profile: str | None = None, module_id: str | None = None, module_mode: str | None = None,
    source_id: str | None = None, source_enabled: bool | None = None,
) -> dict:
    raw = load_object(policy_path)
    candidate = json.loads(json.dumps(raw))
    if profile is not None:
        if profile not in PROFILES:
            raise ValueError("неизвестный профиль Guard")
        candidate["profile"] = profile
    if module_id is not None:
        if module_id not in MODULE_CATALOG:
            raise ValueError("неизвестный модуль Guard")
        if module_mode not in MODULE_MODES:
            raise ValueError("неизвестный режим модуля Guard")
        modules = candidate.setdefault("modules", {})
        current = modules.get(module_id, {})
        if isinstance(current, str):
            current = {"mode": current}
        modules[module_id] = {**current, "mode": module_mode}
    if source_id is not None:
        sources = ((candidate.get("lists") or {}).get("sources") or [])
        source = next((item for item in sources if str(item.get("id")) == source_id), None)
        if source is None:
            raise ValueError("неизвестный источник Guard")
        if source_enabled is None:
            raise ValueError("не указано состояние источника Guard")
        source["enabled"] = bool(source_enabled)
    normalized = validate_policy(candidate)
    backup = state_root / "backups" / (
        "policy-" + utc_now().strftime("%Y%m%dT%H%M%S.%fZ") + ".json"
    )
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(policy_path, backup)
    try:
        atomic_json(policy_path, candidate)
        confirmed = validate_policy(load_object(policy_path))
    except Exception:
        shutil.copy2(backup, policy_path)
        raise
    return {
        "updated": True, "backup": str(backup),
        "profile": confirmed["profile"], "mode": confirmed["mode"],
        "modules": effective_modules(confirmed),
    }


def address_status(policy: dict, address: str) -> dict:
    policy = validate_policy(policy)
    parsed = ipaddress.ip_address(address.split("%", 1)[0])
    trusted_values = [
        *policy["trusted"]["allow_cidrs"],
        *policy["trusted"]["management_cidrs"],
        *policy["inline_lists"]["allow_cidrs"],
        *[
            f"{value}/{ipaddress.ip_address(value).max_prefixlen}"
            for value in local_node_addresses()
        ],
    ]
    blocked_values = policy["inline_lists"]["deny_cidrs"]
    return {
        "remote_ip": str(parsed),
        "cidr": f"{parsed}/{parsed.max_prefixlen}",
        "trusted": contains(parsed, networks(trusted_values)),
        "management": contains(parsed, networks(policy["trusted"]["management_cidrs"])),
        "manual_block": contains(parsed, networks(blocked_values)),
    }


def active_ssh_peers() -> set[str]:
    """Return remote IPs of current SSH sessions without trusting shell text."""
    executable = shutil.which("ss")
    if not executable:
        return set()
    result = subprocess.run(
        [executable, "-Htn", "state", "established"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        return set()
    peers = set()
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        local, remote = fields[-2:]
        local_port = local.rsplit(":", 1)[-1]
        if local_port != "22":
            continue
        remote_host = remote.rsplit(":", 1)[0].strip("[]")
        try:
            peers.add(str(ipaddress.ip_address(remote_host.split("%", 1)[0])))
        except ValueError:
            continue
    return peers


def local_node_addresses() -> set[str]:
    """Discover addresses assigned to this node for self-check exclusion."""
    result: set[str] = set()
    executable = shutil.which("ip")
    if executable:
        value = subprocess.run(
            [executable, "-j", "address", "show"],
            capture_output=True, text=True, check=False,
        )
        if value.returncode == 0:
            try:
                for interface in json.loads(value.stdout):
                    for item in interface.get("addr_info") or []:
                        address = ipaddress.ip_address(str(item.get("local") or "").split("%", 1)[0])
                        result.add(str(address))
            except (ValueError, json.JSONDecodeError, TypeError):
                pass
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None):
            result.add(str(ipaddress.ip_address(item[4][0].split("%", 1)[0])))
    except (socket.gaierror, ValueError):
        pass
    result.update({"127.0.0.1", "::1"})
    return result


def is_local_node_event(value: dict, addresses: set[str] | None = None) -> bool:
    addresses = local_node_addresses() if addresses is None else addresses
    try:
        address = str(ipaddress.ip_address(str(value.get("remote_ip") or "").split("%", 1)[0]))
    except ValueError:
        return False
    return address in addresses


def set_address_classification(
    policy_path: pathlib.Path, state_root: pathlib.Path, address: str,
    target: str, enabled: bool,
) -> dict:
    if target not in {"trusted", "blocked"}:
        raise ValueError("неизвестный список адресов Guard")
    raw = load_object(policy_path)
    current_policy = validate_policy(raw)
    state = address_status(current_policy, address)
    if target == "blocked" and enabled and state["management"]:
        raise ValueError("управляющий адрес ноды нельзя добавить в блок-лист")
    if target == "blocked" and enabled and state["remote_ip"] in local_node_addresses():
        raise ValueError("собственный адрес ноды нельзя добавить в блок-лист")
    if target == "blocked" and enabled and state["remote_ip"] in active_ssh_peers():
        raise ValueError("этот IP сейчас использует SSH: блокировка может закрыть ваш доступ")
    candidate = json.loads(json.dumps(raw))
    trust_values = candidate.setdefault("trusted", {}).setdefault("allow_cidrs", [])
    deny_values = candidate.setdefault("inline_lists", {}).setdefault("deny_cidrs", [])
    cidr = state["cidr"]
    selected = trust_values if target == "trusted" else deny_values
    opposite = deny_values if target == "trusted" else trust_values
    selected[:] = [item for item in selected if str(item) != cidr]
    if enabled:
        selected.append(cidr)
        opposite[:] = [item for item in opposite if str(item) != cidr]
    validate_policy(candidate)
    backup = state_root / "backups" / (
        "policy-address-" + utc_now().strftime("%Y%m%dT%H%M%S.%fZ") + ".json"
    )
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(policy_path, backup)
    try:
        atomic_json(policy_path, candidate)
        confirmed = validate_policy(load_object(policy_path))
        enforcement = "not-applied"
        if enforcement_installed(state_root):
            sync_enforcement(confirmed, state_root)
            enforcement = "applied"
        decision_action_name = {
            ("trusted", True): "trust",
            ("trusted", False): "remove-trust",
            ("blocked", True): "permanent-ban",
            ("blocked", False): "unban",
        }[(target, enabled)]
        append_jsonl(state_root / "decision-history.jsonl", [{
            "schema_version": 1,
            "decision_id": uuid.uuid4().hex[:20],
            "timestamp": iso(),
            "remote_ip": str(state["remote_ip"]),
            "target": cidr,
            "decision": decision_action_name,
            "origin": "operator",
            "reason": "manual-action",
            "enforcement": enforcement,
        }])
    except Exception:
        shutil.copy2(backup, policy_path)
        if enforcement_installed(state_root):
            sync_enforcement(current_policy, state_root)
        raise
    return {
        "updated": True, "backup": str(backup),
        "address": address_status(confirmed, str(state["remote_ip"])),
    }


def source_status(policy: dict, state_root: pathlib.Path) -> list[dict]:
    policy = validate_policy(policy)
    manifest, warnings = active_manifest(state_root)
    active = {
        str(item.get("id")): item for item in (manifest or {}).get("sources", [])
        if isinstance(item, dict)
    }
    return [{
        "id": source["id"], "enabled": source["enabled"],
        "effect": source["effect"], "module": source["module"],
        "license": source["license"], "active": source["id"] in active,
        "entries": int((active.get(source["id"]) or {}).get("entries", 0)),
        "ipv4": int((active.get(source["id"]) or {}).get("ipv4", 0)),
        "ipv6": int((active.get(source["id"]) or {}).get("ipv6", 0)),
        "warnings": warnings,
    } for source in policy["lists"]["sources"]]


def set_source_enabled(
    policy_path: pathlib.Path, state_root: pathlib.Path, source_id: str, enabled: bool,
    fetch: Callable[[str], tuple[bytes, str]] | None = None,
) -> dict:
    changed = update_policy_setting(
        policy_path, state_root, source_id=source_id, source_enabled=enabled,
    )
    try:
        policy = validate_policy(load_object(policy_path))
        updated = update_lists(policy, state_root, fetch or default_fetch)
    except Exception:
        shutil.copy2(pathlib.Path(changed["backup"]), policy_path)
        raise
    return {
        "updated": True, "source_id": source_id, "enabled": enabled,
        "backup": changed["backup"], "lists": updated,
        "sources": source_status(policy, state_root),
    }


def parse_timestamp(value: object) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("event.timestamp обязателен")
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as error:
        raise ValueError(f"некорректное время события: {value}") from error
    if parsed.tzinfo is None:
        raise ValueError("event.timestamp должен содержать часовой пояс")
    return parsed.astimezone(timezone.utc)


def normalize_event(value: dict) -> dict:
    if not isinstance(value, dict):
        raise ValueError("событие должно быть объектом")
    try:
        address = ipaddress.ip_address(str(value.get("remote_ip", "")).split("%", 1)[0])
    except ValueError as error:
        raise ValueError("event.remote_ip должен быть IPv4 или IPv6") from error
    kind = str(value.get("kind", "custom"))
    outcome = str(value.get("outcome", "unknown"))
    if kind not in EVENT_KINDS:
        raise ValueError(f"неподдерживаемый event.kind: {kind}")
    if outcome not in OUTCOMES:
        raise ValueError(f"неподдерживаемый event.outcome: {outcome}")
    return {
        "timestamp": parse_timestamp(value.get("timestamp")),
        "remote_ip": str(address),
        "service": str(value.get("service", "unknown"))[:128],
        "kind": kind,
        "outcome": outcome,
        "path": str(value.get("path", ""))[:2048],
        "source": str(value.get("source", "adapter"))[:128],
        "username": str(value.get("username", ""))[:128],
        "auth_method": str(value.get("auth_method", ""))[:64],
        "http_method": str(value.get("http_method", ""))[:16],
        "http_status": int(value.get("http_status", 0) or 0),
    }


def networks(values: Iterable[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    return [ipaddress.ip_network(value, strict=False) for value in values]


def contains(address: ipaddress._BaseAddress, values: list) -> bool:
    return any(address.version == network.version and address in network for network in values)


def network_index(values: Iterable[str]) -> dict[int, tuple[list[int], list[int]]]:
    """Index CIDRs once for repeated address lookups in the security view."""
    by_version: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
    for network in networks(values):
        by_version[network.version].append(
            (int(network.network_address), int(network.broadcast_address)))
    result = {}
    for version, ranges in by_version.items():
        merged: list[tuple[int, int]] = []
        for start, end in sorted(ranges):
            if merged and start <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        result[version] = ([start for start, _ in merged], [end for _, end in merged])
    return result


def indexed_contains(address: ipaddress._BaseAddress, index: dict) -> bool:
    starts, ends = index[address.version]
    position = bisect_right(starts, int(address)) - 1
    return position >= 0 and int(address) <= ends[position]


def evaluate_events(
    policy: dict, raw_events: Iterable[dict], external_cidrs: Iterable[str] = (),
    external_observe_cidrs: Iterable[str] = (), external_sources: Iterable[dict] = (),
) -> list[dict]:
    policy = validate_policy(policy)
    modes = module_modes(policy)
    allow = networks([
        *policy["trusted"]["allow_cidrs"],
        *policy["trusted"]["management_cidrs"],
        *policy["inline_lists"]["allow_cidrs"],
    ])
    manual_deny = networks(policy["inline_lists"]["deny_cidrs"])
    legacy_deny = networks(external_cidrs)
    watch = networks(external_observe_cidrs)
    prepared_sources = []
    for source in external_sources:
        effect = str(source.get("effect", "observe"))
        module = str(source.get("module", "threat_feeds"))
        if effect not in {"observe", "deny"} or module not in MODULE_CATALOG:
            raise ValueError("активный источник содержит неизвестный режим или модуль")
        prepared_sources.append({
            "id": str(source.get("id", "external")), "effect": effect, "module": module,
            "networks": networks(source.get("cidrs", [])),
        })
    threshold = policy["thresholds"]
    windows: dict[str, deque[datetime]] = defaultdict(deque)
    failures: dict[str, deque[datetime]] = defaultdict(deque)
    paths: dict[str, deque[tuple[datetime, str]]] = defaultdict(deque)
    decisions = []
    for raw in raw_events:
        event = normalize_event(raw)
        address = ipaddress.ip_address(event["remote_ip"])
        now = event["timestamp"]
        cutoff = now.timestamp() - threshold["window_seconds"]
        for queue in (windows[event["remote_ip"]], failures[event["remote_ip"]]):
            while queue and queue[0].timestamp() < cutoff:
                queue.popleft()
        path_queue = paths[event["remote_ip"]]
        while path_queue and path_queue[0][0].timestamp() < cutoff:
            path_queue.popleft()
        windows[event["remote_ip"]].append(now)
        if event["kind"] == "auth" and event["outcome"] == "failed":
            failures[event["remote_ip"]].append(now)
        if event["path"]:
            path_queue.append((now, event["path"]))
        reason = "accepted"
        suspicious = False
        force_observe = False
        matched_module = ""
        matched_source = ""
        reputation_matches = []
        source_match = next(
            (source for source in prepared_sources if contains(address, source["networks"])), None,
        )
        if source_match:
            matched_source = source_match["id"]
            reputation_matches.append({
                "id": source_match["id"],
                "module": source_match["module"],
                "effect": source_match["effect"],
            })
        elif contains(address, legacy_deny):
            matched_source = "legacy-deny"
            reputation_matches.append({
                "id": "legacy-deny", "module": "threat_feeds", "effect": "deny",
            })
        elif contains(address, watch):
            matched_source = "legacy-watch"
            reputation_matches.append({
                "id": "legacy-watch", "module": "threat_feeds", "effect": "observe",
            })

        # Behaviour and reputation are independent signals.  A list match must
        # never hide what the address actually did (scanner path, SSH brute
        # force, bot or rate spike).  Manual policy still has priority.
        observation = observation_details(event)
        behavior_reason = ""
        behavior_module = ""
        if observation["id"] == "exchange-probe":
            behavior_reason, behavior_module = "exchange-probe", "web_scanners"
        elif observation["id"] == "web-probe":
            behavior_reason, behavior_module = "known-scanner-path", "web_scanners"
        elif event["kind"] == "bot":
            behavior_reason, behavior_module = "known-bot-agent", "known_bots"
        elif len(failures[event["remote_ip"]]) >= threshold["max_auth_failures"]:
            behavior_reason, behavior_module = "auth-failure-threshold", "ssh_bruteforce"
        elif len({item[1] for item in path_queue}) >= threshold["max_distinct_paths"]:
            behavior_reason, behavior_module = "path-scan-threshold", "web_scanners"
        elif len(windows[event["remote_ip"]]) >= threshold["max_events_per_ip"]:
            behavior_reason, behavior_module = "rate-threshold", "request_rate"

        if contains(address, allow):
            reason = "trusted-source"
        elif contains(address, manual_deny):
            suspicious, reason, matched_module = True, "deny-list", "manual_rules"
        elif behavior_reason:
            suspicious, reason, matched_module = True, behavior_reason, behavior_module
        else:
            if source_match:
                suspicious = True
                force_observe = source_match["effect"] == "observe"
                reason = "watch-list" if force_observe else "deny-list"
                matched_module = source_match["module"]
                matched_source = source_match["id"]
            elif contains(address, legacy_deny):
                suspicious, reason, matched_module = True, "deny-list", "threat_feeds"
            elif contains(address, watch):
                suspicious, force_observe, reason, matched_module = True, True, "watch-list", "threat_feeds"
        if reason == "trusted-source":
            pass
        elif suspicious:
            pass
        action = "allow"
        active_mode = "off"
        if suspicious:
            active_mode = modes[matched_module]
            action = decision_action(policy["mode"], active_mode, force_observe=force_observe)
        identity = "|".join((
            event["timestamp"].isoformat(), event["remote_ip"], event["service"],
            event["kind"], event["outcome"], event["path"], event["source"],
        ))
        decisions.append({
            "schema_version": 1,
            "event_id": hashlib.sha256(identity.encode()).hexdigest()[:24],
            "timestamp": event["timestamp"].isoformat(),
            "node_id": policy["node"]["id"],
            "remote_ip": event["remote_ip"],
            "service": event["service"],
            "kind": event["kind"],
            "outcome": event["outcome"],
            "path": event["path"],
            "source": event["source"],
            "username": event["username"],
            "auth_method": event["auth_method"],
            "http_method": event["http_method"],
            "http_status": event["http_status"],
            "action": action,
            "reason": reason,
            "module": matched_module or None,
            "module_mode": active_mode if suspicious else None,
            "list_source": matched_source or None,
            "reputation_matches": reputation_matches,
            "observation": observation,
            "mode": policy["mode"],
            "temporary_block_seconds": threshold["temporary_block_seconds"] if suspicious else 0,
            "counters": {
                "events": len(windows[event["remote_ip"]]),
                "auth_failures": len(failures[event["remote_ip"]]),
                "distinct_paths": len({item[1] for item in path_queue}),
            },
        })
    return decisions


def redact_path(target: str) -> str:
    """Remove queries and token-like path segments before an event is stored."""
    try:
        path = urllib.parse.urlsplit(target).path
    except ValueError:
        path = "/[invalid]"
    segments = []
    for raw in path.split("/"):
        segment = urllib.parse.unquote(raw)[:256]
        compact = re.sub(r"[^A-Za-z0-9]", "", segment)
        token_like = len(segment) >= 16 and len(compact) >= 14
        uuid_like = bool(re.fullmatch(r"[0-9a-fA-F-]{32,36}", segment))
        segments.append("[token]" if token_like or uuid_like else segment)
    return "/".join(segments)[:512] or "/"


def nginx_event(line: str) -> dict | None:
    match = NGINX_COMBINED.match(line.strip())
    if not match:
        return None
    try:
        timestamp = datetime.strptime(match.group("time"), "%d/%b/%Y:%H:%M:%S %z")
        ipaddress.ip_address(match.group("ip").split("%", 1)[0])
    except ValueError:
        return None
    path = redact_path(match.group("target"))
    lowered = path.casefold()
    status = int(match.group("status"))
    service = "public-web"
    if "/panel/" in lowered:
        service = "panel"
    elif "/sub/" in lowered or "subscription" in lowered:
        service = "subscription"
    scanner = any(marker in lowered for marker in SCANNER_PATH_MARKERS)
    agent = match.group("agent").casefold()
    bot = any(marker in agent for marker in BOT_AGENT_MARKERS)
    return {
        "timestamp": timestamp.isoformat(), "remote_ip": match.group("ip"),
        "service": service, "kind": "scanner" if scanner else "bot" if bot else "http",
        "outcome": "failed" if status >= 400 else "ok", "path": path,
        "http_method": match.group("method"), "http_status": status,
        "source": "nginx-access",
    }


def ssh_event(value: dict) -> dict | None:
    message = str(value.get("MESSAGE", ""))
    failed_login = re.search(
        r"Failed (?P<method>password|publickey) for (?:invalid user )?"
        r"(?P<user>[^ ]+) from (?P<ip>[0-9a-fA-F:.]+)", message,
    )
    invalid_user = re.search(
        r"Invalid user (?P<user>[^ ]+) from (?P<ip>[0-9a-fA-F:.]+)", message,
    )
    pam_failure = re.search(
        r"authentication failure.*?rhost=(?P<ip>[0-9a-fA-F:.]+)"
        r"(?:.*?user=(?P<user>[^ ]+))?", message,
    )
    accepted = re.search(
        r"Accepted (?P<method>password|publickey) for (?P<user>[^ ]+) "
        r"from (?P<ip>[0-9a-fA-F:.]+)", message,
    )
    failed = failed_login or invalid_user or pam_failure
    match = failed or accepted
    if not match:
        return None
    try:
        address = str(ipaddress.ip_address(match.group("ip")))
        micros = int(value.get("__REALTIME_TIMESTAMP", 0))
        timestamp = datetime.fromtimestamp(micros / 1_000_000, tz=timezone.utc)
    except (ValueError, TypeError, OSError):
        return None
    return {
        "timestamp": timestamp.isoformat(), "remote_ip": address,
        "service": "ssh", "kind": "auth",
        "outcome": "failed" if failed else "ok", "path": "",
        "username": str(match.groupdict().get("user") or "")[:128],
        "auth_method": str(match.groupdict().get("method") or "unknown")[:64],
        "source": "journald-ssh",
    }


def read_nginx_events(path: pathlib.Path, cursor: dict | None) -> tuple[list[dict], dict]:
    stat = path.stat()
    inode = int(stat.st_ino)
    if not cursor:
        # Installation starts at EOF and observes only new traffic.
        return [], {"inode": inode, "offset": int(stat.st_size)}
    offset = int(cursor.get("offset", 0)) if int(cursor.get("inode", -1)) == inode else 0
    if offset < 0 or offset > stat.st_size:
        offset = 0
    values = []
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        stream.seek(offset)
        for line in stream:
            parsed = nginx_event(line)
            if parsed:
                values.append(parsed)
        offset = stream.tell()
    return values, {"inode": inode, "offset": offset}


def journal_cursor_files(cursor, roots=None):
    """Skip only archives proven older by the same journal sequence ID.

    Archive names contain the FIRST sequence number. Keep the predecessor
    archive (which can contain the cursor), every successor, active files and
    all unknown/other sequence IDs. Never prune by mtime or wall-clock age.
    """
    try:
        parts = dict(item.split('=', 1) for item in cursor.split(';'))
        sequence = int(parts['i'], 16)
        identity = parts['s']
        if not re.fullmatch(r'[0-9a-f]{32}', identity):
            return []
    except (AttributeError, ValueError, KeyError):
        return []
    roots = roots or [pathlib.Path('/var/log/journal'), pathlib.Path('/run/log/journal')]
    files = sorted({path for root in roots for path in root.glob('*/*.journal')})
    matching = []
    for path in files:
        match = re.search(r'@' + identity + r'-([0-9a-f]+)-[0-9a-f]+\.journal$', path.name)
        if match:
            matching.append((int(match[1], 16), path))
    prior = [number for number, path in matching if number <= sequence]
    if not prior:
        return []  # unknown archive layout: use journalctl's normal discovery
    floor = max(prior)
    excluded = {path for number, path in matching if number < floor}
    return ['--file=' + str(path) for path in files if path not in excluded]


def journal_events(cursor: str | None) -> tuple[list[dict], str | None]:
    journalctl = shutil.which("journalctl")
    if not journalctl:
        return [], cursor
    base = [journalctl, "-u", "sshd.service", "-u", "ssh.service", "--no-pager", "-o", "json"]
    if not cursor:
        result = subprocess.run([*base, "-n", "1"], capture_output=True, text=True, check=False)
        rows = [json.loads(line) for line in result.stdout.splitlines() if line.strip().startswith("{")]
        latest = str(rows[-1].get("__CURSOR", "")) if rows else None
        return [], latest or None
    def active_files():
        return {(str(path), path.stat().st_ino) for root in ('/var/log/journal', '/run/log/journal')
                for path in pathlib.Path(root).glob('*/*.journal') if '@' not in path.name}
    # Rotation may move system.journal between discovery and opening it.
    # In that case retry from the SAME cursor using normal file discovery.
    before = active_files()
    result = subprocess.run([*base, *journal_cursor_files(cursor), f"--after-cursor={cursor}"], capture_output=True, text=True, check=False)
    if result.returncode or active_files() != before:
        result = subprocess.run([*base, f"--after-cursor={cursor}"], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError("не удалось прочитать журнал SSH: " + result.stderr.strip())
    events = []
    latest = cursor
    for line in result.stdout.splitlines():
        if not line.strip().startswith("{"):
            continue
        value = json.loads(line)
        latest = str(value.get("__CURSOR", latest))
        parsed = ssh_event(value)
        if parsed:
            events.append(parsed)
    return events, latest


def append_jsonl(path: pathlib.Path, values: Iterable[dict]) -> int:
    rows = list(values)
    if not rows:
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        os.chmod(path, 0o600)
        for value in rows:
            stream.write(json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    return len(rows)


def update_metrics(
    state_root: pathlib.Path, *, collected: list[dict], evaluated: list[dict],
    stored: list[dict], local_discarded: int,
) -> dict:
    target = state_root / "metrics.json"
    try:
        value = load_object(target) if target.is_file() else {
            "schema_version": 1, "started_at": iso(), "days": {},
        }
    except (OSError, ValueError, json.JSONDecodeError):
        value = {"schema_version": 1, "started_at": iso(), "days": {}}
    value.setdefault("started_at", iso())
    days = value.setdefault("days", {})
    day_key = utc_now().date().isoformat()
    day = days.setdefault(day_key, {
        "analyzed": 0, "local_self_checks": 0, "ordinary": 0, "security": 0,
        "actions": {}, "modules": {}, "services": {},
    })
    day["analyzed"] += len(collected)
    day["local_self_checks"] += local_discarded
    day["ordinary"] += max(0, len(evaluated) - len(stored))
    day["security"] += len(stored)
    for item in evaluated:
        action = str(item.get("action") or "allow")
        day["actions"][action] = int(day["actions"].get(action, 0)) + 1
        module = str(item.get("module") or "")
        if module:
            day["modules"][module] = int(day["modules"].get(module, 0)) + 1
        service = str(item.get("service") or "unknown")
        day["services"][service] = int(day["services"].get(service, 0)) + 1
    cutoff = (utc_now().date() - timedelta(days=31)).isoformat()
    value["days"] = {key: days[key] for key in sorted(days) if key >= cutoff}
    value["updated_at"] = iso()
    atomic_json(target, value)
    return value


def _sum_metric_days(value: dict, count: int) -> dict:
    cutoff = utc_now().date() - timedelta(days=count - 1)
    selected = []
    for key, item in (value.get("days") or {}).items():
        try:
            if datetime.fromisoformat(key).date() >= cutoff and isinstance(item, dict):
                selected.append(item)
        except ValueError:
            continue
    result = {"analyzed": 0, "local_self_checks": 0, "ordinary": 0, "security": 0}
    for item in selected:
        for key in result:
            result[key] += int(item.get(key) or 0)
    return result


def stored_security_event(value: dict) -> bool:
    """Keep evidence and decisions, never the ordinary successful web stream."""
    if str(value.get("reason") or "") in {"accepted", "trusted-source"}:
        return False
    if value.get("module") or value.get("list_source") or value.get("reputation_matches"):
        return True
    if str(value.get("action") or "allow") != "allow":
        return True
    observation = value.get("observation")
    if not isinstance(observation, dict):
        observation = observation_details(value)
    return bool(observation.get("activity"))


def _prune_jsonl(
    path: pathlib.Path, *, cutoff: datetime, maximum: int,
    predicate: Callable[[dict], bool] | None = None,
) -> dict:
    before_size = path.stat().st_size if path.is_file() else 0
    before_rows = 0
    kept: deque[dict] = deque(maxlen=maximum)
    if path.is_file():
        with path.open("r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                before_rows += 1
                try:
                    value = json.loads(line)
                    timestamp = parse_timestamp(value.get("timestamp"))
                except (ValueError, json.JSONDecodeError, TypeError):
                    continue
                if timestamp < cutoff or (predicate and not predicate(value)):
                    continue
                kept.append(value)
    temporary = path.with_name(f".{path.name}.retention")
    temporary.parent.mkdir(parents=True, exist_ok=True)
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        for value in kept:
            stream.write(json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    after_size = path.stat().st_size
    return {
        "before_rows": before_rows, "after_rows": len(kept),
        "before_bytes": before_size, "after_bytes": after_size,
        "reclaimed_bytes": max(0, before_size - after_size),
    }


def _prune_directories(parent: pathlib.Path, *, keep: int, preserve: set[str] | None = None) -> dict:
    preserve = preserve or set()
    directories = sorted(
        (item for item in parent.iterdir() if item.is_dir()),
        key=lambda item: (item.stat().st_mtime_ns, item.name), reverse=True,
    ) if parent.is_dir() else []
    available = {item.name for item in directories}
    kept_names = preserve & available
    for item in directories:
        if len(kept_names) >= keep:
            break
        kept_names.add(item.name)
    removed = []
    for item in directories:
        if item.name not in kept_names:
            shutil.rmtree(item)
            removed.append(item.name)
    return {"kept": len(directories) - len(removed), "removed": removed}


def prune_state(state_root: pathlib.Path, *, force: bool = False) -> dict:
    """Bound journals, list generations and backups with an auditable report."""
    marker = state_root / "retention.json"
    if marker.is_file() and not force:
        try:
            previous = load_object(marker)
            if utc_now() - parse_timestamp(previous.get("completed_at")) < timedelta(hours=6):
                return {**previous, "skipped": True}
        except (OSError, ValueError, json.JSONDecodeError):
            pass
    now = utc_now()
    local_addresses = local_node_addresses()
    events = _prune_jsonl(
        state_root / "events.jsonl", cutoff=now - timedelta(days=7),
        maximum=20_000,
        predicate=lambda item: stored_security_event(item)
        and not is_local_node_event(item, local_addresses),
    )
    decisions = _prune_jsonl(
        state_root / "decision-history.jsonl", cutoff=now - timedelta(days=365),
        maximum=5_000,
    )
    preserve = set()
    for pointer_name in ("current.json", "previous.json"):
        pointer = state_root / "lists" / pointer_name
        if pointer.is_file():
            try:
                transaction = str(load_object(pointer).get("transaction") or "")
                if transaction and pathlib.Path(transaction).name == transaction:
                    preserve.add(transaction)
            except (OSError, ValueError, json.JSONDecodeError):
                pass
    versions = _prune_directories(
        state_root / "lists" / "versions", keep=3, preserve=preserve,
    )
    backups = _prune_directories(state_root / "backups", keep=10)
    result = {
        "schema_version": 1, "completed_at": iso(now), "skipped": False,
        "policy": {
            "events_days": 7, "max_events": 20_000,
            "decisions_days": 365, "max_decisions": 5_000,
            "list_versions": 3, "backups": 10,
        },
        "events": events, "decisions": decisions,
        "list_versions": versions, "backups": backups,
    }
    atomic_json(marker, result)
    return result


def refresh_offenders(policy: dict, state_root: pathlib.Path) -> dict:
    """Bounded local history of reached rule thresholds, never a firewall deny list."""
    now = utc_now()
    cutoff = now - timedelta(days=30)
    hidden_path = state_root / 'offenders-hidden.json'
    hidden = load_object(hidden_path) if hidden_path.is_file() else {}
    hidden = dict(sorted(((k, v) for k, v in hidden.items() if parse_timestamp(v) >= cutoff),
                         key=lambda pair: pair[1], reverse=True)[:5000])
    excluded = networks([*policy['trusted']['allow_cidrs'], *policy['trusted']['management_cidrs'],
                         *policy['inline_lists']['allow_cidrs']])
    local = local_node_addresses() | active_ssh_peers()
    known = {r['id'] for r in STRICT_TRIAL_RULES['rules']}
    groups, seen = {}, set()
    for row in read_jsonl(state_root / 'decision-history.jsonl')[-5000:]:
        rule = row.get('rule_id') or row.get('origin')
        if rule not in known or row.get('decision') not in {'temporary-ban', 'ban-requested'}:
            continue
        try:
            address = str(ipaddress.ip_address(row['remote_ip']))
            stamp = parse_timestamp(row.get('timestamp') or row.get('created_at'))
        except (ValueError, KeyError, TypeError):
            continue
        if not cutoff <= stamp <= now or address in local or contains(ipaddress.ip_address(address), excluded):
            continue
        if address in hidden and stamp <= parse_timestamp(hidden[address]):
            continue
        identity = row.get('ban_id') or (address, iso(stamp), rule, row.get('scope'))
        if identity in seen:
            continue
        seen.add(identity)
        item = groups.setdefault(address, {'remote_ip': address, 'first_seen': iso(stamp),
            'last_seen': iso(stamp), 'decisions': 0, 'services': [], 'rules': [],
            'reputation_sources': [], 'evidence': []})
        item['first_seen'] = min(item['first_seen'], iso(stamp))
        item['last_seen'] = max(item['last_seen'], iso(stamp))
        item['decisions'] += 1
        for key, values in [('services', ['ssh' if rule.startswith('ssh-') else 'web']),
                            ('rules', [rule]), ('reputation_sources', row.get('reputation_sources') or [])]:
            item[key] = sorted(set(item[key]) | {str(v) for v in values})
        item['evidence'].append({'timestamp': iso(stamp), 'rule': rule,
            'events': row.get('events'), 'window_seconds': row.get('window_seconds'),
            'decision': row['decision'], 'enforcement': row.get('enforcement', 'unknown')})
    items = sorted(groups.values(), key=lambda item: item['last_seen'], reverse=True)[:5000]
    for item in items:
        item['evidence'] = sorted(item['evidence'], key=lambda e: e['timestamp'], reverse=True)[:10]
    value = {'schema_version': 1, 'updated_at': iso(now), 'retention_days': 30,
             'max_addresses': 5000, 'source_limit': 5000, 'items': items,
             'note': 'История срабатываний правил; текущий бан проверяется отдельно. Список сам не блокирует.'}
    atomic_json(state_root / 'offenders.json', value)
    if hidden_path.is_file():
        atomic_json(hidden_path, hidden)
    return value


def offenders_report(state_root: pathlib.Path, *, page: int = 1, limit: int = 7, address: str = '') -> dict:
    page = positive_int(page, 'Страница', maximum=100000)
    limit = positive_int(limit, 'Размер страницы', maximum=100)
    path = state_root / 'offenders.json'
    value = load_object(path) if path.is_file() else {'items': [], 'updated_at': None, 'retention_days': 30}
    items = value['items']
    if address:
        address = str(ipaddress.ip_address(address))
        items = [item for item in items if item['remote_ip'] == address]
    pages = max(1, (len(items) + limit - 1) // limit)
    page = min(page, pages)
    return {**value, 'items': items[(page-1)*limit:page*limit], 'total': len(items),
            'page': page, 'pages': pages, 'current_ban_checked': False}


def forget_offender(policy: dict, state_root: pathlib.Path, address: str) -> dict:
    address = str(ipaddress.ip_address(address))
    target = state_root / 'offenders-hidden.json'
    hidden = load_object(target) if target.is_file() else {}
    hidden[address] = iso()
    atomic_json(target, hidden)
    refresh_offenders(policy, state_root)
    return {'removed': address, 'bans_changed': False,
            'note': 'Запись убрана из локального списка. Новое нарушение добавит адрес снова; бан не снят.'}


def collect(policy: dict, state_root: pathlib.Path, nginx_log: pathlib.Path) -> dict:
    policy = validate_policy(policy)
    cursor_path = state_root / "cursors.json"
    cursors = load_object(cursor_path) if cursor_path.is_file() else {}
    nginx_events, nginx_cursor = read_nginx_events(nginx_log, cursors.get("nginx"))
    scanner_path = nginx_log.parent / "dkbox-scanners.log"
    scanner_events, scanner_cursor = (read_nginx_events(scanner_path, cursors.get("scanners"))
                                      if scanner_path.is_file() and scanner_path != nginx_log else ([], {}))
    ssh_events, ssh_cursor = journal_events(cursors.get("journal"))
    collected_events = [*nginx_events, *scanner_events, *ssh_events]
    local_addresses = local_node_addresses()
    events = [item for item in collected_events if not is_local_node_event(item, local_addresses)]
    decisions = evaluate_events(policy, events, external_sources=load_active_sources(state_root))
    stored = [item for item in decisions if stored_security_event(item)]
    written = append_jsonl(state_root / "events.jsonl", stored)
    update_metrics(
        state_root, collected=collected_events, evaluated=decisions, stored=stored,
        local_discarded=len(collected_events) - len(events),
    )
    atomic_json(cursor_path, {"nginx": nginx_cursor, "scanners": scanner_cursor, "journal": ssh_cursor, "updated_at": iso()})
    summary = {
        "schema_version": 1, "collected_at": iso(), "mode": policy["mode"],
        "events": len(collected_events), "local_self_checks_discarded": len(collected_events) - len(events),
        "security_events_written": written,
        "ordinary_events_discarded": len(decisions) - len(stored),
        "observed": sum(item["action"] == "observe" for item in decisions),
        "would_block": sum(item["action"] == "would_block" for item in decisions),
        "would_limit": sum(item["action"] == "would_limit" for item in decisions),
        "learning": sum(item["action"] == "learn" for item in decisions),
        "limited": sum(item["action"] == "limit" for item in decisions),
        "blocked": sum(item["action"] == "block" for item in decisions),
        "by_reason": {
            reason: sum(item["reason"] == reason for item in decisions)
            for reason in sorted({item["reason"] for item in decisions})
        },
    }
    managed = reconcile_rules(policy, state_root)
    summary["rules"] = managed
    temporary = reconcile_temporary_bans(policy, state_root)
    summary["temporary_bans"] = {
        "enabled": temporary["enabled"], "active": len(temporary["active"]),
        "added": len(temporary["added"]), "expired": temporary["expired"],
    }
    # Persist aggregates before raw journal retention can remove observations.
    try:
        summary['statistics'] = statistics_module().update(
            types.SimpleNamespace(**globals()), policy, state_root,
            healthy=bool(ssh_cursor and nginx_cursor and cursors.get('journal')
                         and cursors.get('nginx', {}).get('inode') == nginx_cursor.get('inode')))
    except Exception as error:
        summary['statistics'] = {'error': str(error), 'updated_at': None}
    summary["retention"] = prune_state(state_root)
    offenders = refresh_offenders(policy, state_root)
    summary["local_offenders"] = {"addresses": len(offenders["items"]), "updated_at": offenders["updated_at"]}
    atomic_json(state_root / "collector-status.json", summary)
    try:
        refresh_dashboard(policy, state_root)
    except Exception as error:
        summary['dashboard_error'] = str(error)
        atomic_json(state_root / "collector-status.json", summary)
    return summary


def ensure_public_https(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("источник списка должен использовать HTTPS")
    try:
        addresses = {item[4][0].split("%", 1)[0] for item in socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)}
    except socket.gaierror as error:
        raise RuntimeError(f"не удалось разрешить адрес источника {parsed.hostname}") from error
    if not addresses or any(not ipaddress.ip_address(item).is_global for item in addresses):
        raise ValueError("источник списка разрешается в непубличный или служебный адрес")


def default_fetch(url: str) -> tuple[bytes, str]:
    ensure_public_https(url)
    request = urllib.request.Request(url, headers={"User-Agent": "DKBOX-Guard/0.1"})
    with urllib.request.urlopen(request, timeout=30) as response:
        final = response.geturl()
        ensure_public_https(final)
        length = response.headers.get("Content-Length")
        if length and int(length) > MAX_DOWNLOAD_BYTES:
            raise ValueError("источник списка превышает допустимый размер")
        data = response.read(MAX_DOWNLOAD_BYTES + 1)
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise ValueError("источник списка превышает допустимый размер")
    return data, final


def parse_cidr_lines(data: bytes, label: str) -> list[str]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise ValueError(f"{label}: список должен быть UTF-8") from error
    values = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        # IPsum occasionally prefixes the feed with cached-source notices.
        # Only allow this complete message before the first network.
        if (label == "ipsum-level-3" and not values and "#" not in raw
                and re.fullmatch(r"\[!\] feed '[A-Za-z0-9_.-]{1,80}' returned 0 indicators; "
                                 r"using the [0-9]+ it had [0-9]+(?:\.[0-9]+)? day\(s\) ago", line)):
            continue
        try:
            network = ipaddress.ip_network(line, strict=False)
        except ValueError as error:
            raise ValueError(f"{label}:{number}: некорректный CIDR") from error
        if network.prefixlen == 0:
            raise ValueError(f"{label}:{number}: сеть /0 запрещена")
        values[str(network)] = None
    return list(values)


def update_lists(policy: dict, state_root: pathlib.Path, fetch: Callable[[str], tuple[bytes, str]] = default_fetch) -> dict:
    policy = validate_policy(policy)
    sources = [source for source in policy["lists"]["sources"] if source["enabled"]]
    lists_root = state_root / "lists"
    versions = lists_root / "versions"
    versions.mkdir(parents=True, exist_ok=True)
    transaction = utc_now().strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:10]
    staging = versions / ("." + transaction)
    final = versions / transaction
    staging.mkdir(mode=0o700)
    manifest_sources = []
    try:
        for source in sources:
            data, final_url = fetch(source["url"])
            digest = hashlib.sha256(data).hexdigest()
            if source["sha256"] and digest != source["sha256"]:
                raise ValueError(f"{source['id']}: контрольная сумма источника не совпала")
            cidrs = parse_cidr_lines(data, source["id"])
            if not source["min_entries"] <= len(cidrs) <= source["max_entries"]:
                raise ValueError(
                    f"{source['id']}: получено {len(cidrs)} сетей, допустимо "
                    f"{source['min_entries']}..{source['max_entries']}"
                )
            target = staging / f"{source['id']}.cidr"
            target.write_text("\n".join(cidrs) + "\n", encoding="utf-8", newline="\n")
            target.chmod(0o600)
            manifest_sources.append({
                "id": source["id"], "configured_url": source["url"], "final_url": final_url,
                "license": source["license"], "download_sha256": digest,
                "content_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                "entries": len(cidrs),
                "ipv4": sum(ipaddress.ip_network(item).version == 4 for item in cidrs),
                "ipv6": sum(ipaddress.ip_network(item).version == 6 for item in cidrs),
                "max_age_hours": source["max_age_hours"], "file": target.name,
                "effect": source["effect"],
                "module": source["module"],
            })
        manifest = {
            "schema_version": 1, "transaction": transaction,
            "created_at": iso(), "node_id": policy["node"]["id"],
            "sources": manifest_sources,
        }
        atomic_json(staging / "manifest.json", manifest)
        os.replace(staging, final)
        current_file = lists_root / "current.json"
        if current_file.is_file():
            atomic_json(lists_root / "previous.json", load_object(current_file))
        atomic_json(current_file, {"transaction": transaction, "activated_at": iso()})
        return {"updated": True, **manifest}
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def active_manifest(state_root: pathlib.Path) -> tuple[dict | None, list[str]]:
    warnings: list[str] = []
    pointer = state_root / "lists/current.json"
    if not pointer.is_file():
        return None, ["списки ещё не загружены"]
    try:
        current = load_object(pointer)
        transaction = str(current["transaction"])
        if not transaction or pathlib.Path(transaction).name != transaction:
            raise ValueError("некорректный идентификатор транзакции")
        manifest = load_object(state_root / "lists/versions" / transaction / "manifest.json")
        created = parse_timestamp(manifest.get("created_at"))
        age_hours = max(0.0, (utc_now() - created).total_seconds() / 3600)
        for source in manifest.get("sources", []):
            maximum = int(source.get("max_age_hours", 48))
            if age_hours > 168:
                warnings.append(f"{source.get('id')}: данные старше семи суток")
            elif age_hours > maximum:
                warnings.append(f"{source.get('id')}: данные устарели ({age_hours:.1f} ч.)")
        manifest["age_hours"] = round(age_hours, 2)
        return manifest, warnings
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        return None, [f"не удалось прочитать активные списки: {error}"]


def run_command(args: list[str]) -> dict:
    executable = shutil.which(args[0])
    if not executable:
        return {"available": False, "ok": False, "detail": "команда не установлена"}
    result = subprocess.run([executable, *args[1:]], capture_output=True, text=True, check=False)
    return {
        "available": True, "ok": result.returncode == 0,
        "detail": (result.stdout or result.stderr).strip()[:4000],
    }


def audit(policy: dict, state_root: pathlib.Path) -> dict:
    policy = validate_policy(policy)
    manifest, warnings = active_manifest(state_root)
    enforcement = enforcement_status(policy, state_root)
    if policy["mode"] == "enforce" and not enforcement["active"]:
        warnings.append("режим enforce задан в политике, но исполнитель firewall не активен")
    elif policy["mode"] == "observe" and enforcement["active"]:
        warnings.append("исполнитель firewall активен при глобальном режиме observe")
    firewall = {
        "ufw": run_command(["ufw", "status", "verbose"]),
        "nft": run_command(["nft", "list", "ruleset"]),
    }
    listeners = run_command(["ss", "-H", "-lntu"])
    return {
        "schema_version": 1,
        "checked_at": iso(),
        "node": policy["node"],
        "mode": policy["mode"],
        "status": (
            "warning" if warnings else
            "ready-enforce" if policy["mode"] == "enforce" else
            "ready-observe"
        ),
        "mutated": False,
        "lists": manifest,
        "enforcement": enforcement,
        "firewall": firewall,
        "listeners": listeners,
        "warnings": warnings,
    }


def read_jsonl(path: pathlib.Path, *, since=None) -> list[dict]:
    values = []
    with (sys.stdin if str(path) == "-" else path.open("r", encoding="utf-8")) as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{path}:{number}: некорректный JSON") from error
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{number}: событие должно быть объектом")
            if since is not None:
                try:
                    if parse_timestamp(value['timestamp']) < since:
                        continue
                except (KeyError, ValueError, TypeError):
                    # Downstream validation of malformed events stays unchanged.
                    pass
            values.append(value)
    return values


def load_active_cidrs(state_root: pathlib.Path) -> list[str]:
    deny, observe = load_active_networks(state_root)
    return [*deny, *observe]


def load_active_networks(state_root: pathlib.Path) -> tuple[list[str], list[str]]:
    sources = load_active_sources(state_root)
    return (
        [cidr for source in sources if source["effect"] == "deny" for cidr in source["cidrs"]],
        [cidr for source in sources if source["effect"] == "observe" for cidr in source["cidrs"]],
    )


def load_active_sources(state_root: pathlib.Path) -> list[dict]:
    manifest, _ = active_manifest(state_root)
    if not manifest:
        return []
    version = state_root / "lists/versions" / str(manifest["transaction"])
    result = []
    for source in manifest.get("sources", []):
        target = version / str(source["file"])
        if target.parent != version or not target.is_file():
            raise RuntimeError("активный список ссылается на небезопасный путь")
        effect = str(source.get("effect", "observe"))
        module = str(source.get("module", "threat_feeds"))
        if effect not in {"observe", "deny"} or module not in MODULE_CATALOG:
            raise RuntimeError("активный список содержит неизвестный режим применения")
        result.append({
            "id": str(source.get("id", "external")), "effect": effect, "module": module,
            "cidrs": [
                line.strip() for line in target.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ],
        })
    return result


def status_summary(
    state_root: pathlib.Path, *, hours: int = 24, limit: int = 200_000,
    policy: dict | None = None,
) -> dict:
    manifest, list_warnings = active_manifest(state_root)
    audit_state = load_object(state_root / "status.json") if (state_root / "status.json").is_file() else None
    collector_state = load_object(state_root / "collector-status.json") if (state_root / "collector-status.json").is_file() else None
    install_state = load_object(state_root / "install.json") if (state_root / "install.json").is_file() else None
    compact_audit = None
    if audit_state:
        compact_audit = {
            "checked_at": audit_state.get("checked_at"),
            "status": audit_state.get("status"),
            "warnings": audit_state.get("warnings", []),
            "firewall": {
                name: {"available": item.get("available"), "ok": item.get("ok")}
                for name, item in (audit_state.get("firewall") or {}).items()
                if isinstance(item, dict)
            },
            "listeners": {
                "available": (audit_state.get("listeners") or {}).get("available"),
                "ok": (audit_state.get("listeners") or {}).get("ok"),
            },
        }
    cutoff = utc_now().timestamp() - positive_int(hours, "hours", maximum=24 * 365) * 3600
    trusted_networks = []
    if policy is not None:
        policy = validate_policy(policy)
        trusted_networks = networks([
            *policy["trusted"]["allow_cidrs"],
            *policy["trusted"]["management_cidrs"],
            *policy["inline_lists"]["allow_cidrs"],
            *[
                f"{address}/{ipaddress.ip_address(address).max_prefixlen}"
                for address in local_node_addresses()
            ],
        ])
    recent: deque[dict] = deque(maxlen=limit)
    events_path = state_root / "events.jsonl"
    if events_path.is_file():
        with events_path.open("r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                try:
                    value = json.loads(line)
                    address = ipaddress.ip_address(str(value.get("remote_ip") or ""))
                    if (
                        parse_timestamp(value.get("timestamp")).timestamp() >= cutoff
                        and not contains(address, trusted_networks)
                    ):
                        recent.append(value)
                except (ValueError, json.JSONDecodeError):
                    continue
    def counts(field: str) -> dict[str, int]:
        keys = sorted({str(item.get(field, "unknown")) for item in recent})
        return {key: sum(str(item.get(field, "unknown")) == key for item in recent) for key in keys}
    return {
        "schema_version": 1,
        "generated_at": iso(),
        "period_hours": hours,
        "installation": install_state,
        "audit": compact_audit,
        "collector": collector_state,
        "lists": manifest,
        "list_warnings": list_warnings,
        "statistics": {
            "events": len(recent),
            "unique_sources": len({str(item.get("remote_ip", "")) for item in recent}),
            "actions": counts("action"),
            "reasons": counts("reason"),
            "modules": counts("module"),
            "services": counts("service"),
            "truncated": len(recent) == limit,
        },
    }


def events_report(
    state_root: pathlib.Path, *, hours: int = 24, limit: int = 100,
    module: str = "all", address: str = "", classification: str = "all",
    policy: dict | None = None,
) -> dict:
    """Return a safe, compact incident feed for the administrator UI."""
    hours = positive_int(hours, "hours", maximum=24 * 365)
    limit = positive_int(limit, "limit", maximum=1000)
    if module != "all" and module not in MODULE_CATALOG:
        raise ValueError("неизвестный модуль для фильтра событий")
    if classification not in {"all", "activity", "reputation"}:
        raise ValueError("неизвестный класс событий")
    address_filter = str(ipaddress.ip_address(address)) if address else ""
    trusted_networks = []
    if policy is not None:
        policy = validate_policy(policy)
        trusted_networks = networks([
            *policy["trusted"]["allow_cidrs"],
            *policy["trusted"]["management_cidrs"],
            *policy["inline_lists"]["allow_cidrs"],
            *[
                f"{address}/{ipaddress.ip_address(address).max_prefixlen}"
                for address in local_node_addresses()
            ],
        ])
    cutoff = utc_now().timestamp() - hours * 3600
    recent: deque[dict] = deque(maxlen=limit)
    address_stats: dict[str, dict] = {}
    module_counts: dict[str, int] = defaultdict(int)
    reason_counts: dict[str, int] = defaultdict(int)
    classification_counts: dict[str, int] = defaultdict(int)
    activity_addresses: set[str] = set()
    reputation_addresses: set[str] = set()
    reputation_only_addresses: set[str] = set()
    total = 0
    events_path = state_root / "events.jsonl"
    if events_path.is_file():
        with events_path.open("r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                try:
                    value = json.loads(line)
                    timestamp = parse_timestamp(value.get("timestamp"))
                except (ValueError, json.JSONDecodeError):
                    continue
                stored_reason = str(value.get("reason") or "unknown")
                stored_module = str(value.get("module") or REASON_MODULES.get(stored_reason, ""))
                action = str(value.get("action") or "allow")
                observation = value.get("observation")
                if not isinstance(observation, dict) or not observation.get("id"):
                    observation = observation_details(value)
                observation_module = str(observation.get("module") or "")
                activity = bool(observation.get("activity"))
                activity_modules = {"web_scanners", "ssh_bruteforce", "request_rate", "known_bots"}
                if stored_module in activity_modules:
                    event_module = stored_module
                    reason = stored_reason
                    activity = True
                elif observation_module:
                    event_module = observation_module
                    reason = {
                        "exchange-probe": "exchange-probe",
                        "web-probe": "known-scanner-path",
                        "ssh-login-failure": "ssh-login-failure",
                        "automated-client": "known-bot-agent",
                    }.get(str(observation.get("id")), stored_reason)
                else:
                    event_module = stored_module
                    reason = stored_reason
                reputation_matches = value.get("reputation_matches") or []
                if not isinstance(reputation_matches, list):
                    reputation_matches = []
                list_source = str(value.get("list_source") or "")
                if list_source and not reputation_matches:
                    reputation_matches = [{
                        "id": list_source,
                        "module": stored_module if stored_module in {
                            "government_networks", "threat_feeds",
                        } else "threat_feeds",
                        "effect": "observe" if stored_reason == "watch-list" else "deny",
                    }]
                elif stored_module in {"government_networks", "threat_feeds"} and not reputation_matches:
                    reputation_matches = [{
                        "id": "legacy-reputation",
                        "module": stored_module,
                        "effect": "observe" if stored_reason == "watch-list" else "deny",
                    }]
                reputation_modules = {
                    str(item.get("module") or "threat_feeds")
                    for item in reputation_matches if isinstance(item, dict)
                }
                interesting = bool(event_module) or activity or bool(reputation_matches)
                if timestamp.timestamp() < cutoff or not interesting:
                    continue
                try:
                    address_value = ipaddress.ip_address(str(value.get("remote_ip") or ""))
                except ValueError:
                    address_value = None
                if address_value is not None and contains(address_value, trusted_networks):
                    continue
                if address_filter and str(address_value) != address_filter:
                    continue
                if module != "all" and event_module != module and module not in reputation_modules:
                    continue
                if classification == "activity" and not activity:
                    continue
                if classification == "reputation" and (not reputation_matches or activity):
                    continue
                address = str(value.get("remote_ip") or "unknown")
                if action == "allow" and activity:
                    action = "observe"
                if (
                    action == "would_block"
                    and str(value.get("mode") or "observe") == "observe"
                    and stored_module in {"government_networks", "threat_feeds"}
                ):
                    action = "observe"
                total += 1
                module_counts[event_module] += 1
                for reputation_module in reputation_modules:
                    if reputation_module != event_module:
                        module_counts[reputation_module] += 1
                reason_counts[reason] += 1
                is_reputation = bool(reputation_matches)
                if activity:
                    classification_counts["activity"] += 1
                    activity_addresses.add(address)
                elif event_module == "manual_rules":
                    classification_counts["manual"] += 1
                if is_reputation:
                    classification_counts["reputation"] += 1
                    reputation_addresses.add(address)
                    if not activity:
                        classification_counts["reputation_only"] += 1
                        reputation_only_addresses.add(address)
                address_item = address_stats.setdefault(address, {
                    "remote_ip": address, "events": 0, "last_seen": timestamp.isoformat(),
                    "modules": set(), "actions": set(), "observations": set(),
                    "reputation_sources": set(), "services": set(),
                    "activity_events": 0, "reputation_events": 0, "last_path": "",
                })
                address_item["events"] += 1
                address_item["last_seen"] = max(address_item["last_seen"], timestamp.isoformat())
                address_item["modules"].add(event_module)
                address_item["modules"].update(reputation_modules)
                address_item["actions"].add(action)
                address_item["observations"].add(str(observation.get("title") or "сетевое обращение"))
                address_item["services"].add(str(value.get("service") or "unknown"))
                if activity:
                    address_item["activity_events"] += 1
                if is_reputation:
                    address_item["reputation_events"] += 1
                    address_item["reputation_sources"].update(
                        str(item.get("id")) for item in reputation_matches
                        if isinstance(item, dict) and item.get("id")
                    )
                if value.get("path"):
                    address_item["last_path"] = str(value.get("path"))[:512]
                recent.append({
                    "event_id": str(value.get("event_id") or ""),
                    "timestamp": timestamp.isoformat(),
                    "remote_ip": address,
                    "service": str(value.get("service") or "unknown"),
                    "kind": str(value.get("kind") or "unknown"),
                    "outcome": str(value.get("outcome") or "unknown"),
                    "path": str(value.get("path") or "")[:512],
                    "action": action,
                    "reason": reason,
                    "module": event_module,
                    "decision_reason": stored_reason,
                    "decision_module": stored_module,
                    "module_mode": str(value.get("module_mode") or "unknown"),
                    "list_source": list_source,
                    "reputation_matches": reputation_matches,
                    "observation": observation,
                    "username": str(value.get("username") or "")[:128],
                    "auth_method": str(value.get("auth_method") or "")[:64],
                    "http_method": str(value.get("http_method") or "")[:16],
                    "http_status": int(value.get("http_status") or 0),
                    "counters": value.get("counters") if isinstance(value.get("counters"), dict) else {},
                })
    top_sources = sorted(({
        **item,
        "modules": sorted(item["modules"]),
        "actions": sorted(item["actions"]),
        "observations": sorted(item["observations"]),
        "reputation_sources": sorted(item["reputation_sources"]),
        "services": sorted(item["services"]),
    } for item in address_stats.values()), key=lambda item: (
        -item["activity_events"], -item["events"], item["remote_ip"],
    ))[:50]
    return {
        "schema_version": 1, "generated_at": iso(), "period_hours": hours,
        "filter_module": module, "filter_address": address_filter,
        "filter_classification": classification, "total": total,
        "module_counts": dict(sorted(module_counts.items())),
        "reason_counts": dict(sorted(reason_counts.items())),
        "classification_counts": dict(sorted(classification_counts.items())),
        "activity_addresses": len(activity_addresses),
        "reputation_addresses": len(reputation_addresses),
        "reputation_only_addresses": len(reputation_only_addresses),
        "top_sources": top_sources,
        "events": list(reversed(recent)),
        "truncated": total > len(recent),
    }


def network_activity_report(
    state_root: pathlib.Path, *, hours: int = 24,
    prefix_v4: int = 24, prefix_v6: int = 64, policy: dict | None = None,
) -> dict:
    """Group stored security activity by operator-friendly IPv4/IPv6 networks."""
    hours = positive_int(hours, "hours", maximum=24 * 365)
    prefix_v4 = positive_int(prefix_v4, "prefix_v4", maximum=32)
    prefix_v6 = positive_int(prefix_v6, "prefix_v6", maximum=128)
    report = events_report(
        state_root, hours=hours, limit=1000, classification="all", policy=policy,
    )
    grouped: dict[str, dict] = {}
    for event in report.get("events") or []:
        try:
            address = ipaddress.ip_address(str(event.get("remote_ip") or ""))
        except ValueError:
            continue
        prefix = prefix_v4 if address.version == 4 else prefix_v6
        network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
        key = str(network)
        timestamp = str(event.get("timestamp") or "")
        observation = event.get("observation") or {}
        item = grouped.setdefault(key, {
            "network": key, "events": 0, "activity_events": 0,
            "reputation_events": 0, "addresses": set(), "services": set(),
            "actions": set(), "observations": set(), "first_seen": timestamp,
            "last_seen": timestamp, "sample_addresses": set(),
        })
        item["events"] += 1
        item["addresses"].add(str(address))
        item["sample_addresses"].add(str(address))
        item["services"].add(str(event.get("service") or "unknown"))
        item["actions"].add(str(event.get("action") or "observe"))
        title = str(observation.get("title") or "сетевое обращение")
        item["observations"].add(title)
        if observation.get("activity"):
            item["activity_events"] += 1
        if event.get("reputation_matches"):
            item["reputation_events"] += 1
        item["first_seen"] = min(item["first_seen"], timestamp)
        item["last_seen"] = max(item["last_seen"], timestamp)
    networks_report = []
    for item in grouped.values():
        networks_report.append({
            **item,
            "unique_addresses": len(item["addresses"]),
            "sample_addresses": sorted(item["sample_addresses"])[:10],
            "services": sorted(item["services"]),
            "actions": sorted(item["actions"]),
            "observations": sorted(item["observations"]),
        })
        networks_report[-1].pop("addresses", None)
    networks_report.sort(key=lambda item: (
        -item["activity_events"], -item["events"], item["network"],
    ))
    return {
        "schema_version": 1, "generated_at": iso(), "period_hours": hours,
        "prefix_v4": prefix_v4, "prefix_v6": prefix_v6,
        "total_events": sum(item["events"] for item in networks_report),
        "unique_addresses": sum(item["unique_addresses"] for item in networks_report),
        "networks": networks_report, "truncated": bool(report.get("truncated")),
    }


def incident_report(
    state_root: pathlib.Path, *, hours: int = 24, limit: int = 100,
    severity: str = "all", address: str = "", policy: dict | None = None,
) -> dict:
    """Group factual observations into explainable security incidents."""
    if severity not in {"all", "danger", "warning"}:
        raise ValueError("неизвестная важность инцидента")
    limit = positive_int(limit, "limit", maximum=1000)
    report = events_report(
        state_root, hours=hours, limit=1000, classification="activity",
        address=address, policy=policy,
    )
    grouped: list[dict] = []
    current_groups: dict[tuple[str, str], dict] = {}
    for event in reversed(report["events"]):
        observation = event.get("observation") or {}
        scenario = str(observation.get("id") or "unknown")
        counters = event.get("counters") or {}
        if scenario == "ssh-login-failure" and (
            event.get("reason") == "auth-failure-threshold"
            or int(counters.get("auth_failures") or 0) >= 5
        ):
            scenario = "ssh-bruteforce"
            title = "подбор доступа SSH"
            event_severity = "danger"
            confidence = "high"
        else:
            title = str(observation.get("title") or "подозрительное действие")
            event_severity = str(observation.get("severity") or "warning")
            confidence = "high" if event_severity == "danger" else "medium"
        if event_severity not in {"danger", "warning"}:
            event_severity = "warning"
        if severity != "all" and event_severity != severity:
            continue
        key = (str(event["remote_ip"]), scenario)
        timestamp = parse_timestamp(event["timestamp"])
        item = current_groups.get(key)
        if item is None or timestamp - parse_timestamp(item["last_seen"]) > timedelta(minutes=30):
            identity = "|".join([*key, timestamp.isoformat()])
            item = {
                "incident_id": hashlib.sha256(identity.encode()).hexdigest()[:16],
                "remote_ip": key[0], "scenario": scenario, "title": title,
                "severity": event_severity, "confidence": confidence,
                "events": 0, "first_seen": event["timestamp"], "last_seen": event["timestamp"],
                "services": set(), "paths": set(), "usernames": set(),
                "auth_methods": set(), "http_statuses": set(),
                "reputation_sources": set(), "actions": set(),
            }
            grouped.append(item)
            current_groups[key] = item
        item["events"] += 1
        item["first_seen"] = min(item["first_seen"], event["timestamp"])
        item["last_seen"] = max(item["last_seen"], event["timestamp"])
        item["services"].add(str(event.get("service") or "unknown"))
        if event.get("path"):
            item["paths"].add(str(event["path"])[:512])
        if event.get("username"):
            item["usernames"].add(str(event["username"])[:128])
        if event.get("auth_method"):
            item["auth_methods"].add(str(event["auth_method"])[:64])
        if event.get("http_status"):
            item["http_statuses"].add(int(event["http_status"]))
        item["actions"].add(str(event.get("action") or "observe"))
        item["reputation_sources"].update(
            str(match.get("id")) for match in event.get("reputation_matches") or []
            if isinstance(match, dict) and match.get("id")
        )
        if event_severity == "danger":
            item["severity"], item["confidence"] = "danger", "high"
    active_cutoff = utc_now() - timedelta(hours=1)
    incidents = []
    for item in grouped:
        minimum = {
            "web-probe": 3,
            "exchange-probe": 2,
            "ssh-bruteforce": 1,
        }.get(str(item["scenario"]), 10**9)
        incidents.append({
            **item,
            "services": sorted(item["services"]),
            "paths": sorted(item["paths"])[:20],
            "usernames": sorted(item["usernames"])[:20],
            "auth_methods": sorted(item["auth_methods"]),
            "http_statuses": sorted(item["http_statuses"]),
            "reputation_sources": sorted(item["reputation_sources"]),
            "actions": sorted(item["actions"]),
            "recommended_action": (
                "temporary-ban"
                if item["severity"] == "danger" and int(item["events"]) >= minimum
                else "observe"
            ),
            "status": "active" if parse_timestamp(item["last_seen"]) >= active_cutoff else "resolved",
        })
    incidents.sort(key=lambda item: (
        0 if item["status"] == "active" else 1,
        0 if item["severity"] == "danger" else 1,
        -parse_timestamp(item["last_seen"]).timestamp(),
        -item["events"], item["remote_ip"], item["scenario"],
    ))
    scenario_counts: dict[str, int] = defaultdict(int)
    service_counts: dict[str, int] = defaultdict(int)
    for item in incidents:
        scenario_counts[str(item["scenario"])] += 1
        for service in item["services"]:
            service_counts[str(service)] += 1
    return {
        "schema_version": 1, "generated_at": iso(), "period_hours": hours,
        "total": len(incidents),
        "danger": sum(item["severity"] == "danger" for item in incidents),
        "warning": sum(item["severity"] == "warning" for item in incidents),
        "active": sum(item["status"] == "active" for item in incidents),
        "resolved": sum(item["status"] == "resolved" for item in incidents),
        "unique_sources": len({item["remote_ip"] for item in incidents}),
        "groups": {
            "scenarios": dict(sorted(scenario_counts.items())),
            "services": dict(sorted(service_counts.items())),
        },
        "incidents": incidents[:limit], "truncated": len(incidents) > limit or report.get("truncated", False),
    }


def _nft_elements(values: list[str], version: int) -> list[str]:
    result = []
    for value in values:
        network = ipaddress.ip_network(value, strict=False)
        if network.version == version:
            result.append(str(network))
    return sorted(set(result), key=lambda item: (
        int(ipaddress.ip_network(item).network_address), ipaddress.ip_network(item).prefixlen,
    ))


def _nft_set(name: str, address_type: str, values: list[str]) -> list[str]:
    lines = [f"    set {name} {{", f"        type {address_type}", "        flags interval"]
    if values:
        lines.append("        elements = { " + ", ".join(values) + " }")
    lines.append("    }")
    return lines


def _nft_timeout_set(
    name: str, address_type: str, values: list[dict], version: int,
    *, now: datetime | None = None,
) -> list[str]:
    now = now or utc_now()
    elements = []
    for item in values:
        try:
            network = ipaddress.ip_network(str(item.get("cidr") or ""), strict=False)
            expires = parse_timestamp(item.get("expires_at"))
        except ValueError:
            continue
        if network.version != version or expires <= now:
            continue
        seconds = max(1, int((expires - now).total_seconds()))
        elements.append(f"{network} timeout {seconds}s")
    lines = [
        f"    set {name} {{", f"        type {address_type}",
        "        flags interval,timeout",
    ]
    if elements:
        lines.append("        elements = { " + ", ".join(elements) + " }")
    lines.append("    }")
    return lines


def load_temporary_bans(state_root: pathlib.Path, *, now: datetime | None = None) -> list[dict]:
    target = state_root / "temporary-bans.json"
    if not target.is_file():
        return []
    now = now or utc_now()
    try:
        value = load_object(target)
    except (OSError, ValueError, json.JSONDecodeError):
        return []
    result = []
    for item in value.get("bans") or []:
        if not isinstance(item, dict):
            continue
        try:
            address = str(ipaddress.ip_address(str(item.get("remote_ip") or "")))
            expires = parse_timestamp(item.get("expires_at"))
        except ValueError:
            continue
        if expires <= now:
            continue
        result.append({**item, "remote_ip": address, "expires_at": expires.isoformat()})
    return result


def canonical_block_target(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Return one canonical host or network suitable for a firewall set."""
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("укажите IP-адрес или подсеть")
    try:
        if "/" in raw:
            return ipaddress.ip_network(raw, strict=False)
        address = ipaddress.ip_address(raw)
        return ipaddress.ip_network(f"{address}/{address.max_prefixlen}")
    except ValueError as error:
        raise ValueError("нужен корректный IPv4, IPv6 или CIDR-подсеть") from error


def validate_block_target(policy: dict, target: str) -> str:
    """Refuse operator rules that could cut off node management or the node itself."""
    policy = validate_policy(policy)
    network = canonical_block_target(target)
    protected = networks([
        *policy["trusted"]["allow_cidrs"],
        *policy["trusted"]["management_cidrs"],
        *policy["inline_lists"]["allow_cidrs"],
    ])
    if any(network.version == item.version and network.overlaps(item) for item in protected):
        raise ValueError("эта сеть пересекается с доверенным или управляющим адресом")
    for value in local_node_addresses():
        address = ipaddress.ip_address(value)
        if address.version == network.version and address in network:
            raise ValueError("правило включает собственный адрес ноды")
    for value in active_ssh_peers():
        address = ipaddress.ip_address(value)
        if address.version == network.version and address in network:
            raise ValueError("правило включает текущий SSH-адрес и может закрыть ваш доступ")
    return str(network)


def _write_temporary_bans(state_root: pathlib.Path, bans: list[dict]) -> None:
    atomic_json(state_root / "temporary-bans.json", {
        "schema_version": 1, "updated_at": iso(), "bans": bans,
    })


def set_operator_ban(
    policy_path: pathlib.Path, state_root: pathlib.Path, target: str,
    duration_seconds: int, reason: str = "manual-action",
) -> dict:
    """Apply or replace a timed/permanent operator block for one host or CIDR."""
    raw = load_object(policy_path)
    policy = validate_policy(raw)
    cidr = validate_block_target(policy, target)
    duration = int(duration_seconds)
    if duration != 0 and not 60 <= duration <= 31_536_000:
        raise ValueError("срок блокировки должен быть от минуты до года или 0 навсегда")
    now = utc_now()
    temporary_path = state_root / "temporary-bans.json"
    previous_temporary = temporary_path.read_bytes() if temporary_path.is_file() else None
    previous_policy = policy_path.read_bytes()
    active = [item for item in load_temporary_bans(state_root, now=now) if item.get("cidr") != cidr]
    candidate = json.loads(json.dumps(raw))
    deny_values = candidate.setdefault("inline_lists", {}).setdefault("deny_cidrs", [])
    deny_values[:] = [str(item) for item in deny_values if str(item) != cidr]
    network = canonical_block_target(cidr)
    decision = "permanent-ban" if duration == 0 else "temporary-ban"
    ban = None
    if duration == 0:
        deny_values.append(cidr)
    else:
        ban = {
            "ban_id": uuid.uuid4().hex[:20],
            "remote_ip": str(network.network_address),
            "cidr": cidr,
            "created_at": iso(now),
            "expires_at": iso(now + timedelta(seconds=duration)),
            "reason": str(reason or "manual-action")[:256],
            "title": "ручное решение оператора",
            "incident_ids": [],
            "origin": "operator",
        }
        active.append(ban)
    validate_policy(candidate)
    backup = state_root / "backups" / (
        "policy-ban-" + now.strftime("%Y%m%dT%H%M%S.%fZ") + ".json"
    )
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(policy_path, backup)
    try:
        atomic_json(policy_path, candidate)
        _write_temporary_bans(state_root, active)
        confirmed = validate_policy(load_object(policy_path))
        if enforcement_installed(state_root):
            sync_enforcement(confirmed, state_root)
    except Exception:
        policy_path.write_bytes(previous_policy)
        if previous_temporary is None:
            temporary_path.unlink(missing_ok=True)
        else:
            temporary_path.write_bytes(previous_temporary)
        if enforcement_installed(state_root):
            sync_enforcement(policy, state_root)
        raise
    append_jsonl(state_root / "decision-history.jsonl", [{
        "schema_version": 1, "decision_id": (ban or {}).get("ban_id", uuid.uuid4().hex[:20]),
        "timestamp": iso(now), "remote_ip": str(network.network_address),
        "target": cidr, "decision": decision, "origin": "operator",
        "reason": str(reason or "manual-action")[:256],
        "expires_at": (ban or {}).get("expires_at"),
        "enforcement": "applied" if enforcement_installed(state_root) else "not-applied",
    }])
    return {
        "updated": True, "target": cidr, "decision": decision,
        "expires_at": (ban or {}).get("expires_at"), "backup": str(backup),
    }


def remove_operator_ban(
    policy_path: pathlib.Path, state_root: pathlib.Path, target: str,
) -> dict:
    """Remove matching timed and permanent operator rules."""
    raw = load_object(policy_path)
    policy = validate_policy(raw)
    cidr = str(canonical_block_target(target))
    candidate = json.loads(json.dumps(raw))
    deny_values = candidate.setdefault("inline_lists", {}).setdefault("deny_cidrs", [])
    before_manual = len(deny_values)
    deny_values[:] = [str(item) for item in deny_values if str(item) != cidr]
    current = load_temporary_bans(state_root)
    active = [item for item in current if str(item.get("cidr")) != cidr]
    removed = before_manual - len(deny_values) + len(current) - len(active)
    rule_old = load_rule_state(state_root)
    rule_new = json.loads(json.dumps(rule_old))
    rule_new["bans"] = [b for b in rule_old["bans"] if b["cidr"] != cidr]
    removed += len(rule_old["bans"]) - len(rule_new["bans"])
    if not removed:
        return {"updated": False, "removed": 0, "target": cidr}
    validate_policy(candidate)
    previous_policy = policy_path.read_bytes()
    temporary_path = state_root / "temporary-bans.json"
    previous_temporary = temporary_path.read_bytes() if temporary_path.is_file() else None
    try:
        atomic_json(policy_path, candidate)
        _write_temporary_bans(state_root, active)
        if rule_new != rule_old:
            atomic_json(state_root / "rule-state.json", rule_new)
        confirmed = validate_policy(load_object(policy_path))
        if enforcement_installed(state_root):
            sync_enforcement(confirmed, state_root)
    except Exception:
        policy_path.write_bytes(previous_policy)
        if rule_new != rule_old:
            atomic_json(state_root / "rule-state.json", rule_old)
        if previous_temporary is None:
            temporary_path.unlink(missing_ok=True)
        else:
            temporary_path.write_bytes(previous_temporary)
        if enforcement_installed(state_root):
            sync_enforcement(policy, state_root)
        raise
    append_jsonl(state_root / "decision-history.jsonl", [{
        "schema_version": 1, "decision_id": uuid.uuid4().hex[:20], "timestamp": iso(),
        "remote_ip": str(canonical_block_target(cidr).network_address), "target": cidr,
        "decision": "unban", "origin": "operator", "reason": "manual-action",
        "enforcement": "applied" if enforcement_installed(state_root) else "not-applied",
    }])
    return {"updated": True, "removed": removed, "target": cidr}


STRICT_TRIAL_RULES = {
    "schema_version": 1,
    "repeat_window_days": 30,
    "escalation_seconds": [86400, 604800, 2592000],
    "reputation_seconds": 86400,
    "rules": [
        {"id": "web-probe", "enabled": True, "events": 3, "window_seconds": 900},
        {"id": "exchange-probe", "enabled": True, "events": 3, "window_seconds": 900},
        {"id": "ssh-login-failure", "enabled": True, "events": 3, "window_seconds": 900},
        {"id": "ssh-threat-slow", "enabled": True, "events": 2, "window_seconds": 900},
        {"id": "ssh-usernames", "enabled": True, "events": 3, "window_seconds": 900},
        {"id": "ssh-usernames-fast-threat", "enabled": True, "events": 2, "window_seconds": 900},
        {"id": "ssh-usernames-fast", "enabled": True, "events": 3, "window_seconds": 900},
        {"id": "exploit-attempt", "enabled": True, "events": 3, "window_seconds": 900},
        {"id": "web-threat", "enabled": True, "events": 2, "window_seconds": 900},
        {"id": "web-list-access", "enabled": False, "events": 1, "window_seconds": 900},
        {"id": "ssh-threat-day", "enabled": True, "events": 3, "window_seconds": 86400},
        {"id": "ssh-failures-day", "enabled": True, "events": 5, "window_seconds": 86400},
        {"id": "ssh-usernames-day", "enabled": True, "events": 3, "window_seconds": 86400},
        {"id": "ssh-usernames-threat", "enabled": True, "events": 2, "window_seconds": 86400},
        {"id": "web-slow-day", "enabled": True, "events": 5, "window_seconds": 86400},
        {"id": "web-threat-day", "enabled": True, "events": 3, "window_seconds": 86400},
    ],
}


STANDARD_PRESET = "standard-2026-11-22"
# Kept for history/custom templates; the standard profile uses aggregate checks.
RETIRED_STANDARD_RULES = {"ssh-usernames-day", "ssh-usernames-threat",
                          "web-probe", "exchange-probe", "exploit-attempt"}


def standard_rule_settings(config: dict) -> dict:
    """Explicit profile migration; preserve thresholds, custom rules and ban ownership."""
    result = json.loads(json.dumps(config))
    result['preset'] = STANDARD_PRESET
    result.setdefault('preset_enabled_at', '')
    for rule in result['rules']:
        if not rule.get('template') and rule['id'] in RETIRED_STANDARD_RULES:
            rule['retired'] = True
    return result


def rule_kind(rule: dict) -> str:
    return rule.get('template', rule['id'])


def validate_custom_rule(rule: dict) -> None:
    if not re.fullmatch(r'custom-[a-f0-9]{16}', str(rule.get('id', ''))):
        raise ValueError('Неверный идентификатор собственного правила')
    templates = {r['id'] for r in STRICT_TRIAL_RULES['rules']}
    if rule.get('template') not in templates:
        raise ValueError('Неизвестный тип события')
    name = rule.get('name', '')
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 64 or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError('Название: 1–64 символа без управляющих знаков')
    expected = 'ssh' if rule['template'].startswith('ssh-') else 'web'
    if rule.get('scope') != expected:
        raise ValueError('Область правила не соответствует типу события')


def create_custom_rule(state_root: pathlib.Path, template: str, name: str,
                       events: int = 3, window: int = 900) -> dict:
    if pending_rule_transaction(state_root):
        raise ValueError('Предыдущее изменение правил ещё не завершено')
    config = rule_settings(state_root)
    if sum(r['id'].startswith('custom-') for r in config['rules']) >= 100:
        raise ValueError('Допускается до 100 собственных правил')
    rule = {'id':'custom-' + uuid.uuid4().hex[:16], 'template':template, 'name':name.strip(),
            'enabled':True, 'mode':'off', 'scope':'ssh' if template.startswith('ssh-') else 'web',
            'events':positive_int(events, 'Порог', maximum=100000),
            'window_seconds':positive_int(window, 'Окно', maximum=86400),
            'seconds':86400, 'repeat_seconds':[604800,2592000], 'ports':[], 'enabled_at':iso()}
    validate_custom_rule(rule)
    backup = state_root/'backups'/('rules-create-'+uuid.uuid4().hex+'.json')
    backup.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(backup, config)
    config['rules'].append(rule)
    atomic_json(state_root/'rule-settings.json', config)
    append_jsonl(state_root/'decision-history.jsonl', [{'timestamp':iso(), 'decision':'create-rule',
                 'rule_id':rule['id'], 'name':rule['name'], 'mode':'off', 'origin':'operator'}])
    return {'saved':True, 'rule':rule, 'backup':str(backup)}


def delete_custom_rule(state_root: pathlib.Path, identifier: str) -> dict:
    if pending_rule_transaction(state_root):
        raise ValueError('Предыдущее изменение ещё не завершено')
    config=rule_settings(state_root)
    rule=next((r for r in config['rules'] if r['id']==identifier),None)
    if not rule or not rule.get('template'):
        raise ValueError('Удалять можно только свои правила')
    if rule['mode'] != 'off':
        raise ValueError('Сначала выключите правило')
    backup=state_root/'backups'/('rules-delete-'+uuid.uuid4().hex+'.json')
    backup.parent.mkdir(parents=True,exist_ok=True);atomic_json(backup,config)
    config['rules']=[r for r in config['rules'] if r['id']!=identifier]
    atomic_json(state_root/'rule-settings.json',config)
    append_jsonl(state_root/'decision-history.jsonl',[{'timestamp':iso(),'decision':'delete-rule',
                 'rule_id':identifier,'name':rule['name'],'origin':'operator'}])
    return {'deleted':True,'backup':str(backup),'history_preserved':True}


def validate_trial_rules(value: dict) -> dict:
    """Trial rules are separate from live policy; loading them cannot enable bans."""
    if value.get("schema_version") != 1:
        raise ValueError("правила: поддерживается schema_version=1")
    steps = value.get("escalation_seconds")
    if not isinstance(steps, list) or not steps or len(steps) > 10:
        raise ValueError("нужны от 1 до 10 сроков усиления")
    steps = [positive_int(v, "срок бана", maximum=2592000) for v in steps]
    if steps != sorted(set(steps)):
        raise ValueError("сроки усиления должны возрастать")
    rules, seen = [], set()
    allowed = {r["id"] for r in STRICT_TRIAL_RULES["rules"]} | {"web-scanner-fast"}
    for rule in value.get("rules", []):
        identifier = rule.get("id")
        if rule.get('template') is not None:
            validate_custom_rule(rule)
        if (identifier not in allowed and not rule.get('template')) or identifier in seen:
            raise ValueError("неизвестное или повторное автоматическое правило")
        if not isinstance(rule.get("enabled"), bool):
            raise ValueError("enabled должен быть true или false")
        seen.add(identifier)
        rules.append({"id": identifier, "enabled": rule["enabled"],
                      "events": positive_int(rule.get("events"), "число событий", maximum=100000),
                      "window_seconds": positive_int(rule.get("window_seconds"), "окно", maximum=86400)})
        if rule.get('template'):
            rules[-1].update({k:rule[k] for k in ('template','name','scope')})
        if "seconds" in rule:
            rules[-1].update({"seconds": positive_int(rule["seconds"], "срок", maximum=2592000),
                             "repeat_seconds": [positive_int(v, "повтор", maximum=2592000) for v in rule.get("repeat_seconds", [])],
                             "mode": rule.get("mode", "observe")})
    return {"schema_version": 1, "rules": rules, "escalation_seconds": steps,
            "reputation_seconds": positive_int(value.get("reputation_seconds"), "бан с репутацией", maximum=2592000),
            "repeat_window_days": positive_int(value.get("repeat_window_days"), "история повторов", maximum=365)}


def strict_rules_preview(policy: dict, state_root: pathlib.Path, *, hours: int = 24,
                         rules: dict | None = None) -> dict:
    """Replay retained facts chronologically. Never writes policy, state or firewall."""
    policy = validate_policy(policy)
    rules = validate_trial_rules(STRICT_TRIAL_RULES if rules is None else rules)
    hours = positive_int(hours, "hours", maximum=720)
    now = utc_now()
    cutoff = now - timedelta(hours=hours)
    exclusions = networks([*policy["trusted"]["allow_cidrs"],
                           *policy["trusted"]["management_cidrs"],
                           *policy["inline_lists"]["allow_cidrs"]])
    protected = active_ssh_peers() | local_node_addresses()
    modes = module_modes(policy)
    configured = {r["id"]: r for r in rules["rules"] if r["enabled"]}
    rows, invalid = [], 0
    for event in (read_jsonl(state_root / "events.jsonl") if (state_root / "events.jsonl").is_file() else []):
        try:
            stamp = parse_timestamp(event.get("timestamp"))
            address = str(ipaddress.ip_address(event.get("remote_ip")))
        except (ValueError, TypeError):
            invalid += 1
            continue
        if cutoff <= stamp <= now:
            rows.append((stamp, address, event))
    rows.sort(key=lambda row: row[0])
    windows, previous, blocked_until = {}, defaultdict(list), {}
    decisions, excluded, reputation_only, ordinary, duplicates = [], 0, 0, 0, 0
    seen = set()
    for stamp, address, event in rows:
        identity = json.dumps(event, sort_keys=True, ensure_ascii=False)
        if identity in seen:
            duplicates += 1
            continue
        seen.add(identity)
        if address in protected or contains(ipaddress.ip_address(address), exclusions):
            excluded += 1
            continue
        observation = observation_details(event)
        scenario = observation["id"]
        # Strong exploit signatures only; generic /cgi-bin or 404 is not enough.
        path = urllib.parse.unquote(str(event.get("path") or "")).casefold()
        if event.get("kind") in {"http", "scanner"} and (
            "/vendor/phpunit/" in path and path.endswith("/eval-stdin.php")
            or ("../" in path and "/bin/sh" in path)
        ):
            scenario = "exploit-attempt"
        matches = [m for m in event.get("reputation_matches", []) if isinstance(m, dict)]
        threat = bool(rule_reputation_matches(policy, event))
        module = "ssh_bruteforce" if scenario == "ssh-login-failure" else "web_scanners"
        possible = (["ssh-usernames-fast-threat", "ssh-usernames-fast", "ssh-threat-slow", "ssh-threat-day", "ssh-usernames-threat", "ssh-usernames-day", "ssh-failures-day", "ssh-usernames", "ssh-login-failure"]
                    if scenario == "ssh-login-failure" else [scenario])
        if web_threat_probe(event):
            possible = ['web-threat', 'web-threat-day', 'web-scanner-fast', 'web-slow-day', web_probe_category(event)]
        if threat and event.get('kind') in {'http','bot','scanner'} and event.get('service') in {'public-web','panel'}:
            possible = ['web-list-access', *possible]
        possible += [identifier for identifier,r in configured.items() if r.get('template') in possible]
        if not any(identifier in configured for identifier in possible) or modes[module] == "off":
            reputation_only += int(threat and not observation.get("activity"))
            ordinary += 1
            continue
        if stamp < blocked_until.get(address, stamp):
            continue  # Traffic during a simulated ban is not a new offence.
        matched = []
        for identifier in possible:
            candidate = configured.get(identifier)
            if not candidate:
                continue
            window = windows.setdefault((address, identifier), deque())
            while window and (stamp - window[0][0]).total_seconds() > candidate["window_seconds"]:
                window.popleft()
            window.append((stamp, threat, str(event.get("username") or "")))
            distinct = len({entry[2] for entry in window if entry[2]})
            count = distinct if rule_kind(candidate) in {"ssh-usernames", "ssh-usernames-day", "ssh-usernames-threat", "ssh-usernames-fast", "ssh-usernames-fast-threat"} else len(window)
            if count >= candidate["events"] and (
                rule_kind(candidate) not in {"ssh-threat-slow", "ssh-threat-day", "ssh-usernames-threat", "ssh-usernames-fast-threat", "web-threat", "web-threat-day"} or any(entry[1] for entry in window)
            ):
                matched.append((identifier, candidate, window, distinct))
        if not matched:
            continue
        scenario, rule, window, distinct = matched[0]
        prior = [t for t in previous[address]
                 if stamp - t <= timedelta(days=rules["repeat_window_days"])]
        steps = [rule["seconds"], *rule.get("repeat_seconds", [])] if "seconds" in rule else rules["escalation_seconds"]
        duration = steps[min(len(prior), len(steps) - 1)]
        reputation = any(item[1] for item in window)
        if "seconds" not in rule and (reputation or scenario in {"exploit-attempt", "ssh-usernames", "ssh-usernames-day", "ssh-failures-day"}):
            duration = max(duration, rules["reputation_seconds"])
        reason = ("Попытка эксплуатации уязвимости" if scenario == "exploit-attempt"
                  else "Быстрое сканирование веба" if scenario == "web-scanner-fast"
                  else "Обращение к вебу с IP из списка угроз" if scenario == "web-list-access"
                  else "Вредоносные веб-запросы + список угроз" if scenario == "web-threat"
                  else "Быстрый перебор имён SSH + список угроз" if scenario == "ssh-usernames-fast-threat"
                  else "Быстрый перебор имён SSH" if scenario == "ssh-usernames-fast"
                  else "Неудачные входы SSH + список угроз" if scenario in {"ssh-threat-slow", "ssh-threat-day"}
                  else "Перебор имён SSH за сутки + список угроз" if scenario == "ssh-usernames-threat"
                  else "Вредоносные веб-запросы за сутки + список угроз" if scenario == "web-threat-day"
                  else "Медленные вредоносные веб-запросы за сутки" if scenario == "web-slow-day"
                  else "Перебор разных имён SSH за сутки" if scenario == "ssh-usernames-day"
                  else "Повторные неудачные входы SSH за сутки" if scenario == "ssh-failures-day"
                  else "Перебор разных имён SSH" if scenario == "ssh-usernames"
                  else "Подбор SSH" if scenario == "ssh-login-failure"
                  else "Поиск служебных файлов и уязвимых панелей")
        if rule.get("template"):
            reason = "Своё правило: " + rule["name"]
        decisions.append({"remote_ip": address, "rule": scenario, "reason": reason,
                          "timestamp": iso(stamp), "events": len(window),
                          "window_seconds": rule["window_seconds"], "duration_seconds": duration,
                          "repeat_number": len(prior) + 1, "threat_match": reputation,
                          "distinct_usernames": distinct,
                          "expires_at": iso(stamp + timedelta(seconds=duration)),
                          "scope": "ssh" if rule_kind(rule).startswith("ssh-") else "web",
                          "action": "would-block" if rule.get("mode", "block") == "block" else "would-observe"})
        previous[address] = [*prior, stamp]
        blocked_until[address] = stamp + timedelta(seconds=duration)
        for old_key in list(windows):
            if old_key[0] == address:
                del windows[old_key]
    return {"schema_version": 1, "mode": "preview", "mutated": False,
            "hours": hours, "rules": rules, "events_checked": len(rows),
            "excluded_events": excluded, "invalid_events": invalid,
            "duplicate_events": duplicates, "reputation_only_events": reputation_only,
            "ordinary_or_disabled_events": ordinary,
            "unique_ips": len({d["remote_ip"] for d in decisions}),
            "decisions": decisions,
            "limitation": "Только сохранённые события. Действующие блокировки скрывают последующие попытки; это модель, не полная история атак."}


def automatic_bans_enabled(policy: dict) -> bool:
    policy = validate_policy(policy)
    return policy["mode"] == "enforce" and module_modes(policy)["temporary_bans"] in {"soft", "strict"}


def rule_settings(state_root: pathlib.Path) -> dict:
    path = state_root / "rule-settings.json"
    if path.is_file():
        configured = load_object(path)
        if not any(r['id'] == 'web-threat' for r in configured['rules']):
            configured['rules'].append({'id': 'web-threat', 'enabled': True,
                'mode': 'off', 'events': 2, 'window_seconds': 900,
                'seconds': 86400, 'repeat_seconds': [604800, 2592000],
                'scope': 'web', 'ports': [], 'enabled_at': iso()})
        for identifier, threshold in [('ssh-failures-day', 5), ('ssh-usernames-day', 3), ('ssh-usernames-threat', 2), ('web-slow-day', 5), ('web-threat-day', 3)]:
            if not any(r['id'] == identifier for r in configured['rules']):
                configured['rules'].append({'id': identifier, 'enabled': True,
                    'mode': 'off', 'events': threshold, 'window_seconds': 86400,
                    'seconds': 86400, 'repeat_seconds': [604800, 2592000],
                    'scope': 'ssh' if identifier.startswith('ssh-') else 'web', 'ports': [], 'enabled_at': iso()})
        for identifier, threshold in [('ssh-usernames-fast-threat', 2), ('ssh-usernames-fast', 3)]:
            if not any(r['id'] == identifier for r in configured['rules']):
                configured['rules'].append({'id': identifier, 'enabled': True,
                    'mode': 'off', 'events': threshold, 'window_seconds': 900,
                    'seconds': 86400, 'repeat_seconds': [604800, 2592000],
                    'scope': 'ssh', 'ports': [], 'enabled_at': iso()})
        if not any(r['id'] == 'web-list-access' for r in configured['rules']):
            configured['rules'].append({'id':'web-list-access','enabled':True,'mode':'off',
                'events':1,'window_seconds':900,'seconds':86400,'repeat_seconds':[604800,2592000],
                'scope':'web','ports':[],'enabled_at':'1970-01-01T00:00:00+00:00'})
        for rule in configured['rules']:
            if rule.get('template') is not None or rule['id'].startswith('custom-'):
                validate_custom_rule(rule)
        if configured.get('preset') == STANDARD_PRESET:
            for rule in configured['rules']:
                if not rule.get('template') and rule['id'] in RETIRED_STANDARD_RULES:
                    rule.setdefault('retired', True)
        return configured
    return {"schema_version": 1, "managed": False, "rules": [
        {**item, "mode": "observe", "seconds": 86400,
         "repeat_seconds": [604800, 2592000],
         "scope": "ssh" if item["id"].startswith("ssh-") else "web",
         "ports": [], "enabled_at": iso()}
        for item in STRICT_TRIAL_RULES["rules"] if item['id'] != 'ssh-threat-day']}


def ssh_ports(policy: dict) -> list[int]:
    ports = sorted({p for service in policy["services"]
                    if service["id"] == "ssh" and service["enabled"] for p in service["ports"]})
    if not ports:
        raise ValueError("В policy не указан порт SSH. Сначала настройте службу SSH.")
    return ports


def load_rule_state(state_root: pathlib.Path) -> dict:
    path = state_root / "rule-state.json"
    return load_object(path) if path.is_file() else {"bans": [], "history": [], "watermarks": {}}


def load_rule_bans(state_root: pathlib.Path) -> list[dict]:
    now = utc_now()
    return [b for b in load_rule_state(state_root)["bans"] if parse_timestamp(b["expires_at"]) > now]


def release_rule_ban(policy: dict, state_root: pathlib.Path, address: str) -> dict:
    address = str(ipaddress.ip_address(address))
    old = load_rule_state(state_root)
    new = json.loads(json.dumps(old))
    new["bans"] = [b for b in old["bans"] if b["remote_ip"] != address]
    for item in new["history"]:
        if item["remote_ip"] == address and parse_timestamp(item["expires_at"]) > utc_now():
            item["original_expires_at"] = item["expires_at"]
            item["expires_at"] = iso()
    atomic_json(state_root / "rule-state.json", new)
    try:
        if enforcement_installed(state_root):
            sync_enforcement(policy, state_root)
    except Exception:
        atomic_json(state_root / "rule-state.json", old)
        raise
    append_jsonl(state_root / "decision-history.jsonl", [{"timestamp": iso(), "decision": "unban",
                  "remote_ip": address, "origin": "managed-rule", "reason": "operator-release", "scope": "ssh"}])
    return {"released": len(old["bans"]) - len(new["bans"]),
            "note": "Fail2Ban не изменён. Старые события не создадут повторный бан."}


def pending_rule_transaction(state_root: pathlib.Path) -> bool:
    for path in (state_root / 'rule-transactions').glob('*.json'):
        item = load_object(path)
        if not item.get('committed') and not item.get('rolled_back'):
            return True
    return False


def set_rule(policy: dict, state_root: pathlib.Path, identifier: str, *,
             mode: str | None = None, events: int | None = None,
             window: int | None = None, seconds: int | None = None,
             repeats: list[int] | None = None) -> dict:
    if pending_rule_transaction(state_root):
        raise ValueError('Предыдущее изменение правил ещё не завершено')
    config = rule_settings(state_root)
    rule = next((r for r in config["rules"] if r["id"] == identifier), None)
    if rule is None:
        raise ValueError("Неизвестное правило")
    if mode is not None:
        if mode not in {"off", "observe", "block"}:
            raise ValueError("Режим: off, observe или block")
        if mode == "block":
            if rule_kind(rule) in {'web-list-access', 'web-threat', 'web-probe', 'exchange-probe', 'exploit-attempt', 'web-slow-day', 'web-threat-day'}:
                checked = protection_configuration(fail2ban_report(), WEB_JAIL, 'web-only')
                if checked['state'] != 'configured':
                    raise ValueError('Веб-защита не подтверждена: ' + checked['reason'])
            elif rule["scope"] != "ssh":
                raise ValueError("Для веб-служб исполнитель Nginx ещё не подключён. Общий порт 443 блокироваться не будет.")
            if not enforcement_installed(state_root):
                raise ValueError("Сначала установите исполнитель firewall Guard")
            rule["ports"] = ssh_ports(policy) if rule['scope'] == 'ssh' else []
        rule["mode"] = mode
    if events is not None:
        rule["events"] = positive_int(events, "Порог", maximum=100000)
    if window is not None:
        rule["window_seconds"] = positive_int(window, "Окно", maximum=86400)
    if seconds is not None:
        if config.get('web_executor') != 'owned-nginx-v1' and rule_kind(rule) in {'web-list-access', 'web-threat', 'web-probe', 'exchange-probe', 'exploit-attempt', 'web-slow-day', 'web-threat-day'}:
            raise ValueError('Срок веб-бана задаётся в настройках веб-защиты Fail2Ban.')
        rule["seconds"] = positive_int(seconds, "Первый бан", maximum=2592000)
    if repeats is not None:
        if config.get('web_executor') != 'owned-nginx-v1' and rule_kind(rule) in {'web-list-access', 'web-threat', 'web-probe', 'exchange-probe', 'exploit-attempt', 'web-slow-day', 'web-threat-day'}:
            raise ValueError('Усиление веб-бана задаётся в настройках веб-защиты Fail2Ban.')
        if len(repeats) > 5:
            raise ValueError("Допускается до пяти ступеней повторов")
        rule["repeat_seconds"] = [positive_int(v, "Повтор", maximum=2592000) for v in repeats]
    steps = [rule["seconds"], *rule["repeat_seconds"]]
    if steps != sorted(steps):
        raise ValueError("Сроки повторов не могут быть короче предыдущего срока")
    # Changed thresholds must not retroactively punish retained events.
    rule["retired"] = False
    rule["enabled_at"] = iso()
    config["managed"] = True
    target = state_root / "rule-settings.json"
    backup = state_root / "backups" / ("rules-" + uuid.uuid4().hex + ".json")
    backup.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(backup, rule_settings(state_root))
    previous = target.read_bytes() if target.is_file() else None
    old_state = (state_root / "rule-state.json").read_bytes() if (state_root / "rule-state.json").is_file() else None
    temporary_path = state_root / "temporary-bans.json"
    old_temporary = temporary_path.read_bytes() if temporary_path.is_file() else None
    try:
        atomic_json(target, config)
        if config.get('web_executor') == 'owned-nginx-v1' and rule['scope'] == 'web':
            return {'saved': True, 'next_collection_cycle': True, 'backup': str(backup)}
        reconcile_rules(policy, state_root)
        reconcile_temporary_bans(policy, state_root)
    except Exception:
        if previous is None:
            target.unlink(missing_ok=True)
        else:
            atomic_text(target, previous.decode("utf-8"), 0o600)
        state_path = state_root / "rule-state.json"
        if old_state is None:
            state_path.unlink(missing_ok=True)
        else:
            atomic_text(state_path, old_state.decode("utf-8"), 0o600)
        if old_temporary is None:
            temporary_path.unlink(missing_ok=True)
        else:
            atomic_text(temporary_path, old_temporary.decode("utf-8"), 0o600)
        if enforcement_installed(state_root):
            sync_enforcement(policy, state_root)
        raise
    return {"saved": True, "rule": rule, "backup": str(backup),
            "managed": True, "note": "Новые решения только по событиям после сохранения. Прежняя общая автоматика заменена правилами."}


def rule_window(config, fast):
    # The independent Fail2Ban jail may use a longer window than Guard.
    windows = [r['window_seconds'] for r in config['rules'] if 'window_seconds' in r]
    if fast and fast.get('state') == 'on':
        windows.append(fast['findtime'])
    return timedelta(seconds=max([86400, *windows]))


def reconcile_rules(policy: dict, state_root: pathlib.Path) -> dict:
    if pending_rule_transaction(state_root):
        return {'managed': True, 'added': 0, 'pending_transaction': True}
    config = rule_settings(state_root)
    if not config["managed"]:
        return {"managed": False, "added": 0}
    now = utc_now()
    if config.get("ssh_owner") == "fail2ban" and not any(r["id"] == "ssh-threat-day" for r in config["rules"]):
        template = next((r for r in config["rules"] if r["id"] == "ssh-threat-slow"), None)
        if template:
            config["rules"].append({**template, "id": "ssh-threat-day", "events": 3,
                "window_seconds": 86400, "seconds": 86400,
                "repeat_seconds": [604800, 2592000], "enabled_at": iso(now)})
            atomic_json(state_root / "rule-settings.json", config)
    original = load_rule_state(state_root)
    state = json.loads(json.dumps(original))
    # A completed ban remains relevant for 30 clean days after it ends.
    # Counting from creation would forget a 30-day ban just as it expires.
    history = [h for h in state["history"] if parse_timestamp(h["expires_at"]) > now - timedelta(days=30)]
    rules = {r["id"]: r for r in config["rules"]}
    state["bans"] = [b for b in state["bans"] if parse_timestamp(b["expires_at"]) > now
                     and rules.get(b["rule_id"], {}).get("mode") == "block"
                     and policy["mode"] == "enforce" and module_modes(policy)["ssh_bruteforce"] != "off"]
    protected = networks([*policy["trusted"]["allow_cidrs"], *policy["trusted"]["management_cidrs"],
                          *policy["inline_lists"]["allow_cidrs"],
                          *[f"{a}/{ipaddress.ip_address(a).max_prefixlen}" for a in local_node_addresses() | active_ssh_peers()]])
    state["bans"] = [b for b in state["bans"] if not contains(ipaddress.ip_address(b["remote_ip"]), protected)]
    retained_ids = {b["ban_id"] for b in state["bans"]}
    for item in history:
        if item["ban_id"] not in retained_ids and parse_timestamp(item["expires_at"]) > now:
            item["original_expires_at"] = item["expires_at"]
            item["expires_at"] = iso(now)
    # Bound only the live matching pass. Statistics and audit still read history.
    fast = None
    if config.get('preset') == STANDARD_PRESET and (
            config.get('preset_enabled_at') or config.get('web_owned_enabled_at')
            or any(r.get('scope') == 'web' for r in config['rules'])):
        fast = web_protection_status()
    path = state_root / "events.jsonl"
    rows = read_jsonl(path, since=now - rule_window(config, fast)) if path.is_file() else []
    added, observations = [], []
    modes = module_modes(policy)
    for rule in sorted(rules.values(), key=lambda r: (r["seconds"],
            2 if rule_kind(r) == "ssh-usernames-fast-threat" else 1 if rule_kind(r) == "ssh-usernames-fast" else 0), reverse=True):
        if config.get("ssh_owner") == "fail2ban" and not rule.get("template") and rule["id"] not in {"ssh-threat-slow", "ssh-threat-day", "ssh-failures-day", "ssh-usernames-day", "ssh-usernames-threat", "ssh-usernames-fast", "ssh-usernames-fast-threat"}:
            continue  # Fail2Ban owns generic failures; Guard adds distinct names, reputation and daily windows.
        if rule.get("retired") or rule["mode"] == "off" or rule["scope"] != "ssh" or modes["ssh_bruteforce"] == "off":
            continue
        groups = defaultdict(list)
        lower = max(now - timedelta(seconds=rule["window_seconds"]), parse_timestamp(rule["enabled_at"]))
        seen = set()
        for event in rows:
            try:
                stamp = parse_timestamp(event["timestamp"])
                address = str(ipaddress.ip_address(event["remote_ip"]))
            except (ValueError, KeyError, TypeError):
                continue
            if not lower <= stamp <= now or event.get("kind") != "auth" or event.get("outcome") != "failed":
                continue
            if contains(ipaddress.ip_address(address), protected):
                continue
            # One authentication may generate several sshd/PAM lines.
            identity = (address, int(stamp.timestamp()) // 2, str(event.get("username") or ""))
            if identity in seen:
                continue
            seen.add(identity)
            groups[address].append(event)
        for address, events_for_ip in groups.items():
            key = rule["id"] + "|" + address
            newest = max(parse_timestamp(e["timestamp"]) for e in events_for_ip)
            if key in state["watermarks"] and newest <= parse_timestamp(state["watermarks"][key]):
                continue
            previous = [h for h in history if h["remote_ip"] == address and h["scope"] == "ssh"]
            previous_end = max((parse_timestamp(h["expires_at"]) for h in previous), default=lower)
            events_for_ip = [e for e in events_for_ip if parse_timestamp(e["timestamp"]) >= previous_end]
            count = len({e.get("username") for e in events_for_ip if e.get("username")}) if rule_kind(rule) in {"ssh-usernames", "ssh-usernames-day", "ssh-usernames-threat", "ssh-usernames-fast", "ssh-usernames-fast-threat"} else len(events_for_ip)
            threat = any(rule_reputation_matches(policy, e) for e in events_for_ip)
            if count < rule["events"] or rule_kind(rule) in {"ssh-threat-slow", "ssh-threat-day", "ssh-usernames-threat", "ssh-usernames-fast-threat"} and not threat:
                continue
            state["watermarks"][key] = iso(newest)
            if any(b["remote_ip"] == address and b.get("scope") == "ssh" for b in state["bans"]):
                continue
            steps = [rule["seconds"], *rule["repeat_seconds"]]
            previous_step = max([len(previous), *(h.get('repeat_number', 0) for h in previous)])
            duration = steps[min(previous_step, len(steps) - 1)]
            item = {"ban_id": uuid.uuid4().hex[:20], "rule_id": rule["id"], "rule_name": rule.get("name"), "remote_ip": address,
                    "cidr": f"{address}/{ipaddress.ip_address(address).max_prefixlen}",
                    "created_at": iso(now), "expires_at": iso(now + timedelta(seconds=duration)),
                    "scope": "ssh", "ports": ssh_ports(policy), "origin": "managed-rule",
                    "events": count, "window_seconds": rule['window_seconds'],
                    "reputation_sources": sorted({str(m.get('id', 'unknown')) for e in events_for_ip
                        for m in rule_reputation_matches(policy, e)}),
                    "repeat_number": previous_step + 1,
                    "reason": rule["id"], "duration_seconds": duration}
            if rule["mode"] != "block" or policy["mode"] != "enforce":
                observations.append(item)
                continue
            state["bans"].append(item)
            history.append(item)
            added.append(item)
    state["history"] = history
    state["watermarks"] = {k: v for k, v in state["watermarks"].items()
                           if parse_timestamp(v) > now - timedelta(days=30)}
    if state != original:
        atomic_json(state_root / "rule-state.json", state)
        try:
            if enforcement_installed(state_root):
                sync_enforcement(policy, state_root)
        except Exception:
            atomic_json(state_root / "rule-state.json", original)
            raise
    if added or observations:
        append_jsonl(state_root / "decision-history.jsonl", [
            {**item, "timestamp": iso(now), "target": item["cidr"],
             "decision": "temporary-ban" if item in added else "would-block",
             "enforcement": "applied" if item in added else "not-applied"}
            for item in [*added, *observations]])
    if enforcement_installed(state_root):
        expired = [b for b in original['bans'] if parse_timestamp(b['expires_at']) <= now]
        append_jsonl(state_root / 'decision-history.jsonl', [
            {'timestamp': iso(now), 'target': b['cidr'], 'ban_id': b['ban_id'],
             'decision': 'automatic-unban', 'reason': 'expired', 'enforcement': 'applied'}
            for b in expired])
    web = reconcile_web_reputation(policy, state_root, config, rows, fast)
    return {"managed": True, "added": len(added), "observations": len(observations), "active": state["bans"],
            "web_reputation": web}


def web_probe_category(event: dict) -> str | None:
    """Concrete HTTP probes only; reputation and generic 404s are not evidence."""
    if event.get('kind') not in {'http', 'scanner'}:
        return None
    path = urllib.parse.unquote(str(event.get('path') or '')).split('?', 1)[0].casefold()
    if re.search(r'/vendor/phpunit/.*/eval-stdin\.php$|(?:\.\./.*?/bin/sh)', path):
        return 'exploit-attempt'
    if re.fullmatch(r'/(?:ews/exchange\.asmx|autodiscover/autodiscover\.xml)', path):
        return 'exchange-probe'
    if re.search(r'^/(?:\.env(?:[./]|$)|\.git/|\.svn/|wp-config\.php$)', path):
        return 'web-probe'
    return None


REPUTATION_MODULES = {"threat_feeds", "government_networks"}


def rule_reputation_matches(policy: dict, event: dict) -> list[dict]:
    modes = module_modes(policy)
    matches = [m for m in event.get("reputation_matches", []) if isinstance(m, dict)]
    if not matches and event.get("list_source"):
        matches = [{"id": event["list_source"], "module": event.get("module")}]
    disabled = {s["id"] for s in policy["lists"]["sources"] if not s.get("enabled", True)}
    return [m for m in matches if m.get("module", "threat_feeds") in REPUTATION_MODULES
            and modes[m.get("module", "threat_feeds")] != "off" and m.get("id") not in disabled]


def web_threat_probe(event: dict) -> bool:
    return web_probe_category(event) is not None


def owned_web_module():
    spec = importlib.util.spec_from_file_location('dkbox_web_leases', pathlib.Path(__file__).with_name('guard-web-leases.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reconcile_web_reputation(policy: dict, state_root: pathlib.Path, config: dict, rows: list[dict], fast=None) -> dict:
    """Use the configured executor; upgrades never silently migrate live bans."""
    if config.get('web_executor') == 'owned-nginx-v1':
        engine = types.SimpleNamespace(**globals())
        result = owned_web_module().reconcile(engine, policy, state_root, config, rows)
        if not result.get('pending_transaction') and config.get('preset') == STANDARD_PRESET:
            # Keep the common fast Fail2Ban path for mixed probe categories.
            # Owned rules must not silently replace this independent executor.
            fast_config = {**config, 'web_executor': 'legacy', 'rules': [],
                           'preset_enabled_at': config.get('web_owned_enabled_at') or max((r['enabled_at'] for r in config['rules'] if r.get('scope')=='web'), default=config.get('preset_enabled_at'))}
            result['fast_fail2ban'] = reconcile_web_reputation(policy, state_root, fast_config, rows, fast)
        return result
    rules = [r for r in config['rules'] if rule_kind(r) in
             {'web-list-access', 'web-threat', 'web-probe', 'exchange-probe', 'exploit-attempt', 'web-slow-day', 'web-threat-day'} and r['mode'] != 'off' and not r.get('retired')]
    if config.get('preset') == STANDARD_PRESET and config.get('preset_enabled_at'):
        # The same fast condition covers all confirmed probe categories, including
        # paths absent from the legacy Nginx scanner log. Fail2Ban owns its settings.
        if fast is None:
            fast = web_protection_status()
        if fast.get('state') == 'on':
            rules.append({'id': 'web-scanner-fast', 'mode': 'block',
                'events': fast['maxretry'], 'window_seconds': fast['findtime'],
                'enabled_at': config['preset_enabled_at']})
    if not rules or module_modes(policy)['web_scanners'] == 'off':
        return {'submitted': 0, 'observed': 0}
    now = utc_now()
    protected = networks([*policy['trusted']['allow_cidrs'], *policy['trusted']['management_cidrs'],
                          *policy['inline_lists']['allow_cidrs']])
    local = local_node_addresses() | active_ssh_peers()
    target = state_root / 'web-reputation-state.json'
    state = load_object(target) if target.is_file() else {'watermarks': {}}
    sources = []
    if any(rule_kind(r) == 'web-list-access' for r in rules):
        enabled = {s['id'] for s in policy['lists']['sources'] if s.get('enabled', True)}
        sources = [(s['id'], s['module'], network_index(s['cidrs'])) for s in load_active_sources(state_root)
                   if s['module'] in REPUTATION_MODULES and module_modes(policy)[s['module']] != 'off' and s['id'] in enabled]
    groups, seen = defaultdict(list), set()
    for event in rows:
        try:
            address = str(ipaddress.ip_address(event['remote_ip']))
            stamp = parse_timestamp(event['timestamp'])
        except (KeyError, TypeError, ValueError):
            continue
        if stamp > now or address in local or contains(ipaddress.ip_address(address), protected):
            continue
        category = web_probe_category(event)
        categories = [category] if category else []
        if event.get('kind') in {'http','bot','scanner'} and event.get('service') in {'public-web','panel'}:
            matches = [{'id': name, 'module': module} for name,module,index in sources if indexed_contains(ipaddress.ip_address(address),index)]
            if matches:
                categories.append('web-list-access')
                event = {**event, 'reputation_matches': matches}
        if not categories or stamp <= parse_timestamp(state['watermarks'].get(address, '1970-01-01T00:00:00+00:00')):
            continue
        path = urllib.parse.unquote(str(event.get('path') or '')).split('?', 1)[0].casefold()
        identity = (address, event['timestamp'], path, event.get('method'))
        if identity in seen:
            continue
        seen.add(identity)
        groups[address].extend((stamp, category, event) for category in categories)
    candidates = {}
    # Active rules take priority over observation; list-backed rule supplies evidence first.
    rules.sort(key=lambda r: (r['mode'] != 'block', rule_kind(r) not in {'web-list-access', 'web-threat', 'web-threat-day'}))
    for address, entries in groups.items():
        for rule in rules:
            lower = max(now - timedelta(seconds=rule['window_seconds']), parse_timestamp(rule['enabled_at']))
            events = [e for stamp, category, e in entries if stamp >= lower
                      and ((category != 'web-list-access' and rule_kind(rule) in {'web-scanner-fast', 'web-threat', 'web-threat-day', 'web-slow-day'}) or category == rule_kind(rule))]
            if len(events) < rule['events']:
                continue
            if rule_kind(rule) in {'web-threat', 'web-threat-day'} and not any(
                rule_reputation_matches(policy, e) for e in events):
                continue
            blocking = rule['mode'] == 'block' and policy['mode'] == 'enforce'
            if not blocking:
                last = state.get('observations', {}).get(rule['id'] + ':' + address)
                if last and max(parse_timestamp(e['timestamp']) for e in events) <= parse_timestamp(last):
                    continue
            candidates[address] = (events, rule)
            break
    if not candidates:
        return {'submitted': 0, 'observed': 0}
    blocking = any(rule['mode'] == 'block' for _, rule in candidates.values()) and policy['mode'] == 'enforce'
    external = fail2ban_report() if blocking else {}
    if blocking:
        checked = protection_configuration(external, WEB_JAIL, 'web-only')
        if checked['state'] != 'configured':
            return {'submitted': 0, 'observed': 0, 'error': checked['reason']}
    jail = next((j for j in external.get('jails', []) if j['jail'] == WEB_JAIL), {})
    banned = set(jail.get('banned_addresses', []))
    if blocking and any(rule_kind(rule) == 'web-list-access' for _, rule in candidates.values()):
        ignored = f2b_command('get', WEB_JAIL, 'ignoreip')
        for value in re.findall(r'[0-9a-fA-F:.]+(?:/\d+)?', ignored):
            try: protected.append(ipaddress.ip_network(value, strict=False))
            except ValueError: pass
    submitted = observed = 0
    for address, (events, rule) in candidates.items():
        if contains(ipaddress.ip_address(address), protected):
            continue
        blocking = rule["mode"] == "block" and policy["mode"] == "enforce"
        newest = max(parse_timestamp(e['timestamp']) for e in events)
        if address not in banned:
            if blocking:
                f2b_command('set', WEB_JAIL, 'banip', address)
                submitted += 1
            else:
                observed += 1
            append_jsonl(state_root / 'decision-history.jsonl', [{
                'timestamp': iso(now), 'remote_ip': address, 'scope': 'web-only',
                'origin': rule['id'], 'reason': rule['id'], 'rule_name':rule.get('name'),
                'events': len(events), 'window_seconds': rule['window_seconds'],
                'reputation_sources': sorted({m.get('id', 'unknown') for e in events
                    for m in rule_reputation_matches(policy, e)}),
                'decision': 'ban-requested' if blocking else 'would-block',
                'enforcement': 'submitted-to-fail2ban' if blocking else 'not-applied'}])
        if blocking:
            state['watermarks'][address] = iso(newest)
        else:
            state.setdefault('observations', {})[rule['id'] + ':' + address] = iso(newest)
    state['watermarks'] = {k: v for k, v in state['watermarks'].items()
                           if parse_timestamp(v) > now - timedelta(days=30)}
    state['observations'] = {k: v for k, v in state.get('observations', {}).items()
                             if parse_timestamp(v) > now - timedelta(days=30)}
    atomic_json(target, state)
    return {'submitted': submitted, 'observed': observed, 'executor': 'fail2ban', 'scope': 'web-only'}


def temporary_ban_candidates(policy: dict, state_root: pathlib.Path) -> list[dict]:
    policy = validate_policy(policy)
    trusted = networks([
        *policy["trusted"]["allow_cidrs"], *policy["trusted"]["management_cidrs"],
        *policy["inline_lists"]["allow_cidrs"],
    ])
    candidates = []
    ssh_peers = active_ssh_peers()
    for incident in incident_report(state_root, hours=1, limit=1000, policy=policy)["incidents"]:
        address = ipaddress.ip_address(incident["remote_ip"])
        if (
            incident.get("status") != "active" or contains(address, trusted)
            or str(address) in ssh_peers
        ):
            continue
        if incident.get("recommended_action") == "temporary-ban":
            candidates.append(incident)
    return candidates


def reconcile_temporary_bans(policy: dict, state_root: pathlib.Path) -> dict:
    policy = validate_policy(policy)
    now = utc_now()
    target = state_root / "temporary-bans.json"
    try:
        previous_raw = load_object(target).get("bans", []) if target.is_file() else []
    except (OSError, ValueError, json.JSONDecodeError):
        previous_raw = []
    active = load_temporary_bans(state_root, now=now)
    if rule_settings(state_root)["managed"]:
        active = [item for item in active if item.get("origin", "automatic") != "automatic"]
    expired = [item for item in previous_raw if isinstance(item, dict) and item.get("ban_id") not in {
        current.get("ban_id") for current in active
    }]
    added = []
    if automatic_bans_enabled(policy) and not rule_settings(state_root)["managed"]:
        by_target = {item["cidr"]: item for item in active}
        duration = policy["thresholds"]["temporary_block_seconds"]
        for incident in temporary_ban_candidates(policy, state_root):
            address = str(incident["remote_ip"])
            ban_target = f"{address}/{ipaddress.ip_address(address).max_prefixlen}"
            current = by_target.get(ban_target)
            incident_id = str(incident["incident_id"])
            if current and incident_id in (current.get("incident_ids") or []):
                continue
            if current:
                current.setdefault("incident_ids", []).append(incident_id)
                continue
            item = {
                "ban_id": uuid.uuid4().hex[:20], "remote_ip": address,
                "cidr": ban_target,
                "created_at": iso(now),
                "expires_at": iso(now + timedelta(seconds=duration)),
                "reason": str(incident.get("scenario")),
                "title": str(incident.get("title")),
                "incident_ids": [incident_id], "origin": "automatic",
            }
            active.append(item)
            by_target[ban_target] = item
            added.append(item)
    changed = bool(added or expired or len(active) != len(previous_raw))
    if changed or not target.is_file():
        atomic_json(target, {"schema_version": 1, "updated_at": iso(now), "bans": active})
        history = []
        history.extend({
            "schema_version": 1, "decision_id": item["ban_id"], "timestamp": iso(now),
            "remote_ip": item["remote_ip"], "target": item["cidr"],
            "decision": "temporary-ban", "origin": "automatic",
            "reason": item["reason"], "expires_at": item["expires_at"],
            "enforcement": "applied" if enforcement_installed(state_root) else "not-applied",
        } for item in added)
        history.extend({
            "schema_version": 1, "decision_id": uuid.uuid4().hex[:20], "timestamp": iso(now),
            "remote_ip": str(item.get("remote_ip") or ""),
            "target": str(item.get("cidr") or ""), "decision": "automatic-unban",
            "origin": str(item.get("origin") or "automatic"),
            "reason": "expired", "enforcement": "applied",
        } for item in expired)
        append_jsonl(state_root / "decision-history.jsonl", history)
        if enforcement_installed(state_root):
            sync_enforcement(policy, state_root)
    return {
        "schema_version": 1, "enabled": automatic_bans_enabled(policy),
        "active": active, "added": added, "expired": len(expired),
        "duration_seconds": policy["thresholds"]["temporary_block_seconds"],
        "candidates": temporary_ban_candidates(policy, state_root),
    }


def set_automatic_bans(
    policy_path: pathlib.Path, state_root: pathlib.Path, enabled: bool,
) -> dict:
    raw = load_object(policy_path)
    current = validate_policy(raw)
    if enabled and not enforcement_installed(state_root):
        raise ValueError("сначала включите исполнитель firewall Guard")
    candidate = json.loads(json.dumps(raw))
    automation_state_path = state_root / "automation-settings.json"
    previous_automation = automation_state_path.read_bytes() if automation_state_path.is_file() else None
    automation_state = None
    if automation_state_path.is_file():
        try:
            automation_state = load_object(automation_state_path)
        except (OSError, ValueError, json.JSONDecodeError):
            automation_state = None
    if enabled and automation_state is None:
        configured_before = raw.get("modules", {}).get("temporary_bans") if isinstance(raw.get("modules"), dict) else None
        automation_state = {
            "schema_version": 1, "saved_at": iso(),
            "previous_mode": current["mode"], "previous_temporary_bans": configured_before,
        }
    candidate["mode"] = "enforce" if enabled else str(
        (automation_state or {}).get("previous_mode") or "observe"
    )
    configured_modules = candidate.setdefault("modules", {})
    configured_temporary = configured_modules.get("temporary_bans")
    if not isinstance(configured_temporary, dict):
        configured_temporary = {}
        configured_modules["temporary_bans"] = configured_temporary
    if enabled:
        configured_temporary["mode"] = "soft"
    else:
        previous_module = (automation_state or {}).get("previous_temporary_bans")
        if previous_module is None:
            configured_modules.pop("temporary_bans", None)
        else:
            configured_modules["temporary_bans"] = previous_module
    validate_policy(candidate)
    backup = state_root / "backups" / (
        "policy-automation-" + utc_now().strftime("%Y%m%dT%H%M%S.%fZ") + ".json"
    )
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(policy_path, backup)
    temporary_path = state_root / "temporary-bans.json"
    previous_temporary = temporary_path.read_bytes() if temporary_path.is_file() else None
    try:
        atomic_json(policy_path, candidate)
        confirmed = validate_policy(load_object(policy_path))
        if enabled and automation_state is not None:
            atomic_json(automation_state_path, automation_state)
        if not enabled:
            atomic_json(state_root / "temporary-bans.json", {
                "schema_version": 1, "updated_at": iso(), "bans": [],
            })
            if enforcement_installed(state_root):
                sync_enforcement(confirmed, state_root)
            automation_state_path.unlink(missing_ok=True)
        result = reconcile_temporary_bans(confirmed, state_root)
    except Exception:
        shutil.copy2(backup, policy_path)
        if previous_automation is None:
            automation_state_path.unlink(missing_ok=True)
        else:
            automation_state_path.write_bytes(previous_automation)
            automation_state_path.chmod(0o600)
        if previous_temporary is None:
            temporary_path.unlink(missing_ok=True)
        else:
            temporary_path.parent.mkdir(parents=True, exist_ok=True)
            temporary_path.write_bytes(previous_temporary)
            temporary_path.chmod(0o600)
        if enforcement_installed(state_root):
            sync_enforcement(current, state_root)
        raise
    return {**result, "updated": True, "backup": str(backup)}


def nftables_ruleset(policy: dict, temporary_bans: list[dict] | None = None) -> str:
    """Render the isolated Guard table; it never edits UFW or Fail2Ban tables."""
    policy = validate_policy(policy)
    trusted = [
        *policy["trusted"]["allow_cidrs"],
        *policy["trusted"]["management_cidrs"],
        *policy["inline_lists"]["allow_cidrs"],
        *[
            f"{address}/{ipaddress.ip_address(address).max_prefixlen}"
            for address in local_node_addresses()
        ],
    ]
    blocked = policy["inline_lists"]["deny_cidrs"]
    trusted_v4, trusted_v6 = _nft_elements(trusted, 4), _nft_elements(trusted, 6)
    blocked_v4, blocked_v6 = _nft_elements(blocked, 4), _nft_elements(blocked, 6)
    lines = [f"table inet {ENFORCEMENT_TABLE} {{"]
    lines.extend(_nft_set("trusted_v4", "ipv4_addr", trusted_v4))
    lines.extend(_nft_set("trusted_v6", "ipv6_addr", trusted_v6))
    lines.extend(_nft_set("manual_block_v4", "ipv4_addr", blocked_v4))
    lines.extend(_nft_set("manual_block_v6", "ipv6_addr", blocked_v6))
    global_bans = [b for b in temporary_bans or [] if b.get("scope", "all-inbound") == "all-inbound"]
    scoped = [b for b in temporary_bans or [] if b.get("scope") == "ssh"]
    lines.extend(_nft_timeout_set("temporary_block_v4", "ipv4_addr", global_bans, 4))
    lines.extend(_nft_timeout_set("temporary_block_v6", "ipv6_addr", global_bans, 6))
    # The policy is the source of truth after an SSH port migration. Retained
    # bans must protect the new listener without rewriting active rule state.
    port_groups = ssh_ports(policy) if scoped else []
    for port in port_groups:
        for version in (4, 6):
            lines.extend(_nft_timeout_set(f"ssh_{port}_v{version}", f"ipv{version}_addr",
                                         scoped, version))
    lines.extend([
        "    chain input {",
        "        type filter hook input priority -2; policy accept;",
        "        ip saddr @trusted_v4 return",
        "        ip6 saddr @trusted_v6 return",
    ])
    for version, family in ((4, "ip"), (6, "ip6")):
        for name in ("manual_block", "temporary_block"):
            match = f"{family} saddr @{name}_v{version}"
            lines.extend([f'        {match} limit rate 10/minute log prefix "DKBOX-GUARD BLOCK "',
                          f"        {match} counter drop"])
        for port in port_groups:
            lines.append(f"        {family} saddr @ssh_{port}_v{version} tcp dport {port} counter drop")
    lines.extend(["    }", "}"])
    return "\n".join(lines) + "\n"


def enforcement_installed(state_root: pathlib.Path) -> bool:
    marker = state_root / "enforcement.json"
    if not marker.is_file():
        return False
    try:
        return bool(load_object(marker).get("installed"))
    except (OSError, ValueError, json.JSONDecodeError):
        return False


def _run_checked(args: list[str]) -> subprocess.CompletedProcess:
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "команда завершилась с ошибкой").strip())
    return result


def enforcement_status(policy: dict, state_root: pathlib.Path) -> dict:
    policy = validate_policy(policy)
    nft = shutil.which("nft")
    table_active = False
    detail = "nftables не установлен"
    if nft:
        result = subprocess.run(
            [nft, "list", "table", "inet", ENFORCEMENT_TABLE],
            capture_output=True, text=True, check=False,
        )
        table_active = result.returncode == 0
        detail = "таблица загружена" if table_active else "таблица не загружена"
    service = run_command(["systemctl", "is-active", "dkbox-guard-firewall.service"])
    installed = enforcement_installed(state_root)
    return {
        "schema_version": 1, "installed": installed, "active": table_active,
        "persistent": bool(service.get("ok")), "detail": detail,
        "manual_blocks": len(policy["inline_lists"]["deny_cidrs"]),
        "temporary_blocks": len(load_temporary_bans(state_root)) + len(load_rule_bans(state_root)),
        "automatic_bans": (policy["mode"] == "enforce" and any(r["mode"] == "block" for r in rule_settings(state_root)["rules"])) if rule_settings(state_root)["managed"] else automatic_bans_enabled(policy),
        "trusted": len(policy["trusted"]["allow_cidrs"])
        + len(policy["trusted"]["management_cidrs"])
        + len(policy["inline_lists"]["allow_cidrs"]),
    }


def sync_enforcement(
    policy: dict, state_root: pathlib.Path, *, rules_path: pathlib.Path = ENFORCEMENT_RULES,
) -> dict:
    """Atomically replace only the dedicated Guard nftables table."""
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError("синхронизация firewall выполняется только от root на Linux")
    if not enforcement_installed(state_root):
        raise ValueError("исполнитель Guard ещё не установлен")
    nft = shutil.which("nft")
    if not nft:
        raise ValueError("nftables не установлен")
    rules = nftables_ruleset(policy, [*load_temporary_bans(state_root), *load_rule_bans(state_root)])
    temporary = state_root / "firewall.next.nft"
    atomic_text(temporary, rules, 0o600)
    try:
        table = subprocess.run(
            [nft, "list", "table", "inet", ENFORCEMENT_TABLE],
            capture_output=True, text=True, check=False,
        )
        runtime = temporary
        if table.returncode == 0:
            runtime = state_root / "firewall.replace.nft"
            atomic_text(runtime, f"delete table inet {ENFORCEMENT_TABLE}\n" + rules, 0o600)
        _run_checked([nft, "-c", "-f", str(runtime)])
        _run_checked([nft, "-f", str(runtime)])
        atomic_text(rules_path, rules, 0o600)
    finally:
        temporary.unlink(missing_ok=True)
        (state_root / "firewall.replace.nft").unlink(missing_ok=True)
    result = enforcement_status(policy, state_root)
    if not result["active"]:
        raise RuntimeError("таблица Guard не появилась после применения")
    return result


def arm_enforcement_rollback(state_root: pathlib.Path) -> tuple[pathlib.Path, str]:
    if state_root != DEFAULT_STATE:
        raise RuntimeError('Независимый откат доступен только в штатном хранилище Guard')
    script = pathlib.Path(__file__).with_name('guard-enforcement-rollback.py')
    runner, systemctl = shutil.which('systemd-run'), shutil.which('systemctl')
    if not script.is_file() or not runner or not systemctl:
        raise RuntimeError('Независимый откат исполнителя недоступен; firewall не изменён')
    identifier = uuid.uuid4().hex
    unit = 'dkbox-guard-enforcement-rollback-' + identifier
    directory = state_root / 'enforcement-rollback'
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    manifest = directory / (identifier + '.json')
    atomic_json(manifest, {'schema_version': 1, 'operation': 'first-enforcement-install',
                           'created_at': iso(), 'committed': False})
    try:
        subprocess.run([runner, '--unit=' + unit, '--on-active=120s',
                        sys.executable, str(script), identifier],
                       check=True, capture_output=True, text=True, timeout=15)
        subprocess.run([systemctl, 'is-active', '--quiet', unit + '.timer'],
                       check=True, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        manifest.unlink(missing_ok=True)
        raise RuntimeError('Автоматический откат не запущен; firewall не изменён') from error
    return manifest, unit


def commit_enforcement_rollback(ticket: tuple[pathlib.Path, str]) -> None:
    manifest, unit = ticket
    value = load_object(manifest)
    value['committed'] = True
    value['applied_at'] = iso()
    atomic_json(manifest, value)
    subprocess.run(['systemctl', 'stop', unit + '.timer'],
                   check=False, capture_output=True, text=True, timeout=10)


def install_enforcement(
    policy: dict, state_root: pathlib.Path, *, rules_path: pathlib.Path = ENFORCEMENT_RULES,
    unit_path: pathlib.Path = ENFORCEMENT_UNIT,
) -> dict:
    """Install the manual-block executor with persistent, isolated nftables rules."""
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError("установка исполнителя выполняется только от root на Linux")
    policy = validate_policy(policy)
    if not policy["trusted"]["management_cidrs"]:
        raise ValueError("сначала укажите trusted.management_cidrs для служебного управления")
    nft = shutil.which("nft")
    systemctl = shutil.which("systemctl")
    if not nft or not systemctl:
        raise ValueError("для исполнителя нужны nftables и systemd")
    if enforcement_installed(state_root):
        current = enforcement_status(policy, state_root)
        if current['active'] and current['persistent']:
            return current
        raise RuntimeError('Исполнитель уже отмечен установленным, но его состояние не подтверждено')
    if rules_path.exists() or unit_path.exists() or subprocess.run(
            [nft, 'list', 'table', 'inet', ENFORCEMENT_TABLE],
            capture_output=True, text=True, check=False).returncode == 0:
        raise RuntimeError('На сервере уже есть файлы или таблица Guard; автоматическая установка остановлена')
    ticket = arm_enforcement_rollback(state_root)
    state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    atomic_json(state_root / "enforcement.json", {
        "schema_version": 1, "installed": True, "installed_at": iso(),
        "engine": "nftables", "table": ENFORCEMENT_TABLE,
    })
    unit = "\n".join([
        "[Unit]", "Description=DKBOX Guard firewall executor",
        "After=network-pre.target", "Before=fail2ban.service", "",
        "[Service]", "Type=oneshot",
        "ExecStart=/usr/local/bin/dkbox-guard enforcement --action sync",
        f"ExecStop=-{nft} delete table inet {ENFORCEMENT_TABLE}",
        "RemainAfterExit=yes", "", "[Install]", "WantedBy=multi-user.target", "",
    ])
    try:
        result = sync_enforcement(policy, state_root, rules_path=rules_path)
        atomic_text(unit_path, unit, 0o644)
        _run_checked([systemctl, "daemon-reload"])
        _run_checked([systemctl, "enable", "--now", "dkbox-guard-firewall.service"])
        atomic_json(state_root / "enforcement.json", {
            "schema_version": 1, "installed": True, "installed_at": iso(),
            "engine": "nftables", "table": ENFORCEMENT_TABLE,
            "rules": str(rules_path), "unit": str(unit_path),
        })
        confirmed = enforcement_status(policy, state_root)
        if not confirmed["active"] or not confirmed["persistent"]:
            raise RuntimeError("исполнитель не подтвердил активную постоянную защиту")
        commit_enforcement_rollback(ticket)
        return {
            **confirmed, "installed": True, "rollback": "canceled-after-verification",
            "rules": str(rules_path), "unit": str(unit_path),
        }
    except Exception:
        subprocess.run(
            [systemctl, "disable", "--now", "dkbox-guard-firewall.service"],
            capture_output=True, text=True, check=False,
        )
        (state_root / "enforcement.json").unlink(missing_ok=True)
        subprocess.run(
            [nft, "delete", "table", "inet", ENFORCEMENT_TABLE],
            capture_output=True, text=True, check=False,
        )
        raise


def remove_enforcement(policy: dict, state_root: pathlib.Path) -> dict:
    """Disable Guard enforcement without changing UFW, Fail2Ban or saved decisions."""
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError("отключение исполнителя выполняется только от root на Linux")
    policy = validate_policy(policy)
    systemctl = shutil.which("systemctl")
    nft = shutil.which("nft")
    if systemctl:
        subprocess.run(
            [systemctl, "disable", "--now", "dkbox-guard-firewall.service"],
            capture_output=True, text=True, check=False,
        )
    if nft:
        subprocess.run(
            [nft, "delete", "table", "inet", ENFORCEMENT_TABLE],
            capture_output=True, text=True, check=False,
        )
    (state_root / "enforcement.json").unlink(missing_ok=True)
    result = enforcement_status(policy, state_root)
    if result["active"]:
        raise RuntimeError("таблица Guard осталась активной после отключения")
    return {**result, "removed": True, "decisions_preserved": True}


def parse_fail2ban_jail(jail: str, text: str) -> dict:
    def number(label: str) -> int:
        match = re.search(rf"{re.escape(label)}:\s*(\d+)", text)
        return int(match.group(1)) if match else 0

    match = re.search(r"Banned IP list:\s*([^\r\n]*)", text)
    addresses = []
    if match:
        for raw in match.group(1).split():
            try:
                addresses.append(str(ipaddress.ip_address(raw)))
            except ValueError:
                continue
    return {
        "jail": jail, "currently_failed": number("Currently failed"),
        "total_failed": number("Total failed"),
        "currently_banned": number("Currently banned"),
        "total_banned": number("Total banned"), "banned_addresses": addresses,
    }


def f2b_read_socket(arguments):
    """Use the installed client's own protocol/formatter for read-only queries.

    Avoid starting dozens of Python interpreters in every collector cycle.
    Writes still go through the existing CLI and are never retried here.
    """
    if not arguments or arguments[0] not in ('status', 'get', 'ping'):
        return None
    try:
        from fail2ban.client.csocket import CSocket
        from fail2ban.client.beautifier import Beautifier
    except ImportError:
        return None
    connection = None
    try:
        connection = CSocket(timeout=12)
        response = connection.send(list(arguments))
        formatter = Beautifier()
        formatter.setInputCmd(list(arguments))
        if response[0]:
            raise RuntimeError(str(formatter.beautifyError(response[1]))[:1000])
        return str(formatter.beautify(response[1])).strip()
    except (OSError, EOFError) as error:
        raise RuntimeError('Fail2Ban: канал чтения недоступен; состояние неизвестно') from error
    finally:
        if connection is not None:
            connection.close()


def f2b_command(*arguments: str) -> str:
    executable = shutil.which("fail2ban-client")
    if not executable:
        raise RuntimeError("Fail2Ban не установлен")
    direct = f2b_read_socket(arguments)
    if direct is not None:
        return direct
    try:
        result = subprocess.run([executable, *arguments], capture_output=True, text=True,
                                check=False, timeout=12)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("Fail2Ban не ответил за 12 секунд; состояние неизвестно") from error
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка Fail2Ban").strip()[:1000])
    return result.stdout.strip()


def arm_config_rollback(state_root: pathlib.Path, jail: str, config_path: pathlib.Path,
                        candidate: str) -> tuple[pathlib.Path, str]:
    """Refuse a Fail2Ban config edit unless an independent restoration is armed."""
    if state_root != DEFAULT_STATE:
        raise RuntimeError('Независимый откат доступен только в штатном хранилище Guard')
    expected = {'sshd': SSH_CONFIG, WEB_JAIL: WEB_CONFIG}.get(jail)
    if expected is None or config_path != expected:
        raise RuntimeError('Независимый откат не настроен для этого правила')
    script = pathlib.Path(__file__).with_name('guard-config-rollback.py')
    runner, systemctl = shutil.which('systemd-run'), shutil.which('systemctl')
    if not script.is_file() or not runner or not systemctl:
        raise RuntimeError('Независимый откат недоступен; настройки не изменены')
    external = fail2ban_report()
    if external.get('error') or not external.get('available'):
        raise RuntimeError(external.get('error') or 'Fail2Ban недоступен; настройки не изменены')
    jail_state = next((row for row in external['jails'] if row['jail'] == jail), None)
    original = config_path.read_bytes() if config_path.is_file() else None
    transaction_id = uuid.uuid4().hex
    unit = 'dkbox-guard-config-rollback-' + transaction_id
    directory = state_root / 'config-rollback'
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    manifest_path = directory / (transaction_id + '.json')
    atomic_json(manifest_path, {
        'schema_version': 1, 'operation': 'fail2ban-config', 'created_at': iso(),
        'jail': jail, 'original_config': base64.b64encode(original).decode() if original is not None else None,
        'candidate_sha256': hashlib.sha256(candidate.encode('utf-8')).hexdigest(),
        'banned_addresses': (jail_state or {}).get('banned_addresses', []),
        'committed': False,
    })
    try:
        subprocess.run([runner, '--unit=' + unit, '--on-active=120s',
                        sys.executable, str(script), transaction_id],
                       check=True, capture_output=True, text=True, timeout=15)
        subprocess.run([systemctl, 'is-active', '--quiet', unit + '.timer'],
                       check=True, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise RuntimeError('Автоматический откат не запущен; настройки не изменены') from error
    return manifest_path, unit


def commit_config_rollback(ticket: tuple[pathlib.Path, str]) -> None:
    manifest_path, unit = ticket
    manifest = load_object(manifest_path)
    manifest['committed'] = True
    manifest['applied_at'] = iso()
    atomic_json(manifest_path, manifest)
    systemctl = shutil.which('systemctl')
    if systemctl:
        subprocess.run([systemctl, 'stop', unit + '.timer'],
                       check=False, capture_output=True, text=True, timeout=10)


def verify_config_bans(ticket: tuple[pathlib.Path, str]) -> None:
    manifest = load_object(ticket[0])
    external = fail2ban_report()
    if external.get('error') or not external.get('available'):
        raise RuntimeError('После изменения не удалось проверить Fail2Ban')
    jail = next((row for row in external['jails'] if row['jail'] == manifest['jail']), None)
    if jail is None:
        raise RuntimeError('Правило Fail2Ban исчезло после изменения')
    missing = set(manifest['banned_addresses']) - set(jail['banned_addresses'])
    if missing:
        raise RuntimeError('Прежние баны пропали после изменения: ' + ', '.join(sorted(missing)))


def fail2ban_report() -> dict:
    executable = shutil.which("fail2ban-client")
    if not executable:
        return {"available": False, "active": [], "jails": []}
    try:
        root = f2b_command("status")
    except RuntimeError as error:
        return {"available": True, "active": [], "jails": [], "error": str(error)}
    match = re.search(r"Jail list:\s*([^\r\n]*)", root)
    if match is None:
        return {"available": True, "active": [], "jails": [], "error": "Не удалось прочитать список правил Fail2Ban"}
    names = [item.strip() for item in (match.group(1).split(",") if match else []) if item.strip()]
    jails = []
    active = []
    errors = []
    for jail in names:
        try:
            value = f2b_command("status", jail)
        except RuntimeError as error:
            errors.append(f"{jail}: {error}")
            continue
        status = parse_fail2ban_jail(jail, value)
        status['scope'] = fail2ban_scope(jail)
        jails.append(status)
        if status["currently_banned"] != len(status["banned_addresses"]):
            errors.append(f"{jail}: не все блокировки удалось прочитать")
        expiry = {}
        if status["banned_addresses"]:
            try:
                timed = f2b_command("get", jail, "banip", "--with-time")
                for line in timed.splitlines():
                    match = re.match(r"\s*([0-9a-fA-F:.]+)\s+.*=\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", line)
                    if match:
                        expiry[str(ipaddress.ip_address(match[1]))] = iso(datetime.strptime(match[2], "%Y-%m-%d %H:%M:%S").astimezone(timezone.utc))
            except (ValueError, RuntimeError):
                pass  # Older Fail2Ban versions do not expose per-IP expiry.
        jail_scope = status['scope']
        active.extend({
            "target": f"{address}/{ipaddress.ip_address(address).max_prefixlen}",
            "decision": "temporary-ban", "enforcement": "applied",
            "origin": "fail2ban", "module": jail,
            "scope": jail_scope,
            "expires_at": expiry.get(address),
        } for address in status["banned_addresses"])
    return {"available": True, "active": active, "jails": jails,
            **({"error": "; ".join(errors)} if errors else {})}


def unified_blocks(report: dict) -> dict:
    """One exact target appears once, even when several executors block it."""
    external = report.get("external_enforcement") or {}
    groups = {}
    pending = []
    for item in [*report.get("active", []), *external.get("active", [])]:
        if item.get("decision") not in {"temporary-ban", "permanent-ban"}:
            continue
        target = str(canonical_block_target(item["target"]))
        if item.get("enforcement") != "applied":
            pending.append(item)
            continue
        group = groups.setdefault(target, {"target": target, "sources": [], "scopes": []})
        source = {**item, "origin": item.get("origin") or "guard"}
        group["sources"].append(source)
        scope = (item.get("scope") or ("ssh" if item.get("module") == "sshd" else "unknown")) if source["origin"] == "fail2ban" else item.get("scope", "all-inbound")
        if scope not in group["scopes"]:
            group["scopes"].append(scope)
    return {"entries": sorted(groups.values(), key=lambda item: item["target"]),
            "total": len(groups), "pending": pending,
            "complete": not bool(external.get("error")), "error": external.get("error", ""),
            "fail2ban_available": bool(external.get("available"))}


def release_block_plan(policy: dict, state_root: pathlib.Path, target: str) -> dict:
    """Describe exact executor changes before an operator releases a ban."""
    target = str(canonical_block_target(target))
    report = decisions_report(policy, state_root)
    blocks = unified_blocks(report)
    if not blocks['complete']:
        raise RuntimeError('План снятия бана недоступен: ' + blocks['error'])
    exact = next((entry for entry in blocks['entries'] if entry['target'] == target), None)
    if exact is None:
        raise ValueError('Точная блокировка этого адреса не найдена')
    network = ipaddress.ip_network(target)
    overlapping = [entry['target'] for entry in blocks['entries']
                   if entry['target'] != target and
                   ipaddress.ip_network(entry['target']).version == network.version and
                   ipaddress.ip_network(entry['target']).overlaps(network)]
    sources = [{key: item.get(key) for key in ('origin', 'module', 'scope', 'expires_at', 'reason', 'rule_id', 'rule_name')}
               for item in exact['sources']]
    identity = {'target': target, 'sources': sources, 'overlapping': overlapping}
    plan_id = hashlib.sha256(json.dumps(identity, ensure_ascii=False, sort_keys=True).encode()).hexdigest()[:24]
    supported = all(item.get('origin') == 'fail2ban' and
                    ((item.get('module') == 'sshd' and item.get('scope') == 'ssh') or
                     (item.get('module') == WEB_JAIL and item.get('scope') == 'web-only'))
                    for item in sources)
    # A single local operator rule has its own persistent executor. Never
    # pass it to the jail transaction or erase a concurrent automated ban.
    local = len(exact['sources']) == 1 and not any(
        item.get('target') == target for item in blocks['pending'])
    if local:
        entry = exact['sources'][0]
        local = ((entry['decision'] == 'temporary-ban' and entry.get('origin') == 'operator'
                  and entry.get('scope') == 'all-inbound' and not entry.get('ports'))
                 or (entry['decision'] == 'permanent-ban' and entry.get('origin') == 'guard'
                     and target in policy.get('inline_lists', {}).get('deny_cidrs', [])))
    supported = supported or local
    return {**identity, 'plan_id': plan_id, 'operation': 'release-operator' if local else 'release-exact-ban',
            'can_apply_safely': supported,
            'limitation': '' if supported else
            'Блокировка Guard или правило с неподтверждённой областью пока не поддерживает независимый откат',
            'other_rules_preserved': True,
            'after': ('Более широкая блокировка останется' if overlapping else
                      'Точный бан будет снят; новый инцидент может вызвать новый бан')}


def verify_fail2ban_release(policy: dict, target: str, jails: list[str]) -> None:
    """Check Fail2Ban plus the executor state after an exact-host unban."""
    address = str(ipaddress.ip_network(target).network_address)
    external = fail2ban_report()
    if external.get('error') or not external.get('available'):
        raise RuntimeError(external.get('error') or 'Fail2Ban недоступен после снятия бана')
    for jail in jails:
        row = next((item for item in external['jails'] if item['jail'] == jail), None)
        if row is None or address in row.get('banned_addresses', []):
            raise RuntimeError('Fail2Ban не подтвердил снятие бана в ' + jail)
    if WEB_JAIL in jails:
        web_map = pathlib.Path('/etc/nginx/dkbox-web-guard/blocked.map')
        try:
            mapped = {str(ipaddress.ip_address(line.split()[0]))
                      for line in web_map.read_text(encoding='utf-8').splitlines()
                      if line.strip() and not line.lstrip().startswith('#')}
        except (OSError, ValueError) as error:
            raise RuntimeError('Не удалось проверить карту Nginx после снятия бана') from error
        if address in mapped:
            raise RuntimeError('Адрес остался в карте Nginx после снятия бана')
    if 'sshd' in jails:
        try:
            actions = fail2ban_action_names('sshd')
            actions = without_restore_adapter('sshd', actions)
            if len(actions) != 1:
                raise ValueError('Нельзя определить SSH-исполнитель')
            start = f2b_command('get', 'sshd', 'action', actions[0], 'actionstart')
            match = re.search(r'nft add table inet ([\w-]+)', start)
            if not match:
                raise ValueError('Не найдена таблица SSH-бана')
            command = subprocess.run(['nft', '-j', 'list', 'table', 'inet', match.group(1)],
                                     capture_output=True, text=True, check=True, timeout=10)
            ruleset = json.loads(command.stdout)
            if ssh_nft_match(ruleset, [address], ssh_ports(policy), match.group(1)):
                raise RuntimeError('Адрес остался в nftables после снятия SSH-бана')
        except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise RuntimeError('Не удалось проверить nftables после снятия SSH-бана') from error


def verify_fail2ban_restored(policy: dict, target: str, jails: list[str]) -> None:
    """Keep the independent timer armed until the old ban is visibly restored."""
    address = str(ipaddress.ip_network(target).network_address)
    external = fail2ban_report()
    if external.get('error') or not external.get('available'):
        raise RuntimeError(external.get('error') or 'Fail2Ban недоступен после отката')
    for jail in jails:
        row = next((item for item in external['jails'] if item['jail'] == jail), None)
        if row is None or address not in row.get('banned_addresses', []):
            raise RuntimeError('Fail2Ban не подтвердил восстановление бана в ' + jail)
    if WEB_JAIL in jails:
        web_map = pathlib.Path('/etc/nginx/dkbox-web-guard/blocked.map')
        try:
            mapped = {str(ipaddress.ip_address(line.split()[0]))
                      for line in web_map.read_text(encoding='utf-8').splitlines()
                      if line.strip() and not line.lstrip().startswith('#')}
        except (OSError, ValueError) as error:
            raise RuntimeError('Не удалось проверить карту Nginx после отката') from error
        if address not in mapped:
            raise RuntimeError('Nginx не подтвердил восстановление веб-бана')
    if 'sshd' in jails:
        result = ssh_runtime_probe(policy)
        if result.get('state') != 'kernel-rule':
            raise RuntimeError('nftables не подтвердил восстановление SSH-бана')


def verify_release_preconditions(policy: dict, target: str, jails: list[str]) -> None:
    """Prove executor visibility before changing a ban, under the caller's sandbox."""
    try:
        verify_fail2ban_restored(policy, target, jails)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise RuntimeError('Не удалось проверить действующий бан в Fail2Ban, firewall или Nginx. '
                           'Бан не изменён. Проверьте диагностику и права службы агента.') from error


def release_rollback_module():
    import importlib.util
    path = pathlib.Path(__file__).with_name('guard-release-rollback.py')
    spec = importlib.util.spec_from_file_location('guard_release_rollback', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def snapshot_release_bans(plan: dict, address: str) -> dict:
    adapter = release_rollback_module()
    snapshots = {}
    for source in plan['sources']:
        jail = source['module']
        value = adapter.snapshot(jail, address)
        expiry = parse_timestamp(source.get('expires_at'))
        if expiry is None or abs(expiry.timestamp() - (value['started_at'] + value['bantime'])) >= 1:
            raise RuntimeError('Срок бана изменился или неизвестен. Обновите план.')
        snapshots[jail] = value
    return snapshots


def release_confirmed(policy_path, policy, state_root, target, expected_plan_id):
    # The CLI holds the same mutation lock for blocks, ban and collect.
    plan = release_block_plan(policy, state_root, target)
    if plan['plan_id'] != expected_plan_id or not plan['can_apply_safely']:
        raise RuntimeError('Блокировка изменилась или имеет несколько оснований. Обновите список.')
    if plan['operation'] != 'release-operator':
        return release_fail2ban_transaction(policy, state_root, target, expected_plan_id)
    cidr = plan['target']
    if any(b['cidr'] == cidr for b in load_rule_state(state_root)['bans']):
        raise RuntimeError('Есть отдельное правило защиты. Обновите список.')
    result = remove_operator_ban(policy_path, state_root, cidr)
    current = unified_blocks(decisions_report(policy, state_root))
    if (result.get('removed') != 1 or not current['complete']
            or any(row['target'] == cidr for row in current['entries'] + current['pending'])):
        raise RuntimeError('Не удалось подтвердить снятие ручной блокировки. Обновите список.')
    return {'released': True, 'target': cidr, 'remaining': plan['overlapping']}


def release_fail2ban_transaction(policy: dict, state_root: pathlib.Path, target: str,
                                 expected_plan_id: str) -> dict:
    """Release only known Fail2Ban bans with an independent delayed re-ban."""
    if state_root != DEFAULT_STATE:
        raise RuntimeError('Независимый откат доступен только для штатного хранилища Guard')
    plan = release_block_plan(policy, state_root, target)
    if plan['plan_id'] != expected_plan_id:
        raise RuntimeError('Состояние бана изменилось. Откройте новый план перед снятием.')
    if not plan['can_apply_safely'] or plan.get('operation') == 'release-operator':
        raise RuntimeError(plan['limitation'])
    network = ipaddress.ip_network(plan['target'])
    if network.prefixlen != network.max_prefixlen:
        raise ValueError('Снимать через этот режим можно только один IP')
    address = str(network.network_address)
    jails = sorted({item['module'] for item in plan['sources']})
    runner, systemctl = shutil.which('systemd-run'), shutil.which('systemctl')
    rollback_script = pathlib.Path(__file__).with_name('guard-release-rollback.py')
    if not runner or not systemctl or not rollback_script.is_file():
        raise RuntimeError('Независимый автоматический откат недоступен; бан не изменён')
    verify_release_preconditions(policy, plan['target'], jails)
    snapshots = snapshot_release_bans(plan, address)
    transaction_id = uuid.uuid4().hex
    unit = 'dkbox-guard-release-rollback-' + transaction_id
    directory = state_root / 'release-rollback'
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    manifest_path = directory / (transaction_id + '.json')
    manifest = {'schema_version': 1, 'operation': 'fail2ban-unban',
                'created_at': iso(), 'address': address, 'jails': jails,
                'boot_id': BOOT_ID_PATH.read_text().strip(),
                'plan': plan, 'snapshots': snapshots, 'committed': False}
    atomic_json(manifest_path, manifest)
    try:
        subprocess.run([runner, '--unit=' + unit, '--on-active=120s',
                        sys.executable, str(rollback_script), transaction_id],
                       check=True, capture_output=True, text=True, timeout=15)
        subprocess.run([systemctl, 'is-active', '--quiet', unit + '.timer'],
                       check=True, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise RuntimeError('Автоматический откат не запущен; бан не изменён') from error
    try:
        for jail in jails:
            f2b_command('set', jail, 'unbanip', address)
        verify_fail2ban_release(policy, plan['target'], jails)
        # The timer and final success must not overwrite each other's manifest.
        # Recheck under the same transaction lock: rollback may have run meanwhile.
        with release_rollback_module().transaction_lock(manifest_path):
            verify_fail2ban_release(policy, plan['target'], jails)
            manifest = load_object(manifest_path)
            manifest['committed'] = True
            manifest['released_at'] = iso()
            atomic_json(manifest_path, manifest)
    except Exception as error:
        rollback_errors = []
        try:
            restored = release_rollback_module().rollback(manifest_path)
        except Exception as rollback_error:
            rollback_errors.append(str(rollback_error))
        if not rollback_errors:
            try:
                active = [jail for jail in jails if restored['outcomes'][jail]['status'] != 'expired']
                verify_fail2ban_restored(policy, plan['target'], active)
            except RuntimeError as rollback_error:
                rollback_errors.append(str(rollback_error))
            else:
                with release_rollback_module().transaction_lock(manifest_path):
                    manifest = load_object(manifest_path)
                    manifest['committed'] = True
                    manifest['rolled_back'] = True
                    atomic_json(manifest_path, manifest)
        raise RuntimeError('Снятие не подтверждено; бан восстановлен или будет восстановлен таймером. '
                           + str(error) + ('; откат: ' + '; '.join(rollback_errors) if rollback_errors else '')) from error
    subprocess.run([systemctl, 'stop', unit + '.timer'],
                   check=False, capture_output=True, text=True, timeout=10)
    result = {'target': plan['target'], 'released': True, 'removed_from': jails,
              'remaining': plan['overlapping'], 'backup': str(manifest_path),
              'rollback': 'canceled-after-verification'}
    append_jsonl(state_root / 'decision-history.jsonl', [{
        'timestamp': iso(), 'target': plan['target'], 'decision': 'release-everywhere',
        'origin': 'operator', 'result': result}])
    return result


def release_block_everywhere(policy_path: pathlib.Path, state_root: pathlib.Path, target: str) -> dict:
    target = str(canonical_block_target(target))
    policy = validate_policy(load_object(policy_path))
    before = decisions_report(policy, state_root)
    external = before["external_enforcement"]
    if external.get("error"):
        raise RuntimeError("Нельзя подтвердить все блокировки: " + external["error"])
    errors, removed = [], []
    # Remove only exact rules; never remove a whole containing subnet implicitly.
    for item in external.get("active", []):
        if str(canonical_block_target(item["target"])) != target:
            continue
        try:
            f2b_command("set", str(item["module"]), "unbanip", str(ipaddress.ip_network(target).network_address))
            removed.append("Fail2Ban:" + str(item["module"]))
        except RuntimeError as error:
            errors.append(str(error))
    try:
        local = remove_operator_ban(policy_path, state_root, target)
        if local.get("removed"):
            removed.append("Guard")
    except (RuntimeError, OSError, ValueError) as error:
        errors.append(str(error))
    current = unified_blocks(decisions_report(validate_policy(load_object(policy_path)), state_root))
    network = ipaddress.ip_network(target)
    remaining = [entry for entry in current["entries"]
                 if ipaddress.ip_network(entry["target"]).version == network.version
                 and ipaddress.ip_network(entry["target"]).overlaps(network)]
    if not current["complete"]:
        errors.append(current["error"])
    result = {"target": target, "removed_from": removed, "remaining": remaining,
              "errors": errors, "released": not remaining and not errors}
    append_jsonl(state_root / "decision-history.jsonl", [{"timestamp": iso(),
                 "target": target, "decision": "release-everywhere", "origin": "operator",
                 "result": result}])
    return result


SSH_CONFIG = pathlib.Path("/etc/fail2ban/jail.d/zz-dkbox-guard.local")
WEB_CONFIG = pathlib.Path("/etc/fail2ban/jail.d/zz-dkbox-guard-web.local")
WEB_JAIL = "dkbox-nginx-scanner"
WEB_BAN_DIRECTIVE = 'if ($dkbox_guard_web_banned) { return 403; }'


def native_web_ban_safe(server: str, services: str) -> bool:
    root_ban = 'location / { ' + WEB_BAN_DIRECTIVE
    if WEB_BAN_DIRECTIVE in server or root_ban not in services:
        return False
    remaining = services.replace(root_ban, 'location / {')
    # Native embedded TorrServer has two explicit website routes through the
    # permissions proxy. Never allow the ban in arbitrary transport/DNS paths.
    pattern = (r'location\s+(?:=\s+/ts|\^~\s+/ts/)\s*\{\s*'
               + re.escape(WEB_BAN_DIRECTIVE)
               + r'\s*(?:set\s+\$dkbox_media_service\s+embedded;\s*'
                 r'auth_request\s+/_dkbox_media_check;\s*)?'
                 r'proxy_pass\s+http://127\.0\.0\.1:9088;[^{}]*\}')
    remaining = re.sub(pattern, lambda m: m.group(0).replace(WEB_BAN_DIRECTIVE, ''), remaining)
    return WEB_BAN_DIRECTIVE not in remaining


def web_ban_layout(
    server_path: pathlib.Path = pathlib.Path('/etc/nginx/dkbox-web-guard/server.conf'),
    services_path: pathlib.Path = pathlib.Path('/etc/nginx/conf.d/20-dkbox-services.conf'),
) -> dict:
    """Check that a web ban does not run at Nginx server/transport scope."""
    native = pathlib.Path('/etc/nginx/conf.d/dkbox-local-cover.conf')
    if services_path == pathlib.Path('/etc/nginx/conf.d/20-dkbox-services.conf') and not services_path.exists() and native.exists():
        try:
            server = server_path.read_text(encoding='utf-8')
            services = native.read_text(encoding='utf-8')
        except (OSError, UnicodeError) as error:
            return {'safe': False, 'reason': str(error)}
        if not native_web_ban_safe(server, services):
            return {'safe': False, 'reason': 'Native Xray: веб-бан вне корневого маршрута'}
        return {'safe': True}
    try:
        server = server_path.read_text(encoding='utf-8')
        services = services_path.read_text(encoding='utf-8')
    except (OSError, UnicodeError) as error:
        return {'safe': False, 'reason': 'Конфигурация веб-бана Nginx не прочитана: ' + str(error)}
    if WEB_BAN_DIRECTIVE in server:
        return {'safe': False, 'reason': 'Веб-бан действует на весь HTTPS-сервер и может отключать VLESS'}
    if WEB_BAN_DIRECTIVE not in services:
        return {'safe': False, 'reason': 'В обычных веб-маршрутах нет проверки блокировки'}
    return {'safe': True}


def fail2ban_action_names(jail: str) -> list[str]:
    text = f2b_command('get', jail, 'actions')
    return re.findall(r'[\w.-]+', '\n'.join(text.splitlines()[1:]))


def without_restore_adapter(jail: str, actions: list[str]) -> list[str]:
    if 'dkbox-guard-restore' in actions:
        if f2b_command('get', jail, 'action', 'dkbox-guard-restore', 'guard_protocol').strip() != 'dkbox-exact-restore-1':
            raise RuntimeError('Неподтверждённый адаптер восстановления')
        return [name for name in actions if name != 'dkbox-guard-restore']
    return actions


def fail2ban_scope(jail: str) -> str:
    """Read executor commands, never infer port scope from the jail name alone."""
    try:
        actions = fail2ban_action_names(jail)
        actions = without_restore_adapter(jail, actions)
        commands = [f2b_command("get", jail, "action", action, "actionban")
                    for action in actions]
        if not commands:
            return "unknown"
        for command in commands:
            if "ufw" in command and 'app ""' in command:
                return "all-inbound"
            if "type=allports" in command:
                return "all-inbound"
        # Multiple executors can have different scopes. Never report the
        # narrow web-only scope from just the first matching action.
        if len(commands) != 1:
            return "unknown"
        if "dkbox-nginx-ban.py" in commands[0]:
            return "web-only"
        # Only label ssh when the actual nftables match contains its configured ports.
        if jail == "sshd" and "nft" in commands[0]:
            action = actions[0]
            start = f2b_command("get", jail, "action", action, "actionstart")
            # Debian's nftables action uses "$proto dport" and substitutes
            # the SSH port at runtime, so a literal "tcp dport" is not enough.
            ports = f2b_command("get", jail, "action", action, "port").strip()
            if ports == 'ssh' and socket.getservbyname('ssh', 'tcp') == 22:
                ports = '22'
            if ("dport" in start and "tcp" in start and
                    re.fullmatch(r"[0-9:,\-]+", ports)):
                return "ssh"
    except (RuntimeError, OSError):
        pass
    return "unknown"


def fail2ban_ban_steps(jail: str, first: int, incremental: bool):
    """Read actual escalation; unknown/custom formulas must never display defaults."""
    if not incremental:
        return [first]
    try:
        factors = [float(x) for x in f2b_command('get', jail, 'bantime.multipliers').split()]
        raw_factor = f2b_command('get', jail, 'bantime.factor')
        factor = 1.0 if raw_factor == 'None' else float(raw_factor)
        maximum = int(f2b_command('get', jail, 'bantime.maxtime'))
        raw_jitter = f2b_command('get', jail, 'bantime.rndtime')
        jitter = 0 if raw_jitter == 'None' else int(raw_jitter)
        if not factors or factor <= 0 or maximum <= 0 or jitter != 0 or any(v <= 0 for v in factors):
            return None
        return [min(maximum, int(first * factor * v)) for v in factors]
    except (RuntimeError, OSError, ValueError, TypeError, KeyError, OverflowError):
        return None


def web_protection_status(external: dict | None = None) -> dict:
    external = external if external is not None else fail2ban_report()
    if external.get("error"):
        return {"state": "unknown", "error": external["error"]}
    jail = next((j for j in external.get("jails", []) if j["jail"] == WEB_JAIL), None)
    if not jail:
        return {"state": "off" if external.get("available") else "unavailable"}
    try:
        values = {k: int(f2b_command("get", WEB_JAIL, k)) for k in ("maxretry", "findtime", "bantime")}
        incremental = f2b_command("get", WEB_JAIL, "bantime.increment").lower() == "true"
        return {"state": "on", **values, "ban_steps": fail2ban_ban_steps(WEB_JAIL, values["bantime"], incremental), "scope": jail.get('scope') or fail2ban_scope(WEB_JAIL),
                "active_bans": jail["currently_banned"],
                "incremental": incremental}
    except (RuntimeError, ValueError) as error:
        return {"state": "unknown", "error": str(error)}


def web_ignore_cidrs(policy: dict) -> list[str]:
    values = [*policy['trusted']['management_cidrs'], *policy['trusted']['allow_cidrs'],
              *policy['inline_lists']['allow_cidrs'], *local_node_addresses()]
    try:
        values.extend(re.findall(r'[0-9a-fA-F:.]+(?:/\d+)?',
                                 f2b_command('get', WEB_JAIL, 'ignoreip')))
    except RuntimeError:
        pass
    result = set()
    for value in values:
        try:
            result.add(str(ipaddress.ip_network(value, strict=False)))
        except ValueError:
            pass
    return sorted(result)


def web_config_content(enabled: bool, attempts: int, window: int,
                       duration: int, incremental: bool, policy: dict | None = None) -> str:
    attempts = positive_int(attempts, "Число запросов", maximum=1000)
    window = positive_int(window, "Интервал", maximum=86400)
    duration = positive_int(duration, "Срок", maximum=2592000)
    return "\n".join(["# Managed by DKBOX Guard", f"[{WEB_JAIL}]",
        f"enabled = {'true' if enabled else 'false'}",
        "banaction = dkbox-nginx-only", "action = dkbox-nginx-only",
        f"maxretry = {attempts}",
        f"findtime = {window}", f"bantime = {duration}",
        f"bantime.increment = {'true' if incremental else 'false'}",
        "bantime.multipliers = 1 7 30", "bantime.maxtime = 30d",
        *(['ignoreip = ' + ' '.join(web_ignore_cidrs(policy))] if policy is not None else []), ""])


def web_protection_plan(*, enabled: bool, attempts: int, window: int,
                        duration: int, incremental: bool,
                        config_path: pathlib.Path = WEB_CONFIG,
                        policy: dict | None = None) -> dict:
    content = web_config_content(enabled, attempts, window, duration, incremental, policy)
    saved = config_path.read_bytes() if config_path.is_file() else b''
    try:
        before = saved.decode('utf-8')
    except UnicodeDecodeError as error:
        raise RuntimeError('Текущую конфигурацию нельзя безопасно сравнить') from error
    scope = fail2ban_scope(WEB_JAIL)
    try:
        action_names = without_restore_adapter(WEB_JAIL, fail2ban_action_names(WEB_JAIL))
    except RuntimeError:
        action_names = []
    difference = list(difflib.unified_diff(before.splitlines(), content.splitlines(),
                                            fromfile='сейчас', tofile='после', lineterm=''))
    identity = hashlib.sha256(saved + b'\0' + content.encode('utf-8')).hexdigest()[:24]
    layout = web_ban_layout()
    return {'plan_id': identity, 'jail': WEB_JAIL, 'scope': scope,
            'can_apply_safely': scope == 'web-only' and action_names == ['dkbox-nginx-only'] and layout['safe'],
            'layout': layout,
            'changes': difference,
            'before': web_protection_status(),
            'after': {'enabled': enabled, 'attempts': attempts, 'window': window,
                      'duration': duration, 'incremental': incremental},
            'other_rules_preserved': True,
            'rollback': 'Независимый таймер восстановит прежний конфиг и баны, если проверка не завершится.'}


def set_web_protection(policy: dict, state_root: pathlib.Path, *, enabled: bool = True,
                       attempts: int = 4, window: int = 600, duration: int = 21600,
                       incremental: bool = False, config_path: pathlib.Path = WEB_CONFIG,
                       expected_plan_id: str | None = None) -> dict:
    content = web_config_content(enabled, attempts, window, duration, incremental, policy)
    if expected_plan_id is not None:
        plan = web_protection_plan(enabled=enabled, attempts=attempts, window=window,
                                   duration=duration, incremental=incremental,
                                   config_path=config_path, policy=policy)
        if plan['plan_id'] != expected_plan_id:
            raise RuntimeError('Конфигурация изменилась. Откройте новый план перед применением.')
        if not plan['can_apply_safely']:
            raise RuntimeError('Область веб-правила не подтверждена; изменения отменены')
    saved = config_path.read_bytes() if config_path.is_file() else None
    backup = state_root / "backups" / ("web-" + uuid.uuid4().hex)
    backup.mkdir(parents=True, mode=0o700)
    if saved is not None:
        (backup / "previous.local").write_bytes(saved)
    # Preserve the installed filter and executor. Do not silently broaden its scope.
    ticket = arm_config_rollback(state_root, WEB_JAIL, config_path, content)
    try:
        atomic_text(config_path, content, 0o600)
        f2b_command("-t")
        f2b_command("reload", WEB_JAIL)
        result = web_protection_status()
        if result.get("state") != ("on" if enabled else "off"):
            raise RuntimeError("Не удалось подтвердить режим веб-защиты")
        if enabled and any(result.get(k) != v for k, v in (("maxretry", attempts), ("findtime", window), ("bantime", duration), ("incremental", incremental))):
            raise RuntimeError("Не удалось подтвердить параметры веб-защиты")
        if enabled:
            verify_config_bans(ticket)
    except Exception:
        if saved is None:
            config_path.unlink(missing_ok=True)
        else:
            atomic_text(config_path, saved.decode(), 0o600)
        f2b_command("reload", WEB_JAIL)
        raise
    commit_config_rollback(ticket)
    append_jsonl(state_root / "decision-history.jsonl", [{"timestamp": iso(),
        "decision": "configure-web", "origin": "operator", "settings": result}])
    return {**result, "saved": True, "backup": str(backup)}


def fail2ban_history(hours: int = 24, log_root: pathlib.Path = pathlib.Path('/var/log')) -> dict:
    """Read bounded, rotated executor logs. Unban does not prove automatic expiry."""
    cutoff = utc_now() - timedelta(hours=hours)
    rows, errors = {}, []
    stops, failures = [], []
    paths = sorted(log_root.glob('fail2ban.log*'))[:12]
    for path in paths:
        try:
            opener = gzip.open if path.suffix == '.gz' else open
            with opener(path, 'rt', encoding='utf-8', errors='replace') as stream:
                read_bytes = 0
                for line in stream:
                    read_bytes += len(line)
                    if read_bytes > 32 * 1024 * 1024:
                        errors.append('Большой журнал прочитан не полностью: ' + path.name)
                        break
                    # Lines unrelated to a ban, release or jail stop cannot
                    # contribute to the report. Count them toward the byte cap.
                    if not any(t in line for t in ('Ban', 'Unban', 'Stopping all jails', 'Failed to execute unban jail')):
                        continue
                    header = re.match(r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)[,.]\d+ .*?\[(\d+)\]:', line)
                    if header and ('Stopping all jails' in line or 'Failed to execute unban jail' in line):
                        try:
                            log_time = datetime.strptime(header[1], '%Y-%m-%d %H:%M:%S').astimezone(timezone.utc)
                            if 'Stopping all jails' in line:
                                stops.append((log_time, header[2]))
                            failure = re.search(r"Failed to execute unban jail '([^']+)'.*?Error unbanning ([0-9a-fA-F:.]+)(?:\s|$)", line)
                            if failure:
                                failures.append((log_time, header[2], failure[1], str(ipaddress.ip_address(failure[2]))))
                        except ValueError:
                            pass
                    match = re.match(r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)[,.]\d+ .*?\[([^\]]+)\]\s+(Restore Ban|Ban|Unban)\s+([0-9a-fA-F:.]+)(?:\s|$)', line)
                    if not match:
                        continue
                    try:
                        when = datetime.strptime(match[1], '%Y-%m-%d %H:%M:%S').astimezone(timezone.utc)
                        address = str(ipaddress.ip_address(match[4]))
                    except ValueError:
                        continue
                    if when < cutoff:
                        continue
                    row = {'timestamp': iso(when), 'target': address,
                           'decision': {'Ban': 'ban', 'Restore Ban': 'restore', 'Unban': 'unban'}[match[3]],
                           'module': match[2], 'origin': 'fail2ban'}
                    if header: row['_pid'] = header[2]
                    rows[(row['timestamp'], address, match[2], match[3])] = row
        except OSError as error:
            errors.append(str(error))
    for row in rows.values():
        pid = row.pop('_pid', None)
        if row['decision'] != 'unban': continue
        when = parse_timestamp(row['timestamp'])
        # Context is evidence about the executor log, not proof of firewall state.
        if any(p == pid and jail == row['module'] and ip == row['target'] and
               0 <= (t - when).total_seconds() <= 60 for t,p,jail,ip in failures):
            row['release_context'] = 'executor-error'
        elif any(p == pid and 0 <= (when - t).total_seconds() <= 120 for t,p in stops):
            row['release_context'] = 'service-stop'
    return {'events': sorted(rows.values(), key=lambda r: r['timestamp']),
            'complete': bool(paths) and not errors, 'errors': errors,
            'note': 'Запись Unban означает операцию снятия; сама по себе не подтверждает успех и причину.'}


def blocks_event_context(policy: dict, state_root: pathlib.Path) -> dict:
    """One executor snapshot plus bounded history for the event screen; read-only."""
    decisions = decisions_report(policy, state_root, limit=1000)
    result = unified_blocks(decisions)
    external = fail2ban_history(hours=720)
    history = [*decisions.get('history', []), *external.get('events', [])]
    history.sort(key=lambda row: row.get('timestamp', ''), reverse=True)
    result['history'] = history[:2000]
    result['history_available'] = True
    result['history_note'] = 'Последние сохранённые решения Guard и журнал Fail2Ban за 30 дней; история может быть неполной.'
    return result


def security_case(address: str, incidents: list[dict], blocks: dict, history: list[dict]) -> dict:
    ip = ipaddress.ip_address(address)
    active = [b for b in blocks.get('entries', []) if ip.version == ipaddress.ip_network(b['target']).version
              and ip in ipaddress.ip_network(b['target'])]
    timeline = []
    for row in history:
        try:
            network = ipaddress.ip_network(str(row.get('target') or row.get('cidr') or row.get('remote_ip')), strict=False)
            if ip.version == network.version and ip in network:
                timeline.append(row)
        except ValueError:
            continue
    timeline.sort(key=lambda row: row.get('timestamp', ''))
    latest = timeline[-1] if timeline else {}
    if active:
        state, explanation = 'blocked', 'Бан числится в исполнителе; действие на сетевой запрос отдельно не проверено.'
    elif not blocks.get('complete'):
        state, explanation = 'unknown', 'Не удалось проверить все действующие блокировки.'
    elif latest.get('decision') in {'unban', 'release-everywhere'}:
        state, explanation = 'released', 'Блокировка снята; запись есть в истории. Причина снятия показана, только если она известна.'
    elif timeline:
        state, explanation = 'inactive', 'Ранее были решения, сейчас активного бана нет. Причина окончания не подтверждена журналом.'
    else:
        state, explanation = 'unconfirmed', 'Сейчас блокировки нет. В доступной истории решение о бане не найдено; это не доказывает, что его никогда не было.'
    return {'address': address, 'incidents': incidents, 'blocks': active, 'history': timeline[-50:],
            'state': state, 'explanation': explanation,
            'events': sum(i.get('events', 0) for i in incidents),
            'last_seen': max((i.get('last_seen', '') for i in incidents), default=''),
            'groups': sorted({'ssh' if 'ssh' in i.get('scenario', '') else 'web'
                              for i in incidents if i.get('scenario') != 'web-request'}),
            'reputation_sources': sorted({src for i in incidents for src in i.get('reputation_sources', [])})}


def security_overview(policy: dict, state_root: pathlib.Path, hours: int = 24) -> dict:
    hours = positive_int(hours, 'Период', maximum=720)
    decisions = decisions_report(policy, state_root, limit=1000)
    blocks = unified_blocks(decisions)
    fail2ban = decisions['external_enforcement']
    ssh_state = ssh_protection_status(fail2ban)
    web_state = web_protection_status(fail2ban)
    report = incident_report(state_root, hours=hours, limit=1000, policy=policy)
    external = fail2ban_history(hours)
    cutoff = utc_now() - timedelta(hours=hours)
    history = [r for r in decisions['history'] if r.get('timestamp') and parse_timestamp(r['timestamp']) >= cutoff]
    history.extend(external['events'])
    history.sort(key=lambda r: r.get('timestamp', ''), reverse=True)
    grouped = {}
    for incident in report.get('incidents', []):
        grouped.setdefault(incident['remote_ip'], []).append(incident)
    for entry in blocks['entries']:
        network = ipaddress.ip_network(entry['target'])
        if network.prefixlen == network.max_prefixlen:
            grouped.setdefault(str(network.network_address), [])
    for row in external['events']:
        grouped.setdefault(row['target'], [])
    cases = [security_case(ip, items, blocks, history) for ip, items in grouped.items()]
    current_sources = [(source['id'], network_index(source['cidrs']))
                       for source in load_active_sources(state_root)]
    for case in cases:
        address = ipaddress.ip_address(case['address'])
        case['current_lists'] = [name for name, index in current_sources
                                 if indexed_contains(address, index)]
    # A day's total is not the Fail2Ban threshold: count only failures inside its window.
    event_rows = events_report(state_root, hours=hours, limit=1000, policy=policy)
    ssh_window = ssh_state
    for case in cases:
        if 'ssh' not in case['groups']:
            continue
        times = sorted(parse_timestamp(e['timestamp']) for e in event_rows.get('events', [])
                       if e['remote_ip'] == case['address'] and e.get('kind') == 'auth'
                       and e.get('outcome') == 'failed')
        window = timedelta(seconds=ssh_window.get('findtime') or 900)
        left, peak = 0, 0
        for right, stamp in enumerate(times):
            while stamp - times[left] > window:
                left += 1
            peak = max(peak, right - left + 1)
        case['ssh_failures_seen'] = len(times)
        case['ssh_peak_in_window'] = peak
        case['ssh_threshold'] = ssh_window.get('maxretry')
        case['ssh_window_minutes'] = int(window.total_seconds() // 60)
        case['ssh_count_complete'] = not event_rows.get('truncated', False)
    cases.sort(key=lambda c: (0 if c['state'] in {'unconfirmed', 'unknown', 'inactive'} else 1,
                             -c['events'], c['address']))
    return {'generated_at': iso(), 'hours': hours, 'blocks': blocks, 'cases': cases,
            'history': history[:1000], 'history_complete': external['complete'],
            'history_note': external['note'], 'history_errors': external['errors'],
            'truncated': report.get('truncated', False) or event_rows.get('truncated', False),
            'ssh': ssh_state, 'web': web_state,
            'counts': {name: sum(name in c['groups'] for c in cases) for name in ('ssh', 'web')},
            'attention': sum(c['state'] in {'unconfirmed', 'unknown', 'inactive'} and bool(c['incidents']) for c in cases),
            'lists': status_summary(state_root, hours=hours, policy=policy).get('lists', {})}


def protection_configuration(external: dict, jail: str, expected_scope: str,
                             web_map: pathlib.Path = pathlib.Path('/etc/nginx/dkbox-web-guard/blocked.map'),
                             web_server: pathlib.Path = pathlib.Path('/etc/nginx/dkbox-web-guard/server.conf'),
                             web_services: pathlib.Path = pathlib.Path('/etc/nginx/conf.d/20-dkbox-services.conf')) -> dict:
    """Report verified configuration only; a live network probe is a separate check."""
    if external.get('error'):
        return {'state': 'unknown', 'reason': external['error']}
    row = next((item for item in external.get('jails', []) if item.get('jail') == jail), None)
    if row is None:
        return {'state': 'off' if external.get('available') else 'unknown',
                'reason': 'Правило Fail2Ban не найдено' if external.get('available') else 'Fail2Ban недоступен'}
    scope = row.get('scope') or fail2ban_scope(jail)
    if scope != expected_scope:
        return {'state': 'unknown', 'scope': scope,
                'reason': 'Область действия правила не подтверждена' if scope == 'unknown'
                else 'Правило действует на другие службы'}
    if jail == WEB_JAIL:
        layout = web_ban_layout(web_server, web_services)
        if not layout['safe']:
            return {'state': 'unknown', 'scope': scope, 'reason': layout['reason']}
        if not web_map.is_file():
            return {'state': 'unknown', 'scope': scope,
                    'reason': 'Карта блокировок Nginx не найдена'}
        try:
            mapped = set()
            for line in web_map.read_text(encoding='utf-8').splitlines():
                if not line.strip() or line.lstrip().startswith('#'):
                    continue
                match = re.fullmatch(r'\s*([0-9a-fA-F:.]+)\s+1;\s*', line)
                if not match:
                    raise ValueError('Некорректная строка карты Nginx')
                mapped.add(str(ipaddress.ip_address(match.group(1))))
            # Nginx renders the union of Fail2Ban and Guard-owned web leases.
            # A Guard-only address is valid, but an orphaned map entry is not.
            owners_path = web_map.with_name('managed.json')
            owners = json.loads(owners_path.read_text(encoding='utf-8')) if owners_path.is_file() else []
            if not isinstance(owners, list):
                raise ValueError('Некорректный список владельцев веб-блокировок')
            owned = set()
            for owner in owners:
                if not isinstance(owner, dict) or not isinstance(owner.get('address'), str):
                    raise ValueError('Некорректная запись владельца веб-блокировки')
                owned.add(str(ipaddress.ip_address(owner['address'])))
            expected = {str(ipaddress.ip_address(address)) for address in row.get('banned_addresses', [])} | owned
            missing = expected - mapped
            if missing:
                return {'state': 'unknown', 'scope': scope,
                        'reason': f'{len(missing)} веб-блокировок отсутствуют в карте Nginx'}
            extra = mapped - expected
            if extra:
                return {'state': 'unknown', 'scope': scope,
                        'reason': f'{len(extra)} адресов в карте Nginx не имеют владельца Guard или Fail2Ban'}
        except (OSError, UnicodeError, ValueError) as error:
            return {'state': 'unknown', 'scope': scope,
                    'reason': 'Не удалось проверить карту Nginx: ' + str(error)}
    return {'state': 'configured', 'scope': scope,
            'reason': 'Правило настроено; действие на сетевой запрос ещё не проверено'}


def web_runtime_probe(host: str, external: dict | None = None,
                      probe_script: pathlib.Path | None = None) -> dict:
    """Verify an existing web ban with a read-only local request and a control."""
    external = external if external is not None else fail2ban_report()
    configuration = protection_configuration(external, WEB_JAIL, 'web-only')
    if configuration['state'] != 'configured':
        return {'verified': False, 'reason': configuration['reason'],
                'checked_at': iso(), 'method': 'local-proxy-protocol'}
    jail = next(item for item in external['jails'] if item['jail'] == WEB_JAIL)
    addresses = [str(ipaddress.ip_address(item)) for item in jail.get('banned_addresses', [])
                 if ipaddress.ip_address(item).version == 4]
    if not addresses:
        return {'verified': False, 'reason': 'Нет действующего IPv4 веб-бана для проверки без изменения правил',
                'checked_at': iso(), 'method': 'local-proxy-protocol'}
    control = '198.18.0.10'
    if control in addresses:
        return {'verified': False, 'reason': 'Контрольный адрес находится в бане',
                'checked_at': iso(), 'method': 'local-proxy-protocol'}
    if not host:
        return {'verified': False, 'reason': 'Не найдено имя сайта в конфигурации Nginx',
                'checked_at': iso(), 'method': 'local-proxy-protocol'}
    script = probe_script or pathlib.Path(__file__).with_name('guard-web-probe.py')
    try:
        port = '18443' if pathlib.Path('/etc/nginx/conf.d/dkbox-local-cover.conf').exists() else '1443'
        result = subprocess.run([sys.executable, str(script), '--host', host, '--port', port,
                                 '--banned-ip', addresses[0], '--control-ip', control],
                                capture_output=True, text=True, check=False, timeout=15)
        if not result.stdout.strip():
            raise ValueError('Нет ответа от локальной проверки сайта')
        value = json.loads(result.stdout)
        if not isinstance(value, dict) or not isinstance(value.get('verified'), bool):
            raise ValueError('Некорректный ответ проверочной команды')
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return {'verified': False, 'reason': 'Проверка не завершена: ' + str(error),
                'checked_at': iso(), 'method': 'local-proxy-protocol'}
    verified = (result.returncode == 0 and value.get('verified') is True and
                value.get('banned_ip') == addresses[0] and
                value.get('control_ip') == control and
                value.get('banned_http_status') == 403 and
                isinstance(value.get('control_http_status'), int) and
                value['control_http_status'] != 403)
    return {**value, 'verified': verified,
            'checked_at': iso(), 'method': 'local-proxy-protocol',
            'reason': ('Веб-бан проверен локальным запросом' if verified
                       else 'Запросы не подтвердили действие веб-бана')}


def ssh_nft_match(ruleset: dict, addresses: list[str], ports: list[int], table: str) -> bool:
    """Require each banned IP in a set referenced by an input-chain SSH reject."""
    rows = ruleset.get('nftables') or []
    sets = {}
    chains = set()
    for row in rows:
        item = row.get('set') or {}
        if item.get('table') == table and item.get('family') == 'inet':
            values = set()
            for element in item.get('elem') or []:
                if isinstance(element, str):
                    try:
                        values.add(str(ipaddress.ip_address(element)))
                    except ValueError:
                        pass
            sets[item.get('name')] = values
        chain = row.get('chain') or {}
        if chain.get('table') == table and chain.get('family') == 'inet' and chain.get('hook') == 'input':
            chains.add(chain.get('name'))
    covered = set()
    for row in rows:
        rule = row.get('rule') or {}
        if rule.get('table') != table or rule.get('chain') not in chains:
            continue
        expressions = rule.get('expr') or []
        if not any('reject' in item or 'drop' in item for item in expressions):
            continue
        match_ports, match_sets = set(), []
        for item in expressions:
            match = item.get('match') or {}
            left = (match.get('left') or {}).get('payload') or {}
            right = match.get('right')
            if left == {'protocol': 'tcp', 'field': 'dport'}:
                values = right.get('set', []) if isinstance(right, dict) else right
                values = values if isinstance(values, list) else [values]
                match_ports.update(value for value in values if type(value) is int)
            if left.get('field') == 'saddr' and left.get('protocol') in {'ip', 'ip6'} and isinstance(right, str) and right.startswith('@'):
                match_sets.append((left['protocol'], right[1:]))
        if not set(ports).issubset(match_ports):
            continue
        for family, name in match_sets:
            covered.update(address for address in sets.get(name, set())
                           if ipaddress.ip_address(address).version == (4 if family == 'ip' else 6))
    return bool(addresses) and set(addresses).issubset(covered)


def ssh_runtime_probe(policy: dict, external: dict | None = None) -> dict:
    """Inspect the live nftables SSH ban; do not claim an external network test."""
    external = external if external is not None else fail2ban_report()
    configured = protection_configuration(external, 'sshd', 'ssh')
    result = {'checked_at': iso(), 'method': 'nftables-readonly', 'network_tested': False}
    if configured['state'] != 'configured':
        return {**result, 'state': 'unknown', 'reason': configured['reason']}
    jail = next(item for item in external['jails'] if item['jail'] == 'sshd')
    addresses = jail.get('banned_addresses') or []
    if not addresses:
        return {**result, 'state': 'configured',
                'reason': 'Нет действующего SSH-бана для проверки правила в ядре'}
    executable = shutil.which('nft')
    if not executable:
        return {**result, 'state': 'unknown', 'reason': 'nftables недоступен'}
    try:
        actions = fail2ban_action_names('sshd')
        actions = without_restore_adapter('sshd', actions)
        if len(actions) != 1:
            raise ValueError('Нельзя однозначно определить SSH-исполнитель Fail2Ban')
        start = f2b_command('get', 'sshd', 'action', actions[0], 'actionstart')
        match = re.search(r'nft add table inet ([\w-]+)', start)
        if not match:
            raise ValueError('Таблица SSH-бана nftables не определена')
        configured_ports = f2b_command('get', 'sshd', 'action', actions[0], 'port').strip()
        if configured_ports == 'ssh' and socket.getservbyname('ssh', 'tcp') == 22:
            configured_ports = '22'
        ports = ssh_ports(policy)
        if configured_ports != ','.join(map(str, ports)):
            raise ValueError('Порты SSH в Fail2Ban и политике Guard различаются')
        table = match.group(1)
        command = subprocess.run([executable, '-j', 'list', 'table', 'inet', table],
                                 capture_output=True, text=True, check=False, timeout=10)
        if command.returncode:
            raise RuntimeError((command.stderr or command.stdout or 'Не удалось прочитать nftables')[:500])
        ruleset = json.loads(command.stdout)
        if not ssh_nft_match(ruleset, addresses, ports, table):
            raise RuntimeError('Баны Fail2Ban отсутствуют в действующем правиле SSH nftables')
    except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        return {**result, 'state': 'unknown', 'reason': str(error)}
    return {**result, 'state': 'kernel-rule', 'table': table, 'ban_count': len(addresses),
            'families': sorted({ipaddress.ip_address(ip).version for ip in addresses}),
            'reason': 'SSH-баны есть в действующем правиле nftables; соединение извне не проверено'}


def observation_freshness(state_root: pathlib.Path, filename: str, field: str,
                          max_age_seconds: int) -> dict:
    path = state_root / filename
    if not path.is_file():
        return {'state': 'unknown', 'reason': 'Данные ещё не получены'}
    try:
        checked_at = load_object(path)[field]
        age = (utc_now() - parse_timestamp(checked_at)).total_seconds()
    except (OSError, ValueError, KeyError, TypeError) as error:
        return {'state': 'unknown', 'reason': 'Не удалось прочитать время проверки: ' + str(error)}
    if age < -60:
        return {'state': 'unknown', 'checked_at': checked_at,
                'reason': 'Время проверки находится в будущем'}
    return {'state': 'fresh' if age <= max_age_seconds else 'stale',
            'checked_at': checked_at, 'age_seconds': max(0, int(age))}


def local_firewall_status(state_root: pathlib.Path, audit_freshness: dict) -> dict:
    if audit_freshness.get('state') != 'fresh':
        return {'state': 'unknown', 'reason': 'Нет свежей проверки firewall'}
    try:
        checks = load_object(state_root / 'status.json').get('firewall') or {}
    except (OSError, ValueError) as error:
        return {'state': 'unknown', 'reason': str(error)}
    required = ('nft', 'ufw')
    missing = [name for name in required if not isinstance(checks.get(name), dict)
               or not checks[name].get('available')]
    if missing:
        return {'state': 'unknown', 'reason': 'Не удалось проверить ' + ', '.join(missing)}
    if not all(checks[name].get('ok') is True for name in required):
        return {'state': 'attention', 'reason': 'Локальная проверка firewall обнаружила проблему'}
    return {'state': 'local-ok', 'reason': 'Локальная проверка успешна; доступность извне не проверена'}


def web_probe_host(config: pathlib.Path, native: pathlib.Path) -> str:
    source = config if config.is_file() else native
    try:
        text = source.read_text(encoding='utf-8')
    except (OSError, UnicodeError):
        return ''
    for names in re.findall(r'^\s*server_name\s+([^;#]+);', text, re.M):
        for name in names.split():
            if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,251}[A-Za-z0-9]', name):
                return name
    return ''


def automatic_runtime_checks(policy: dict, state_root: pathlib.Path) -> dict:
    """Read-only probes run by the existing five-minute audit timer."""
    external = fail2ban_report()
    host = web_probe_host(pathlib.Path('/etc/nginx/conf.d/20-dkbox-services.conf'),
                          pathlib.Path('/etc/nginx/conf.d/dkbox-local-cover.conf'))
    if not host:
        try:
            host = str(load_object(state_root / 'web-runtime-check.json').get('host', ''))
        except (OSError, ValueError):
            pass
    results = {}
    for name, probe in [('ssh', lambda: ssh_runtime_probe(policy, external)),
                        ('web', lambda: web_runtime_probe(host, external))]:
        try:
            result = probe()
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            result = {'checked_at': iso(), 'state': 'unknown', 'verified': False,
                      'reason': str(error)[:500]}
        result['automatic'] = True
        result['interval_seconds'] = 300
        atomic_json(state_root / (name + '-runtime-check.json'), result)
        results[name] = result
    return results


def last_runtime_check(state_root: pathlib.Path, filename: str) -> dict:
    path = state_root / filename
    if not path.is_file():
        return {'state': 'not-run'}
    try:
        value = load_object(path)
        age = (utc_now() - parse_timestamp(value['checked_at'])).total_seconds()
        if age < -60:
            raise ValueError('Время проверки находится в будущем')
        return {'state': 'recent' if age <= 900 else 'historical',
                'checked_at': value['checked_at'], 'age_seconds': max(0, int(age)),
                'result': value}
    except (OSError, ValueError, KeyError, TypeError) as error:
        return {'state': 'unknown', 'reason': str(error)}


def validate_external_reachability(value: dict, local_addresses: set[str],
                                   *, max_age_seconds: int = 300) -> dict:
    """Accept a bounded observation made from another address, without overstating it."""
    if not isinstance(value, dict) or value.get('schema_version') != 1:
        raise ValueError('Неверный формат внешней проверки')
    target = str(ipaddress.ip_address(value.get('target', '')))
    observer_ip = str(ipaddress.ip_address(value.get('observer_ip', '')))
    if target not in local_addresses or observer_ip in local_addresses:
        raise ValueError('Проверка должна относиться к этой ноде и другому серверу')
    checked_at = str(value.get('checked_at', ''))
    age = (utc_now() - parse_timestamp(checked_at)).total_seconds()
    if age < -60 or age > max_age_seconds:
        raise ValueError('Внешняя проверка устарела или имеет неверное время')
    observer = str(value.get('observer', '')).strip()
    if not observer or len(observer) > 64:
        raise ValueError('Не указано имя проверяющего сервера')
    checks = value.get('checks')
    if not isinstance(checks, list) or not 1 <= len(checks) <= 20:
        raise ValueError('Неверный список проверенных портов')
    normalized, seen = [], set()
    for row in checks:
        if not isinstance(row, dict):
            raise ValueError('Неверный результат проверки порта')
        port = int(row.get('port', 0))
        state = row.get('state')
        tls = row.get('tls', 'not-tested')
        if (port in seen or not 1 <= port <= 65535 or row.get('protocol') != 'tcp'
                or state not in {'reachable', 'refused', 'timeout', 'error'}
                or tls not in {'not-tested', 'verified', 'failed'}
                or (tls != 'not-tested' and state != 'reachable')):
            raise ValueError('Недопустимый результат проверки порта')
        seen.add(port)
        normalized.append({'port': port, 'protocol': 'tcp', 'state': state,
                           'tls': tls, 'latency_ms': row.get('latency_ms'),
                           'tls_host': str(row.get('tls_host', ''))[:253],
                           'detail': str(row.get('detail', ''))[:160]})
    return {'schema_version': 1, 'checked_at': checked_at,
            'observer': observer, 'observer_ip': observer_ip, 'target': target,
            'checks': sorted(normalized, key=lambda row: row['port'])}


def import_external_reachability(state_root: pathlib.Path, source: pathlib.Path) -> dict:
    report = validate_external_reachability(load_object(source), local_node_addresses())
    destination = state_root / 'external-reachability.json'
    if destination.is_file():
        try:
            old = load_object(destination)
            if parse_timestamp(old['checked_at']) > parse_timestamp(report['checked_at']):
                raise ValueError('Уже сохранена более свежая внешняя проверка')
        except (OSError, KeyError, TypeError):
            pass
    atomic_json(destination, report)
    return {'saved': True, **report}


def external_reachability_status(state_root: pathlib.Path) -> dict:
    destination = state_root / 'external-reachability.json'
    if not destination.is_file():
        return {'state': 'not-run'}
    try:
        report = validate_external_reachability(load_object(destination),
                                                local_node_addresses(), max_age_seconds=86400)
        age = max(0, int((utc_now() - parse_timestamp(report['checked_at'])).total_seconds()))
        return {'state': 'recent' if age <= 900 else 'historical',
                'age_seconds': age, **report}
    except (OSError, ValueError, KeyError, TypeError) as error:
        return {'state': 'unknown', 'reason': str(error)}


def period_activity(policy: dict, state_root: pathlib.Path, hours: int) -> dict:
    """Count the entire retained journal, independent of UI pagination."""
    now = utc_now()
    cutoff = now - timedelta(hours=hours)
    addresses = {'ssh': set(), 'web': set()}
    totals = {'ssh': 0, 'web': 0}
    first = last = None
    invalid = 0
    path = state_root / 'events.jsonl'
    protected = networks([*policy['trusted']['allow_cidrs'], *policy['trusted']['management_cidrs'],
                          *policy['inline_lists']['allow_cidrs']])
    if path.is_file():
        with path.open(encoding='utf-8', errors='replace') as stream:
            for line in stream:
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    stamp = parse_timestamp(event['timestamp'])
                    address = ipaddress.ip_address(event['remote_ip'])
                except (ValueError, KeyError, TypeError):
                    invalid += 1
                    continue
                if stamp > now:
                    continue
                first = min(first, stamp) if first else stamp
                last = max(last, stamp) if last else stamp
                if stamp < cutoff or contains(address, protected):
                    continue
                kind = ('ssh' if event.get('kind') == 'auth' and event.get('outcome') == 'failed'
                        else 'web' if web_probe_category(event) else None)
                if kind:
                    addresses[kind].add(str(address))
                    totals[kind] += 1
    return {'counts': {k: len(v) for k, v in addresses.items()}, 'events': totals,
            'journal_present': path.is_file(), 'invalid_records': invalid,
            'first_record_at': iso(first) if first else None,
            'last_record_at': iso(last) if last else None,
            'scope': 'retained-journal', 'collection_continuity_verified': False}


def statistics_module():
    name = '_dkbox_persistent_statistics'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, pathlib.Path(__file__).with_name('guard-statistics.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


def dashboard_signature(state_root):
    paths = [DEFAULT_POLICY, *[state_root / name for name in
        ('rule-settings.json', 'rule-state.json', 'temporary-bans.json', 'decision-history.jsonl')]]
    return [(str(p), p.stat().st_mtime_ns if p.exists() else None) for p in paths]


def refresh_dashboard(policy, state_root):
    base = security_summary(policy, state_root, 24)
    reports = {}
    for hours in (1,24,168,720):
        report = dict(base)
        activity = statistics_module().report(types.SimpleNamespace(**globals()), policy, state_root, hours)
        report.update(hours=hours, activity=activity, counts=activity['counts'],
                      new_bans=activity['new_bans'], history_complete=activity['history_complete'])
        reports[str(hours)] = report
    atomic_json(state_root / 'dashboard.json', {'signature': dashboard_signature(state_root), 'reports': reports,
                'policy_digest': hashlib.sha256(json.dumps(policy,sort_keys=True).encode()).hexdigest()})


def cached_security_summary(policy, state_root, hours):
    path = state_root / 'dashboard.json'
    if not path.is_file():
        return security_summary(policy,state_root,hours)
    try:
        saved = load_object(path)
        if saved.get('policy_digest') != hashlib.sha256(json.dumps(policy,sort_keys=True).encode()).hexdigest():
            return security_summary(policy,state_root,hours)
        report = saved['reports'][str(hours)]
        age = (utc_now()-parse_timestamp(report['generated_at'])).total_seconds()
        report['cache_age_seconds'] = max(0,int(age))
        report['refresh_pending'] = saved.get('signature') != json.loads(json.dumps(dashboard_signature(state_root)))
        report['cache_stale'] = age < 0 or age > 180
        if report['cache_stale']:
            report['collector'] = {'state':'stale'}
        for key in ('ssh_runtime','web_runtime'):
            check = report.get(key) or {}
            if check.get('checked_at') and (utc_now()-parse_timestamp(check['checked_at'])).total_seconds()>900:
                check['state']='historical'
        return report
    except (OSError,ValueError,KeyError,TypeError):
        return security_summary(policy,state_root,hours)


def effective_rule_settings(state_root, external):
    config = rule_settings(state_root)
    rules = json.loads(json.dumps(config['rules']))
    if config.get('ssh_owner') == 'fail2ban':
        actual = ssh_protection_status(external)
        for r in rules:
            if r['id'] in {'ssh-login-failure', 'ssh-usernames'}:
                r['executor'] = 'fail2ban'
                r['mode'] = 'block' if actual['state'] == 'on' else 'off' if actual['state'] == 'off' else 'unknown'
                if actual['state'] == 'on':
                    r.update(events=actual['maxretry'],window_seconds=actual['findtime'],seconds=actual['bantime'],ban_steps=actual.get('ban_steps'))
    web = web_protection_status(external)
    rules.append({'id': 'web-scanner-fast', 'scope': 'web', 'executor': 'fail2ban',
        'mode': 'block' if web['state'] == 'on' else 'off' if web['state'] == 'off' else 'unknown',
        'events': web.get('maxretry'), 'window_seconds': web.get('findtime'),
        'seconds': web.get('bantime'), 'repeat_seconds': [604800,2592000] if web.get('incremental') else []})
    for rule in rules:
        if rule['scope'] == 'web':
            if config.get('web_executor') == 'owned-nginx-v1' and rule.get('executor') != 'fail2ban':
                rule['ban_steps'] = [rule['seconds'], *rule.get('repeat_seconds', [])]
                rule['duration_source'] = 'managed-web-rule'
            else:
                rule['ban_steps'] = web.get('ban_steps')
                rule['seconds'] = web.get('bantime')
    return rules


def security_summary(policy: dict, state_root: pathlib.Path, hours: int = 24) -> dict:
    """Cheap dashboard. A jail alone never proves that its ban is enforced."""
    hours = positive_int(hours, 'Период', maximum=720)
    decisions = decisions_report(policy, state_root, limit=1000)
    blocks = unified_blocks(decisions)
    persistent = (state_root / 'statistics.sqlite3').is_file()
    activity = (statistics_module().report(types.SimpleNamespace(**globals()),policy,state_root,hours)
                if persistent else period_activity(policy, state_root, hours))
    external = decisions['external_enforcement']
    history = ({'events': [], 'complete': activity['history_complete']} if persistent else fail2ban_history(hours))
    ban_events = [r for r in history['events'] if r['decision'] == 'ban']
    local_history_complete = True
    local_bans = 0
    history_path = state_root / 'decision-history.jsonl'
    now = utc_now()
    if history_path.is_file() and not persistent:
        with history_path.open(encoding='utf-8', errors='replace') as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                    stamp = parse_timestamp(row['timestamp'])
                    if (now - timedelta(hours=hours) <= stamp <= now
                            and row.get('decision') in {'temporary-ban', 'permanent-ban'}
                            and row.get('enforcement') == 'applied'):
                        local_bans += 1
                except (ValueError, KeyError, TypeError):
                    if line.strip():
                        local_history_complete = False
    audit_freshness = observation_freshness(state_root, 'status.json', 'checked_at', 900)
    effective_rules = effective_rule_settings(state_root, external)
    return {'generated_at': iso(), 'hours': hours, 'blocks': blocks,
            'statistics_error': ((load_object(state_root / 'collector-status.json').get('statistics') or {}).get('error')
                                 if (state_root / 'collector-status.json').is_file() else None),
            'collector': observation_freshness(state_root, 'collector-status.json', 'collected_at', 180),
            'audit': audit_freshness,
            'firewall': local_firewall_status(state_root, audit_freshness),
            'ssh_runtime': last_runtime_check(state_root, 'ssh-runtime-check.json'),
            'web_runtime': last_runtime_check(state_root, 'web-runtime-check.json'),
            'external_reachability': external_reachability_status(state_root),
            'counts': activity['counts'], 'activity': activity, 'new_bans': activity.get('new_bans',len(ban_events) + local_bans),
            'history_complete': history['complete'] and local_history_complete,
            'truncated': False,
            'configured_rules': [{k: r.get(k) for k in ('id', 'name', 'template', 'scope', 'mode', 'events', 'window_seconds', 'seconds', 'repeat_seconds', 'executor', 'retired', 'ban_steps', 'duration_source') if k != 'ban_steps' or k in r}
                                 for r in effective_rules],
            'rule_modes': {mode: sum(r['mode'] == mode for r in effective_rules if r.get('executor') != 'fail2ban' and not r.get('retired'))
                           for mode in ('block', 'observe', 'off')},
            'global_mode': policy['mode'],
            'ssh': protection_configuration(external, 'sshd', 'ssh'),
            'web': protection_configuration(external, WEB_JAIL, 'web-only')}


def management_exceptions_status(policy: dict) -> dict:
    management = [ipaddress.ip_network(value, strict=False)
                  for value in policy['trusted']['management_cidrs']]
    if not management:
        return {'ok': False, 'missing': ['management_cidrs не указаны']}
    missing = []
    for jail in ('sshd', WEB_JAIL):
        try:
            response = f2b_command('get', jail, 'ignoreip')
        except RuntimeError:
            missing.append(jail + ': список исключений недоступен')
            continue
        ignored = []
        for value in re.findall(r'[0-9a-fA-F:.]+(?:/\d+)?', response):
            try:
                ignored.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                pass
        for address in management:
            if not any(address.version == item.version and address.subnet_of(item)
                       for item in ignored):
                missing.append(f'{jail}: {address}')
    return {'ok': not missing, 'missing': missing}


def standard_readiness(policy: dict, state_root: pathlib.Path) -> dict:
    """Report measured prerequisites; never activate protection by inference."""
    report = security_summary(policy, state_root)
    executor = enforcement_status(policy, state_root)
    management = management_exceptions_status(policy)
    external = report.get('external_reachability') or {}
    ports = {row.get('port'): row for row in external.get('checks', []) if isinstance(row, dict)}
    checks = [
        {'id': 'collector', 'ok': report['collector'].get('state') == 'fresh',
         'description': 'сбор событий за последние 3 минуты'},
        {'id': 'audit', 'ok': report['audit'].get('state') == 'fresh',
         'description': 'проверка конфигурации за последние 15 минут'},
        {'id': 'ssh', 'ok': report['ssh'].get('state') == 'configured' and report['ssh'].get('scope') == 'ssh',
         'description': 'SSH-бан ограничен портом SSH'},
        {'id': 'web', 'ok': report['web'].get('state') == 'configured' and report['web'].get('scope') == 'web-only',
         'description': 'веб-бан не затрагивает VPN-транспорты'},
        {'id': 'external', 'ok': external.get('state') == 'recent' and
         ports.get(22, {}).get('state') == 'reachable' and
         ports.get(443, {}).get('state') == 'reachable' and
         ports.get(443, {}).get('tls') == 'verified',
         'description': 'SSH, HTTPS и TLS проверены с другой ноды'},
        {'id': 'management', 'ok': management['ok'],
         'description': 'адреса управления исключены из SSH и веб-банов',
         'details': management['missing']},
        {'id': 'executor', 'ok': executor.get('active') is True and executor.get('persistent') is True,
         'description': 'исполнитель Guard работает и сохранён после перезагрузки'},
    ]
    return {'schema_version': 1, 'checked_at': iso(),
            'preflight_passed': all(item['ok'] for item in checks),
            'already_enforcing': policy['mode'] == 'enforce',
            'checks': checks,
            'limitation': 'Это предварительные условия. Они не заменяют внешний тест действия бана и VLESS.'}


def ssh_protection_status(external: dict | None = None) -> dict:
    external = external if external is not None else fail2ban_report()
    if external.get("error"):
        return {"state": "unknown", "error": external["error"]}
    jail = next((j for j in external["jails"] if j["jail"] == "sshd"), None)
    if not jail:
        return {"state": "off" if external["available"] else "unavailable", "active_bans": 0}
    try:
        settings = {key: int(f2b_command("get", "sshd", key)) for key in ("maxretry", "findtime", "bantime")}
        incremental = f2b_command("get", "sshd", "bantime.increment").lower() == "true"
    except (RuntimeError, ValueError) as error:
        return {"state": "unknown", "error": str(error), "active_bans": jail["currently_banned"]}
    return {"state": "on", **settings, "incremental": incremental,
            "ban_steps": fail2ban_ban_steps("sshd", settings["bantime"], incremental),
            "active_bans": jail["currently_banned"], "executor": "fail2ban"}


def ssh_config_content(policy: dict, *, attempts: int, window: int,
                       duration: int, incremental: bool) -> str:
    attempts = positive_int(attempts, 'Ошибки входа', maximum=1000)
    window = positive_int(window, 'Интервал', maximum=86400)
    duration = positive_int(duration, 'Срок', maximum=2592000)
    ports = ssh_ports(policy)
    ignore = [*policy['trusted']['management_cidrs'], *policy['trusted']['allow_cidrs'],
              *policy['inline_lists']['allow_cidrs'], *local_node_addresses()]
    current = fail2ban_report()
    if current.get('error') or not current.get('available'):
        raise RuntimeError(current.get('error') or 'Fail2Ban недоступен')
    if any(j['jail'] == 'sshd' for j in current['jails']):
        for value in re.findall(r'[0-9a-fA-F:.]+(?:/\d+)?', f2b_command('get', 'sshd', 'ignoreip')):
            try:
                ignore.append(str(ipaddress.ip_network(value, strict=False)))
            except ValueError:
                pass
    ignore = sorted({str(ipaddress.ip_network(v, strict=False)) for v in ignore})
    return '\n'.join(['# Managed from DKBOX Guard', '[sshd]', 'enabled = true',
        'backend = systemd', 'port = ' + ','.join(map(str, ports)),
        f'maxretry = {attempts}', f'findtime = {window}', f'bantime = {duration}',
        f"bantime.increment = {'true' if incremental else 'false'}",
        'bantime.multipliers = 1 7 30', 'bantime.maxtime = 30d',
        'ignoreip = ' + ' '.join(ignore), ''])


def ssh_protection_plan(policy: dict, state_root: pathlib.Path, *, attempts: int = 5,
                        window: int = 900, duration: int = 3600,
                        incremental: bool = True,
                        config_path: pathlib.Path = SSH_CONFIG) -> dict:
    content = ssh_config_content(policy, attempts=attempts, window=window,
                                 duration=duration, incremental=incremental)
    saved = config_path.read_bytes() if config_path.is_file() else b''
    try:
        before = saved.decode('utf-8')
    except UnicodeDecodeError as error:
        raise RuntimeError('Текущую SSH-конфигурацию нельзя безопасно сравнить') from error
    status = ssh_protection_status()
    scope = fail2ban_scope('sshd')
    try:
        actions = without_restore_adapter('sshd', fail2ban_action_names('sshd'))
    except RuntimeError:
        actions = []
    difference = list(difflib.unified_diff(before.splitlines(), content.splitlines(),
                                            fromfile='сейчас', tofile='после', lineterm=''))
    removes_executor = any(re.match(r'^-\s*(?:action|banaction)\s*=', line)
                           for line in difference)
    owner = rule_settings(state_root).get('ssh_owner')
    identity = hashlib.sha256(saved + b'\0' + content.encode('utf-8')).hexdigest()[:24]
    return {'plan_id': identity, 'jail': 'sshd', 'scope': scope,
            'can_apply_safely': status.get('state') == 'on' and scope == 'ssh'
                                and actions == ['nftables'] and owner == 'fail2ban'
                                and not removes_executor,
            'limitation': ('Пока безопасно менять параметры только уже включённого SSH-правила '
                           'с исполнителем nftables и владельцем Fail2Ban.'),
            'changes': difference, 'before': status,
            'after': {'enabled': True, 'attempts': attempts, 'window': window,
                      'duration': duration, 'incremental': incremental},
            'other_rules_preserved': True,
            'rollback': 'Независимый таймер восстановит прежний конфиг и SSH-баны при обрыве.'}


def apply_ssh_protection_plan(policy: dict, state_root: pathlib.Path, expected_plan_id: str,
                              *, attempts: int = 5, window: int = 900, duration: int = 3600,
                              incremental: bool = True,
                              config_path: pathlib.Path = SSH_CONFIG) -> dict:
    plan = ssh_protection_plan(policy, state_root, attempts=attempts, window=window,
                               duration=duration, incremental=incremental,
                               config_path=config_path)
    if plan['plan_id'] != expected_plan_id:
        raise RuntimeError('SSH-конфигурация изменилась. Откройте новый план.')
    if not plan['can_apply_safely']:
        raise RuntimeError(plan['limitation'])
    content = ssh_config_content(policy, attempts=attempts, window=window,
                                 duration=duration, incremental=incremental)
    saved = config_path.read_bytes() if config_path.is_file() else None
    if hashlib.sha256((saved or b'') + b'\0' + content.encode('utf-8')).hexdigest()[:24] != expected_plan_id:
        raise RuntimeError('SSH-исключения или конфигурация изменились. Откройте новый план.')
    backup = state_root / 'backups' / ('ssh-plan-' + uuid.uuid4().hex)
    backup.mkdir(parents=True, mode=0o700)
    if saved is not None:
        (backup / 'previous.local').write_bytes(saved)
    ticket = arm_config_rollback(state_root, 'sshd', config_path, content)
    try:
        atomic_text(config_path, content, 0o600)
        f2b_command('-t')
        f2b_command('reload', 'sshd')
        result = ssh_protection_status()
        if result.get('state') != 'on' or any(result.get(key) != value for key, value in (
                ('maxretry', attempts), ('findtime', window), ('bantime', duration),
                ('incremental', incremental))):
            raise RuntimeError('Fail2Ban не подтвердил новые SSH-параметры')
        if fail2ban_scope('sshd') != 'ssh':
            raise RuntimeError('Область SSH-бана изменилась после перезагрузки')
        verify_config_bans(ticket)
        runtime = ssh_runtime_probe(policy)
        # With zero active Fail2Ban bans there is no address to inspect in
        # nftables. The jail scope and action were verified above; a live
        # kernel ban is required only when one existed before this change.
        if runtime.get('state') not in ({'kernel-rule'} if plan['before'].get('active_bans') else
                                         {'configured', 'kernel-rule'}):
            raise RuntimeError('Действующее SSH-правило nftables не подтвердилось')
    except Exception:
        if saved is None:
            config_path.unlink(missing_ok=True)
        else:
            atomic_text(config_path, saved.decode('utf-8'), 0o600)
        f2b_command('reload', '--restart', 'sshd')
        verify_config_bans(ticket)
        raise
    commit_config_rollback(ticket)
    append_jsonl(state_root / 'decision-history.jsonl', [{
        'timestamp': iso(), 'decision': 'configure-ssh', 'origin': 'operator',
        'settings': result, 'plan_id': expected_plan_id}])
    return {**result, 'saved': True, 'backup': str(backup),
            'rollback': 'canceled-after-verification'}


def set_ssh_protection(policy: dict, state_root: pathlib.Path, *, enabled: bool = True,
                       attempts: int = 5, window: int = 900, duration: int = 3600,
                       incremental: bool = True, config_path: pathlib.Path = SSH_CONFIG) -> dict:
    attempts = positive_int(attempts, "Ошибки входа", maximum=1000)
    window = positive_int(window, "Интервал", maximum=86400)
    duration = positive_int(duration, "Срок", maximum=2592000)
    ports = ssh_ports(policy)
    f2b_command("ping")
    saved = config_path.read_bytes() if config_path.is_file() else None
    backup = state_root / "backups" / ("ssh-" + uuid.uuid4().hex)
    backup.mkdir(parents=True, mode=0o700)
    if saved is not None:
        (backup / "previous.local").write_bytes(saved)
    ignore = [*policy["trusted"]["management_cidrs"], *policy["trusted"]["allow_cidrs"],
              *policy["inline_lists"]["allow_cidrs"], *local_node_addresses()]
    # Keep administrator's existing exclusions as well.
    current = fail2ban_report()
    if any(j["jail"] == "sshd" for j in current.get("jails", [])):
        for value in re.findall(r"[0-9a-fA-F:.]+(?:/\d+)?", f2b_command("get", "sshd", "ignoreip")):
            try:
                ignore.append(str(ipaddress.ip_network(value, strict=False)))
            except ValueError:
                pass
    ignore = sorted({str(ipaddress.ip_network(v, strict=False)) for v in ignore})
    content = "\n".join(["# Managed from DKBOX Guard", "[sshd]",
              f"enabled = {'true' if enabled else 'false'}", "backend = systemd",
              "port = " + ",".join(map(str, ports)), f"maxretry = {attempts}",
              f"findtime = {window}", f"bantime = {duration}",
              f"bantime.increment = {'true' if incremental else 'false'}",
              "bantime.multipliers = 1 7 30", "bantime.maxtime = 30d",
              "ignoreip = " + " ".join(ignore), ""])
    try:
        atomic_text(config_path, content, 0o600)
        f2b_command("-t")
        f2b_command("reload", "sshd")
        result = ssh_protection_status()
        if result["state"] != ("on" if enabled else "off"):
            raise RuntimeError("Fail2Ban не подтвердил выбранный режим")
        if enabled and any(result[k] != v for k, v in (("maxretry", attempts), ("findtime", window), ("bantime", duration))):
            raise RuntimeError("Fail2Ban не подтвердил параметры")
    except Exception:
        if saved is None:
            config_path.unlink(missing_ok=True)
        else:
            atomic_text(config_path, saved.decode("utf-8"), 0o600)
        f2b_command("reload", "sshd")
        raise
    config = rule_settings(state_root)
    config["ssh_owner"] = "fail2ban"
    atomic_json(state_root / "rule-settings.json", config)
    if not enabled:
        for address in {b["remote_ip"] for b in load_rule_bans(state_root)}:
            release_rule_ban(policy, state_root, address)
    return {**result, "saved": True, "backup": str(backup)}


def decisions_report(policy: dict, state_root: pathlib.Path, *, limit: int = 100) -> dict:
    """Return operator intent separately from future firewall enforcement."""
    policy = validate_policy(policy)
    limit = positive_int(limit, "limit", maximum=1000)
    active = []
    for value in policy["trusted"]["allow_cidrs"]:
        active.append({"target": value, "decision": "trusted", "enforcement": "policy"})
    status = enforcement_status(policy, state_root)
    for value in policy["inline_lists"]["deny_cidrs"]:
        active.append({
            "target": value, "decision": "permanent-ban",
            "enforcement": "applied" if status["active"] else "not-applied",
        })
    for item in [*load_temporary_bans(state_root), *load_rule_bans(state_root)]:
        active.append({
            "target": item["cidr"], "decision": "temporary-ban",
            "enforcement": "applied" if status["active"] else "not-applied",
            "expires_at": item["expires_at"], "origin": item.get("origin", "automatic"),
            "reason": item.get("reason"),
            "scope": item.get("scope", "all-inbound"), "ports": item.get("ports", []),
        })
    history = []
    target = state_root / "decision-history.jsonl"
    if target.is_file():
        with target.open("r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, dict):
                    history.append(value)
    fail2ban = fail2ban_report()
    if rule_settings(state_root).get('web_executor') == 'owned-nginx-v1' or (state_root/'web-owned-state.json').is_file():
        owned = owned_web_module().active_report(types.SimpleNamespace(**globals()), state_root)
        active.extend(owned['active'])
        history.extend(owned.get('history', []))
        history.sort(key=lambda item: item.get('timestamp', ''))
        if owned.get('error'):
            fail2ban['error'] = '; '.join(filter(None, [fail2ban.get('error'), owned['error']]))
    return {
        "schema_version": 1, "generated_at": iso(), "active": active,
        "history": list(reversed(history[-limit:])),
        "enforcement": "active" if status["active"] else (
            "installed-inactive" if status["installed"] else "not-installed"
        ),
        "enforcement_status": status,
        "external_enforcement": fail2ban,
    }


def simple_overview(policy: dict, state_root: pathlib.Path) -> dict:
    decisions = decisions_report(policy, state_root, limit=20)
    blocks = unified_blocks(decisions)
    incidents = incident_report(state_root, hours=24, limit=1000, policy=policy)
    status = status_summary(state_root, hours=24, policy=policy)
    return {"generated_at": iso(), "blocks": blocks, "ssh": ssh_protection_status(),
            "incidents": incidents, "lists": status.get("lists") or {},
            "sources": source_status(policy, state_root),
            "guard_firewall": decisions["enforcement_status"],
            "web_mode": "observe", "history": decisions["history"]}


def user_exceptions_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guard_user_exceptions', pathlib.Path(__file__).with_name('guard-user-exceptions.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def exception_plan(policy_path: pathlib.Path, address: str, enabled: bool) -> dict:
    """Read-only candidate for the new exception workflow; never releases bans."""
    address = str(ipaddress.ip_address(address))
    original = policy_path.read_bytes()
    raw = json.loads(original)
    current = validate_policy(raw)
    cidr = f'{address}/{ipaddress.ip_address(address).max_prefixlen}'
    protected = address_status(current, address)['management']
    candidate = json.loads(json.dumps(raw))
    values = candidate.setdefault('trusted', {}).setdefault('allow_cidrs', [])
    values[:] = [v for v in values if str(v) != cidr]
    if enabled:
        values.append(cidr)
    updated = validate_policy(candidate)
    covering = [v for v in [*updated['trusted']['allow_cidrs'],
                            *updated['trusted']['management_cidrs'],
                            *updated['inline_lists']['allow_cidrs']]
                if ipaddress.ip_address(address) in ipaddress.ip_network(v, strict=False)]
    external = fail2ban_report()
    bans = [row['jail'] for row in external.get('jails', [])
            if address in row.get('banned_addresses', [])]
    before = json.dumps(raw, ensure_ascii=False, indent=2, sort_keys=True)
    after = json.dumps(candidate, ensure_ascii=False, indent=2, sort_keys=True)
    result = {'operation': 'exception-preview', 'read_only': True, 'address': address,
            'target': cidr, 'enabled': enabled, 'protected_management': protected,
            'policy_changed': before != after,
            'policy_diff': list(difflib.unified_diff(before.splitlines(), after.splitlines(),
                fromfile='сейчас', tofile='после', lineterm='')),
            'remaining_trust_sources': sorted(set(covering)),
            'existing_fail2ban_bans': bans,
            'ban_state_complete': external.get('available') is True and not external.get('error'),
            'existing_bans_released': False,
            'manual_blocks_preserved': True,
            'can_apply_safely': False,
            'limitation': ('Служебное исключение ноды нельзя удалить здесь' if protected and not enabled
                else 'Применение доступно только для штатной установки с проверенными SSH- и веб-исполнителями.'),
            'notes': ['Добавление доверия и снятие действующего бана — отдельные действия.',
                      'Исключение применяется в Guard, SSH и веб; действующие баны снимаются отдельно.']}
    if policy_path == DEFAULT_POLICY and not protected:
        try:
            transaction = user_exceptions_module().build(address, enabled)
            result.update(plan_id=transaction['plan_id'], can_apply_safely=True, limitation='',
                          rollback_seconds=120, ignored_before=transaction['ignored_before'],
                          ignored_after=transaction['ignored_after'])
            old_config = base64.b64decode(transaction['before']['config'] or '').decode()
            new_config = base64.b64decode(transaction['after']['config']).decode()
            result['config_diff'] = list(difflib.unified_diff(old_config.splitlines(), new_config.splitlines(),
                fromfile='SSH/веб сейчас', tofile='SSH/веб после', lineterm=''))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            result['limitation'] = str(error)
    return result


def set_exception(policy_path: pathlib.Path, state_root: pathlib.Path, address: str, enabled: bool,
                  expected_plan_id: str | None = None) -> dict:
    if policy_path != DEFAULT_POLICY or state_root != DEFAULT_STATE:
        raise ValueError('Применение исключений доступно только для штатной установки')
    if not expected_plan_id:
        raise ValueError('Сначала откройте план исключения и передайте его plan_id')
    return user_exceptions_module().apply(address, enabled, expected_plan_id)


def statistics_report(policy: dict, state_root: pathlib.Path) -> dict:
    policy = validate_policy(policy)
    try:
        metrics = load_object(state_root / "metrics.json")
    except (OSError, ValueError, json.JSONDecodeError):
        metrics = {"schema_version": 1, "days": {}}
    incidents = incident_report(state_root, hours=24, limit=1000, policy=policy)
    events = events_report(state_root, hours=24, limit=1, policy=policy)
    enforcement = enforcement_status(policy, state_root)
    fail2ban = fail2ban_report()
    return {
        "schema_version": 1, "generated_at": iso(),
        "tracking_since": metrics.get("started_at"),
        "periods": {
            "today": _sum_metric_days(metrics, 1),
            "days_7": _sum_metric_days(metrics, 7),
            "days_30": _sum_metric_days(metrics, 30),
        },
        "incidents": {
            key: incidents[key] for key in (
                "total", "active", "resolved", "danger", "warning", "unique_sources", "groups"
            )
        },
        "events": {
            "activity": int((events.get("classification_counts") or {}).get("activity", 0)),
            "reputation": int((events.get("classification_counts") or {}).get("reputation", 0)),
            "reputation_only": int((events.get("classification_counts") or {}).get("reputation_only", 0)),
        },
        "protection": {
            "automatic_enabled": automatic_bans_enabled(policy),
            "temporary_blocks": enforcement["temporary_blocks"],
            "manual_blocks": enforcement["manual_blocks"],
            "fail2ban_active": len(fail2ban.get("active") or []),
            "fail2ban_total": sum(int(item.get("total_banned") or 0) for item in fail2ban.get("jails") or []),
        },
    }


def clear_temporary_bans(policy: dict, state_root: pathlib.Path) -> dict:
    policy = validate_policy(policy)
    active = load_temporary_bans(state_root)
    for address in {b["remote_ip"] for b in load_rule_bans(state_root)}:
        release_rule_ban(policy, state_root, address)
    atomic_json(state_root / "temporary-bans.json", {
        "schema_version": 1, "updated_at": iso(), "bans": [],
    })
    if active:
        append_jsonl(state_root / "decision-history.jsonl", [{
            "schema_version": 1, "decision_id": uuid.uuid4().hex[:20], "timestamp": iso(),
            "remote_ip": item["remote_ip"], "target": item["cidr"],
            "decision": "automatic-unban", "origin": "operator",
            "reason": "bulk-clear", "enforcement": "applied",
        } for item in active])
    if enforcement_installed(state_root):
        sync_enforcement(policy, state_root)
    return {"cleared": len(active), "enabled": automatic_bans_enabled(policy), "active": []}


def clear_manual_blocks(
    policy_path: pathlib.Path, state_root: pathlib.Path,
) -> dict:
    raw = load_object(policy_path)
    current = validate_policy(raw)
    blocked = list(current["inline_lists"]["deny_cidrs"])
    if not blocked:
        return {"cleared": 0, "active": []}
    candidate = json.loads(json.dumps(raw))
    candidate.setdefault("inline_lists", {})["deny_cidrs"] = []
    validate_policy(candidate)
    backup = state_root / "backups" / (
        "policy-clear-manual-" + utc_now().strftime("%Y%m%dT%H%M%S.%fZ") + ".json"
    )
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(policy_path, backup)
    try:
        atomic_json(policy_path, candidate)
        confirmed = validate_policy(load_object(policy_path))
        if enforcement_installed(state_root):
            sync_enforcement(confirmed, state_root)
    except Exception:
        shutil.copy2(backup, policy_path)
        if enforcement_installed(state_root):
            sync_enforcement(current, state_root)
        raise
    append_jsonl(state_root / "decision-history.jsonl", [{
        "schema_version": 1, "decision_id": uuid.uuid4().hex[:20], "timestamp": iso(),
        "remote_ip": str(ipaddress.ip_network(item).network_address), "target": item,
        "decision": "unban", "origin": "operator", "reason": "bulk-clear",
        "enforcement": "applied" if enforcement_installed(state_root) else "not-applied",
    } for item in blocked])
    return {"cleared": len(blocked), "active": [], "backup": str(backup)}


def main() -> int:
    parser = argparse.ArgumentParser(description="DKBOX Guard observation engine")
    parser.add_argument("--policy", type=pathlib.Path, default=DEFAULT_POLICY)
    parser.add_argument("--state-root", type=pathlib.Path, default=DEFAULT_STATE)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate-policy")
    audit_parser = sub.add_parser("audit")
    audit_parser.add_argument("--save", action="store_true")
    sub.add_parser("update-lists")
    sub.add_parser("modules")
    sub.add_parser("standard-readiness")
    profile_parser = sub.add_parser("set-profile")
    profile_parser.add_argument("--name", choices=sorted(PROFILES), required=True)
    module_parser = sub.add_parser("set-module")
    module_parser.add_argument("--id", choices=sorted(MODULE_CATALOG), required=True)
    module_parser.add_argument("--mode", choices=sorted(MODULE_MODES), required=True)
    sub.add_parser("sources")
    source_parser = sub.add_parser("set-source")
    source_parser.add_argument("--id", required=True)
    source_parser.add_argument("--enabled", choices=("yes", "no"), required=True)
    status_parser = sub.add_parser("status")
    status_parser.add_argument("--hours", type=int, default=24)
    events_parser = sub.add_parser("events")
    events_parser.add_argument("--hours", type=int, default=24)
    events_parser.add_argument("--limit", type=int, default=100)
    events_parser.add_argument("--module", choices=["all", *sorted(MODULE_CATALOG)], default="all")
    events_parser.add_argument("--class", "--classification", dest="classification", choices=("all", "activity", "reputation"), default="all")
    events_parser.add_argument("--address", default="")
    incidents_parser = sub.add_parser("incidents")
    incidents_parser.add_argument("--hours", type=int, default=24)
    incidents_parser.add_argument("--limit", type=int, default=100)
    incidents_parser.add_argument("--severity", choices=("all", "danger", "warning"), default="all")
    incidents_parser.add_argument("--address", default="")
    networks_parser = sub.add_parser("networks")
    networks_parser.add_argument("--hours", type=int, default=24)
    networks_parser.add_argument("--prefix-v4", type=int, default=24)
    networks_parser.add_argument("--prefix-v6", type=int, default=64)
    decisions_parser = sub.add_parser("decisions")
    decisions_parser.add_argument("--limit", type=int, default=100)
    retention_parser = sub.add_parser("retention")
    retention_parser.add_argument("--force", action="store_true")
    offenders_parser = sub.add_parser('offenders')
    offenders_parser.add_argument('--action', choices=('list', 'refresh', 'forget'), default='list')
    offenders_parser.add_argument('--ip', default='')
    offenders_parser.add_argument('--page', type=int, default=1)
    offenders_parser.add_argument('--limit', type=int, default=7)
    sub.add_parser("statistics")
    sub.add_parser("overview")
    security_parser = sub.add_parser("security")
    security_parser.add_argument("--hours", type=int, default=24)
    security_parser.add_argument("--summary", action="store_true")
    exceptions_parser = sub.add_parser("exceptions")
    exceptions_parser.add_argument("--ip")
    exceptions_parser.add_argument("--enabled", choices=("yes", "no"), default="yes")
    exceptions_parser.add_argument('--plan', action='store_true', help='Только предварительный план исключения')
    exceptions_parser.add_argument('--plan-id')
    web_release = sub.add_parser('web-release')
    web_release.add_argument('--address',required=True)
    web_release.add_argument('--rule-id',required=True)
    web_release.add_argument('--plan-id')
    blocks_parser = sub.add_parser("blocks")
    blocks_parser.add_argument("--history", action="store_true")
    blocks_parser.add_argument("--release")
    blocks_parser.add_argument("--plan-release")
    blocks_parser.add_argument("--plan-id")
    ssh_parser = sub.add_parser("ssh-protection")
    ssh_parser.add_argument("--action", choices=("status", "plan", "set"), default="status")
    ssh_parser.add_argument("--enabled", choices=("yes", "no"), default="yes")
    ssh_parser.add_argument("--attempts", type=int, default=5)
    ssh_parser.add_argument("--window", type=int, default=900)
    ssh_parser.add_argument("--duration", type=int, default=3600)
    ssh_parser.add_argument("--incremental", choices=("yes", "no"), default="yes")
    ssh_parser.add_argument("--plan-id")
    web_parser = sub.add_parser("web-protection")
    web_parser.add_argument("--action", choices=("status", "plan", "set"), default="status")
    web_parser.add_argument("--enabled", choices=("yes", "no"), default="yes")
    web_parser.add_argument("--attempts", type=int, default=4)
    web_parser.add_argument("--window", type=int, default=600)
    web_parser.add_argument("--duration", type=int, default=21600)
    web_parser.add_argument("--incremental", choices=("yes", "no"), default="no")
    web_parser.add_argument("--plan-id")
    web_probe_parser = sub.add_parser("web-probe")
    web_probe_parser.add_argument("--host")
    web_probe_parser.add_argument("--save", action="store_true")
    ssh_runtime_parser = sub.add_parser("ssh-runtime")
    ssh_runtime_parser.add_argument("--save", action="store_true")
    external_parser = sub.add_parser('external-reachability')
    external_parser.add_argument('--import-file', type=pathlib.Path)
    bulk_parser = sub.add_parser("bulk")
    bulk_parser.add_argument(
        "--action", choices=("clear-temporary", "clear-manual"), required=True,
    )
    enforcement_parser = sub.add_parser("enforcement")
    enforcement_parser.add_argument(
        "--action", choices=("plan", "status", "install", "sync", "remove"), required=True,
    )
    automatic_parser = sub.add_parser("automatic-bans")
    rules_parser = sub.add_parser("rules")
    rules_parser.add_argument("--action", choices=("status", "create", "delete", "set", "reconcile", "release"), default="status")
    rules_parser.add_argument("--template")
    rules_parser.add_argument("--name")
    rules_parser.add_argument("--ip")
    rules_parser.add_argument("--id")
    rules_parser.add_argument("--mode", choices=("off", "observe", "block"))
    rules_parser.add_argument("--events", type=int)
    rules_parser.add_argument("--window", type=int)
    rules_parser.add_argument("--seconds", type=int)
    rules_parser.add_argument("--repeats", help="Сроки повторов в секундах через пробел; пусто — без усиления")
    trial_parser = sub.add_parser("strict-preview")
    trial_parser.add_argument("--id")
    trial_parser.add_argument("--hours", type=int, default=24)
    trial_parser.add_argument("--rules", type=pathlib.Path)
    automatic_parser.add_argument(
        "--action", choices=("status", "enable", "disable", "reconcile"), required=True,
    )
    address_parser = sub.add_parser("address")
    address_parser.add_argument("--ip", required=True)
    set_address_parser = sub.add_parser("set-address")
    set_address_parser.add_argument("--ip", required=True)
    set_address_parser.add_argument("--list", choices=("trusted", "blocked"), required=True)
    set_address_parser.add_argument("--enabled", choices=("yes", "no"), required=True)
    ban_parser = sub.add_parser("ban")
    ban_parser.add_argument("--target", required=True)
    ban_parser.add_argument("--seconds", type=int, required=True)
    ban_parser.add_argument("--reason", default="manual-action")
    unban_parser = sub.add_parser("unban")
    unban_parser.add_argument("--target", required=True)
    evaluate = sub.add_parser("evaluate")
    evaluate.add_argument("--events", type=pathlib.Path, required=True)
    collector = sub.add_parser("collect")
    collector.add_argument("--nginx-log", type=pathlib.Path, default=pathlib.Path("/var/log/nginx/access.log"))
    args = parser.parse_args()
    # Serialize changes from timer and terminal; kernel releases the lock on exit.
    # First executor install starts a systemd service that calls the sync
    # command. Holding this lock across systemctl start would deadlock it.
    installing_executor = args.command == "enforcement" and args.action == "install"
    if os.name == "posix" and not installing_executor and args.command in {"offenders", "rules", "collect", "automatic-bans", "enforcement", "ban", "unban", "set-address", "bulk", "blocks", "ssh-protection", "web-protection", "exceptions", "external-reachability", "set-profile", "set-module", "set-source", "update-lists"}:
        import fcntl
        args.state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        mutation_lock = (args.state_root / "mutation.lock").open("a")
        fcntl.flock(mutation_lock, fcntl.LOCK_EX)
    policy = validate_policy(load_object(args.policy))
    if args.command == "validate-policy":
        result = {"valid": True, "node": policy["node"], "mode": policy["mode"]}
    elif args.command == "audit":
        result = audit(policy, args.state_root)
        if args.save:
            result['runtime_checks'] = automatic_runtime_checks(policy, args.state_root)
            atomic_json(args.state_root / "status.json", result)
    elif args.command == "update-lists":
        result = update_lists(policy, args.state_root)
    elif args.command == 'offenders':
        if args.action == 'forget':
            result = forget_offender(policy, args.state_root, args.ip)
        else:
            if args.action == 'refresh':
                refresh_offenders(policy, args.state_root)
            result = offenders_report(args.state_root, page=args.page, limit=args.limit, address=args.ip)
    elif args.command == "modules":
        result = {"profile": policy["profile"], "mode": policy["mode"], "modules": effective_modules(policy)}
        configured = rule_settings(args.state_root)
        result['managed'] = configured['managed']
        for item in result['modules']:
            scope = {'ssh_bruteforce': 'ssh', 'web_scanners': 'web'}.get(item['id'])
            if configured['managed'] and scope:
                item['managed_rules'] = {mode: sum(r['scope'] == scope and r['mode'] == mode
                    for r in configured['rules']) for mode in ('block', 'observe', 'off')}
                item['blocking_permitted'] = policy['mode'] == 'enforce' and item['effective_mode'] != 'off'
    elif args.command == "standard-readiness":
        result = standard_readiness(policy, args.state_root)
    elif args.command == "set-profile":
        result = update_policy_setting(args.policy, args.state_root, profile=args.name)
    elif args.command == "set-module":
        result = update_policy_setting(
            args.policy, args.state_root, module_id=args.id, module_mode=args.mode,
        )
    elif args.command == "sources":
        result = {"sources": source_status(policy, args.state_root)}
    elif args.command == "set-source":
        result = set_source_enabled(
            args.policy, args.state_root, args.id, args.enabled == "yes",
        )
    elif args.command == "status":
        result = status_summary(args.state_root, hours=args.hours, policy=policy)
    elif args.command == "events":
        result = events_report(
            args.state_root, hours=args.hours, limit=args.limit, module=args.module,
            address=args.address, classification=args.classification, policy=policy,
        )
    elif args.command == "incidents":
        result = incident_report(
            args.state_root, hours=args.hours, limit=args.limit,
            severity=args.severity, address=args.address, policy=policy,
        )
    elif args.command == "networks":
        result = network_activity_report(
            args.state_root, hours=args.hours, prefix_v4=args.prefix_v4,
            prefix_v6=args.prefix_v6, policy=policy,
        )
    elif args.command == "decisions":
        result = decisions_report(policy, args.state_root, limit=args.limit)
    elif args.command == "retention":
        statistics_module().update(types.SimpleNamespace(**globals()), policy, args.state_root, healthy=False)
        result = prune_state(args.state_root, force=args.force)
    elif args.command == "statistics":
        result = statistics_report(policy, args.state_root)
    elif args.command == "overview":
        result = simple_overview(policy, args.state_root)
    elif args.command == "security":
        result = (cached_security_summary(policy, args.state_root, args.hours) if args.summary else
                  security_overview(policy, args.state_root, args.hours))
    elif args.command == 'external-reachability':
        result = (import_external_reachability(args.state_root, args.import_file)
                  if args.import_file else external_reachability_status(args.state_root))
    elif args.command == "web-probe":
        host = args.host or web_probe_host(pathlib.Path('/etc/nginx/conf.d/20-dkbox-services.conf'),
                                           pathlib.Path('/etc/nginx/conf.d/dkbox-local-cover.conf'))
        result = web_runtime_probe(host)
        if args.save:
            atomic_json(args.state_root / 'web-runtime-check.json', result)
    elif args.command == "ssh-runtime":
        result = ssh_runtime_probe(policy)
        if args.save:
            atomic_json(args.state_root / 'ssh-runtime-check.json', result)
    elif args.command == "web-protection":
        if args.action == 'status':
            result = web_protection_status()
        elif args.action == 'plan':
            result = web_protection_plan(enabled=args.enabled == 'yes', attempts=args.attempts,
                window=args.window, duration=args.duration, incremental=args.incremental == 'yes',
                policy=policy)
        else:
            if not args.plan_id:
                raise ValueError('Сначала откройте план веб-правила и передайте его plan_id')
            result = set_web_protection(policy, args.state_root, enabled=args.enabled == 'yes',
                attempts=args.attempts, window=args.window, duration=args.duration,
                incremental=args.incremental == 'yes', expected_plan_id=args.plan_id)
    elif args.command == "exceptions":
        if args.plan and not args.ip:
            raise ValueError('Для плана исключения укажите один IP')
        result = (exception_plan(args.policy, args.ip, args.enabled == 'yes') if args.plan else
                  set_exception(args.policy, args.state_root, args.ip, args.enabled == "yes", args.plan_id) if args.ip else
                  {"editable": policy["trusted"]["allow_cidrs"],
                   "management": policy["trusted"]["management_cidrs"],
                   "inline": policy["inline_lists"]["allow_cidrs"]})
    elif args.command == "blocks":
        if args.release and args.plan_release:
            raise ValueError('Выберите план или снятие бана, не оба действия сразу')
        if args.release and not args.plan_id:
            raise ValueError('Сначала откройте план снятия бана и передайте его plan_id')
        result = (release_block_plan(policy, args.state_root, args.plan_release)
                  if args.plan_release else
                  release_confirmed(args.policy, policy, args.state_root, args.release, args.plan_id)
                  if args.release else blocks_event_context(policy, args.state_root) if args.history else
                  unified_blocks(decisions_report(policy, args.state_root)))
    elif args.command == "ssh-protection":
        if args.action == 'status':
            result = ssh_protection_status()
        else:
            if args.enabled != 'yes':
                raise ValueError('Выключение SSH-правила пока не имеет независимого отката')
            settings = {'attempts': args.attempts, 'window': args.window,
                        'duration': args.duration, 'incremental': args.incremental == 'yes'}
            if args.action == 'plan':
                result = ssh_protection_plan(policy, args.state_root, **settings)
            else:
                if not args.plan_id:
                    raise ValueError('Сначала откройте план SSH-правила и передайте его plan_id')
                result = apply_ssh_protection_plan(policy, args.state_root, args.plan_id,
                                                   **settings)
    elif args.command == "bulk":
        result = (
            clear_temporary_bans(policy, args.state_root)
            if args.action == "clear-temporary"
            else clear_manual_blocks(args.policy, args.state_root)
        )
    elif args.command == "enforcement":
        if args.action == "plan":
            result = {
                "schema_version": 1, "action": "preview", "mutated": False,
                "ruleset": nftables_ruleset(policy),
                "manual_blocks": len(policy["inline_lists"]["deny_cidrs"]),
            }
        elif args.action == "status":
            result = enforcement_status(policy, args.state_root)
        elif args.action == "install":
            result = install_enforcement(policy, args.state_root)
        elif args.action == "remove":
            result = remove_enforcement(policy, args.state_root)
        else:
            result = sync_enforcement(policy, args.state_root)
    elif args.command == "rules":
        if args.action == "create":
            if not args.template or not args.name:
                raise ValueError("Укажите тип события и название")
            result = create_custom_rule(args.state_root, args.template, args.name, args.events or 3, args.window or 900)
        elif args.action == "delete":
            result = delete_custom_rule(args.state_root,args.id)
        elif args.action == "set":
            result = set_rule(policy, args.state_root, args.id, mode=args.mode,
                              events=args.events, window=args.window, seconds=args.seconds,
                              repeats=[int(v) for v in args.repeats.split()] if args.repeats is not None else None)
        elif args.action == "reconcile":
            result = reconcile_rules(policy, args.state_root)
        elif args.action == "release":
            result = release_rule_ban(policy, args.state_root, args.ip)
        else:
            result = {**rule_settings(args.state_root), "active": load_rule_bans(args.state_root),
                      "ssh_ports": ssh_ports(policy), "global_mode": policy["mode"]}
            external = fail2ban_report()
            result['rules'] = effective_rule_settings(args.state_root, external)
            result['web_executor'] = web_protection_status(external)
            for rule in result['rules']:
                if rule['scope'] == 'web':
                    rule.setdefault('duration_source', 'fail2ban-web-jail')
    elif args.command == "strict-preview":
        configured = rule_settings(args.state_root)
        preview_rules = load_object(args.rules) if args.rules else None
        if preview_rules is None and configured["managed"]:
            preview_rules = {**STRICT_TRIAL_RULES, "rules": [
                {**r, "enabled": r["mode"] != "off" and not r.get("retired")} for r in configured["rules"]]}
        if preview_rules is not None and configured.get('preset') == STANDARD_PRESET and not args.rules:
            fast = next((r for r in effective_rule_settings(args.state_root, fail2ban_report()) if r['id']=='web-scanner-fast'), None)
            if fast and fast['mode']=='block':
                preview_rules['rules'].append({**fast,'enabled':True})
        if args.id:
            selected = next((r for r in configured['rules'] if r['id'] == args.id), None)
            if not selected: raise ValueError('Правило не найдено')
            preview_rules = {**STRICT_TRIAL_RULES, 'rules':[{**selected,'enabled':True,'mode':'block'}]}
        result = strict_rules_preview(policy, args.state_root, hours=args.hours,
                                      rules=preview_rules)
    elif args.command == "automatic-bans":
        configured = rule_settings(args.state_root)
        if configured["managed"] and args.action == "enable":
            raise ValueError("Выберите конкретное правило в разделе Правила защиты")
        if configured["managed"] and args.action == "disable":
            for rule in configured["rules"]:
                if rule["mode"] == "block":
                    set_rule(policy, args.state_root, rule["id"], mode="observe")
            result = {"enabled": False, "active": []}
        elif args.action == "enable":
            result = set_automatic_bans(args.policy, args.state_root, True)
        elif args.action == "disable":
            result = set_automatic_bans(args.policy, args.state_root, False)
        elif args.action == "reconcile":
            reconcile_rules(policy, args.state_root)
            result = reconcile_temporary_bans(policy, args.state_root)
        else:
            result = {
                "schema_version": 1, "enabled": (policy["mode"] == "enforce" and any(r["mode"] == "block" for r in configured["rules"])) if configured["managed"] else automatic_bans_enabled(policy),
                "active": [*load_temporary_bans(args.state_root), *load_rule_bans(args.state_root)],
                "rule_active": load_rule_bans(args.state_root),
                "candidates": temporary_ban_candidates(policy, args.state_root),
                "duration_seconds": policy["thresholds"]["temporary_block_seconds"],
            }
    elif args.command == "address":
        state = address_status(policy, args.ip)
        external = fail2ban_report()
        parsed_ip = ipaddress.ip_address(args.ip)
        state["external_blocks"] = [item for item in external.get("active", [])
                                    if parsed_ip in ipaddress.ip_network(item["target"])]
        state["external_status"] = (
            "unknown" if external.get("error") else
            "checked" if external.get("available") else "unavailable"
        )
        result = {"address": state}
    elif args.command == "set-address":
        result = set_address_classification(
            args.policy, args.state_root, args.ip, args.list, args.enabled == "yes",
        )
    elif args.command == "ban":
        result = set_operator_ban(
            args.policy, args.state_root, args.target, args.seconds, args.reason,
        )
    elif args.command == "unban":
        result = remove_operator_ban(args.policy, args.state_root, args.target)
    elif args.command == 'web-release':
        spec=importlib.util.spec_from_file_location('web_release',pathlib.Path(__file__).with_name('guard-web-release.py'))
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        module.X.STATE=args.state_root;module.X.POLICY=args.policy
        settings={'address':args.address,'rule_id':args.rule_id}
        result=module.apply(settings,args.plan_id) if args.plan_id else module.plan(settings)
        result={k:v for k,v in result.items() if k not in {'state','before'}}
    elif args.command == "collect":
        result = collect(policy, args.state_root, args.nginx_log)
    else:
        result = evaluate_events(
            policy, read_jsonl(args.events), external_sources=load_active_sources(args.state_root),
        )
    if isinstance(result, list):
        for item in result:
            print(json.dumps(item, ensure_ascii=False, sort_keys=True))
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        raise SystemExit(1)
