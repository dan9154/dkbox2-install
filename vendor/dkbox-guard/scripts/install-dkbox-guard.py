#!/usr/bin/env python3
"""Install the shared DKBOX Guard core without enabling enforcement."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
from datetime import datetime, timezone


ROOT = pathlib.Path(__file__).resolve().parents[1]
HISTORY_SOURCE = ROOT / 'scripts/guard-fail2ban-history.py'
HISTORY_TARGET = pathlib.Path('/usr/local/lib/dkbox-guard/guard-fail2ban-history.py')
STANDARD_SOURCE = ROOT / "scripts/guard-standard-activate.py"
STANDARD_TARGET = pathlib.Path("/usr/local/lib/dkbox-guard/guard-standard-activate.py")
CORE_SOURCE = ROOT / "scripts/dkbox-guard.py"
UI_SOURCE = ROOT / "scripts/dkbox-tui.py"
WEB_PROBE_SOURCE = ROOT / "scripts/guard-web-probe.py"
EXTERNAL_PROBE_SOURCE = ROOT / 'scripts/guard-external-probe.py'
ROLLBACK_SOURCE = ROOT / "scripts/guard-release-rollback.py"
RESTORE_ADAPTER_SOURCE = ROOT / "scripts/fail2ban-guard-restore.py"
USER_EXCEPTIONS_SOURCE = ROOT / 'scripts/guard-user-exceptions.py'
STATISTICS_SOURCE = ROOT / 'scripts/guard-statistics.py'
MANUAL_BAN_SOURCE = ROOT / 'scripts/guard-manual-ban.py'
MANUAL_BAN_TARGET = pathlib.Path('/usr/local/lib/dkbox-guard/guard-manual-ban.py')
WEB_RELEASE_SOURCE = ROOT / 'scripts/guard-web-release.py'
WEB_RELEASE_TARGET = pathlib.Path('/usr/local/lib/dkbox-guard/guard-web-release.py')
WEB_LEASE_SOURCE = ROOT / 'scripts/guard-web-leases.py'
WEB_LEASE_TARGET = pathlib.Path('/usr/local/lib/dkbox-guard/guard-web-leases.py')
RULE_PLAN_SOURCE = ROOT / 'scripts/guard-rule-plan.py'
CONFIG_ROLLBACK_SOURCE = ROOT / "scripts/guard-config-rollback.py"
ENFORCEMENT_ROLLBACK_SOURCE = ROOT / "scripts/guard-enforcement-rollback.py"
POLICY_ROLLBACK_SOURCE = ROOT / "scripts/guard-policy-rollback.py"
SSH_PORT_SOURCE = ROOT / "scripts/guard-ssh-port.py"
PEER_EXCEPTIONS_SOURCE = ROOT / "scripts/guard-peer-exceptions.py"
PEER_SYNC_SOURCE = ROOT / "scripts/guard-peer-sync.py"
COMMAND_SOURCE = ROOT / "templates/bin/dkbox-guard"
UNIT_SOURCE = ROOT / "templates/systemd"
CORE_TARGET = pathlib.Path("/usr/local/lib/dkbox-guard/dkbox-guard.py")
UI_TARGET = pathlib.Path("/usr/local/lib/dkbox-guard/dkbox-guard-ui.py")
WEB_PROBE_TARGET = pathlib.Path("/usr/local/lib/dkbox-guard/guard-web-probe.py")
EXTERNAL_PROBE_TARGET = pathlib.Path('/usr/local/lib/dkbox-guard/guard-external-probe.py')
ROLLBACK_TARGET = pathlib.Path("/usr/local/lib/dkbox-guard/guard-release-rollback.py")
RESTORE_ADAPTER_TARGET = pathlib.Path('/usr/local/lib/dkbox-guard/fail2ban-guard-restore.py')
USER_EXCEPTIONS_TARGET = pathlib.Path('/usr/local/lib/dkbox-guard/guard-user-exceptions.py')
STATISTICS_TARGET = pathlib.Path('/usr/local/lib/dkbox-guard/guard-statistics.py')
RULE_PLAN_TARGET = pathlib.Path('/usr/local/lib/dkbox-guard/guard-rule-plan.py')
CONFIG_ROLLBACK_TARGET = pathlib.Path("/usr/local/lib/dkbox-guard/guard-config-rollback.py")
ENFORCEMENT_ROLLBACK_TARGET = pathlib.Path("/usr/local/lib/dkbox-guard/guard-enforcement-rollback.py")
POLICY_ROLLBACK_TARGET = pathlib.Path("/usr/local/lib/dkbox-guard/guard-policy-rollback.py")
SSH_PORT_TARGET = pathlib.Path("/usr/local/lib/dkbox-guard/guard-ssh-port.py")
PEER_EXCEPTIONS_TARGET = pathlib.Path("/usr/local/lib/dkbox-guard/guard-peer-exceptions.py")
PEER_SYNC_TARGET = pathlib.Path("/usr/local/lib/dkbox-guard/guard-peer-sync.py")
COMMAND_TARGET = pathlib.Path("/usr/local/bin/dkbox-guard")
POLICY_TARGET = pathlib.Path("/etc/dkbox-guard/policy.json")
STATE_ROOT = pathlib.Path("/var/lib/dkbox-guard")
SYSTEMD = pathlib.Path("/etc/systemd/system")
UNITS = (
    "dkbox-guard-web-release-recovery.service", "dkbox-guard-web-release-recovery.timer",
    "dkbox-guard-web-expiry.service", "dkbox-guard-web-expiry.timer",
    "dkbox-guard-manual-recovery.service", "dkbox-guard-manual-recovery.timer",
    "dkbox-guard-standard-recovery.service", "dkbox-guard-standard-recovery.timer",
    'dkbox-guard-rule-recovery.service', 'dkbox-guard-rule-recovery.timer',
    'dkbox-guard-exception-recovery.service', 'dkbox-guard-exception-recovery.timer',
    "dkbox-guard-release-recovery.service", "dkbox-guard-release-recovery.timer",
    "dkbox-guard-audit.service", "dkbox-guard-audit.timer",
    "dkbox-guard-collect.service", "dkbox-guard-collect.timer",
    "dkbox-guard-update.service", "dkbox-guard-update.timer",
)
PRIMARY_UNITS = (
    "dkbox-guard-external-sync.service", "dkbox-guard-external-sync.timer",
    "dkbox-guard-node-status.service", "dkbox-guard-node-status.timer",
    "dkbox-guard-primary-observer.service", "dkbox-guard-primary-observer.timer",
)


def units_for(mode: str, policy: dict) -> tuple[str, ...]:
    peers = ("dkbox-guard-peer-sync.service", "dkbox-guard-peer-sync.timer") if mode == "dkbox" else ()
    return (*UNITS, *peers, *(PRIMARY_UNITS if mode == "dkbox" and policy["node"].get("role") == "dkbox-primary" else ()))


def core_module():
    spec = importlib.util.spec_from_file_location("dkbox_guard_install_core", CORE_SOURCE)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def initial_rules() -> dict:
    """Same thresholds in both deliveries; activation requires a separate checked step."""
    core = core_module()
    return core.standard_rule_settings({'schema_version': 1, 'managed': True, 'preset': core.STANDARD_PRESET,
            'activation': 'pending-checks', 'rules': [
                {**rule, 'mode': 'observe', 'seconds': 86400,
                 'repeat_seconds': [604800, 2592000],
                 'scope': 'ssh' if rule['id'].startswith('ssh-') else 'web',
                 'ports': [], 'enabled_at': core.iso()}
                for rule in core.STRICT_TRIAL_RULES['rules']]})


def seed_rules(state_root: pathlib.Path) -> bool:
    target = state_root / 'rule-settings.json'
    if target.exists():
        return False  # Updates and policy replacement must preserve operator settings.
    core_module().atomic_json(target, initial_rules())
    return True


def plan(mode: str, policy_path: pathlib.Path, replace_policy: bool) -> dict:
    if mode not in {"standalone", "dkbox"}:
        raise ValueError("режим установки должен быть standalone или dkbox")
    policy = core_module().validate_policy(core_module().load_object(policy_path))
    if policy["mode"] != "observe":
        raise ValueError("первая установка Guard разрешена только в режиме observe")
    return {
        "schema_version": 1,
        "mode": mode,
        "policy_source": str(policy_path.resolve()),
        "policy_target": str(POLICY_TARGET),
        "replace_policy": bool(replace_policy),
        "core_target": str(CORE_TARGET),
        "ui_target": str(UI_TARGET),
        "web_probe_target": str(WEB_PROBE_TARGET),
        'external_probe_target': str(EXTERNAL_PROBE_TARGET),
        "rollback_target": str(ROLLBACK_TARGET),
        "peer_exceptions_target": str(PEER_EXCEPTIONS_TARGET),
        "peer_sync_target": str(PEER_SYNC_TARGET) if mode == "dkbox" else None,
        "command_target": str(COMMAND_TARGET),
        "state_root": str(STATE_ROOT),
        "units": list(units_for(mode, policy)),
        "enforcement": False,
        "rules_preset": "standard-2026-11-21",
        "rules_activation": "pending-checks",
        "firewall_changes": False,
        "node": policy["node"],
    }


def command(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=check, capture_output=True, text=True)


def snapshot(paths: list[pathlib.Path], target: pathlib.Path) -> dict[str, bool]:
    target.mkdir(parents=True, mode=0o700)
    present = {}
    for path in paths:
        key = str(path)
        present[key] = path.is_file()
        if path.is_file():
            copy = target / path.as_posix().lstrip("/")
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, copy)
    (target / "files.json").write_text(json.dumps(present, indent=2) + "\n", encoding="utf-8")
    return present


def restore(paths: list[pathlib.Path], backup: pathlib.Path, present: dict[str, bool]) -> None:
    for path in paths:
        if present[str(path)]:
            saved = backup / path.as_posix().lstrip("/")
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(saved, path)
        else:
            path.unlink(missing_ok=True)


def install(value: dict) -> dict:
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError("установка Guard выполняется только от root на Linux")
    policy_source = pathlib.Path(value["policy_source"])
    unit_names = tuple(value["units"])
    targets = [WEB_RELEASE_TARGET, WEB_LEASE_TARGET, HISTORY_TARGET, MANUAL_BAN_TARGET, STANDARD_TARGET, CORE_TARGET, UI_TARGET, WEB_PROBE_TARGET, EXTERNAL_PROBE_TARGET, ROLLBACK_TARGET, RESTORE_ADAPTER_TARGET, USER_EXCEPTIONS_TARGET, RULE_PLAN_TARGET, STATISTICS_TARGET,
               CONFIG_ROLLBACK_TARGET, ENFORCEMENT_ROLLBACK_TARGET, POLICY_ROLLBACK_TARGET,
               SSH_PORT_TARGET, COMMAND_TARGET,
               PEER_EXCEPTIONS_TARGET,
               *([PEER_SYNC_TARGET] if value["peer_sync_target"] else []),
               *[SYSTEMD / name for name in unit_names]]
    node_dropin = SYSTEMD/'dkbox-node-control.service.d/guard-settings.conf'
    update_node_dropin = value['mode']=='dkbox' and (SYSTEMD/'dkbox-node-control.service').exists()
    if update_node_dropin:targets.append(node_dropin)
    if value["replace_policy"] or not POLICY_TARGET.exists():
        targets.append(POLICY_TARGET)
    if not (STATE_ROOT / 'rule-settings.json').exists():
        targets.append(STATE_ROOT / 'rule-settings.json')
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = STATE_ROOT / "backups" / stamp
    present = snapshot(targets, backup)
    enabled = {
        name: command(["systemctl", "is-enabled", name], check=False).returncode == 0
        for name in unit_names if name.endswith(".timer")
    }
    try:
        CORE_TARGET.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(HISTORY_SOURCE, HISTORY_TARGET)
        HISTORY_TARGET.chmod(0o755)
        shutil.copy2(STANDARD_SOURCE, STANDARD_TARGET)
        STANDARD_TARGET.chmod(0o755)
        shutil.copy2(CORE_SOURCE, CORE_TARGET)
        CORE_TARGET.chmod(0o755)
        shutil.copy2(UI_SOURCE, UI_TARGET)
        UI_TARGET.chmod(0o755)
        shutil.copy2(WEB_PROBE_SOURCE, WEB_PROBE_TARGET)
        WEB_PROBE_TARGET.chmod(0o755)
        shutil.copy2(EXTERNAL_PROBE_SOURCE, EXTERNAL_PROBE_TARGET)
        EXTERNAL_PROBE_TARGET.chmod(0o755)
        shutil.copy2(ROLLBACK_SOURCE, ROLLBACK_TARGET)
        ROLLBACK_TARGET.chmod(0o755)
        shutil.copy2(RESTORE_ADAPTER_SOURCE, RESTORE_ADAPTER_TARGET)
        RESTORE_ADAPTER_TARGET.chmod(0o644)
        shutil.copy2(USER_EXCEPTIONS_SOURCE, USER_EXCEPTIONS_TARGET)
        USER_EXCEPTIONS_TARGET.chmod(0o755)
        shutil.copy2(STATISTICS_SOURCE, STATISTICS_TARGET)
        STATISTICS_TARGET.chmod(0o644)
        shutil.copy2(MANUAL_BAN_SOURCE, MANUAL_BAN_TARGET)
        MANUAL_BAN_TARGET.chmod(0o755)
        shutil.copy2(WEB_RELEASE_SOURCE, WEB_RELEASE_TARGET)
        WEB_RELEASE_TARGET.chmod(0o755)
        shutil.copy2(WEB_LEASE_SOURCE, WEB_LEASE_TARGET)
        WEB_LEASE_TARGET.chmod(0o755)
        shutil.copy2(RULE_PLAN_SOURCE, RULE_PLAN_TARGET)
        RULE_PLAN_TARGET.chmod(0o755)
        shutil.copy2(CONFIG_ROLLBACK_SOURCE, CONFIG_ROLLBACK_TARGET)
        CONFIG_ROLLBACK_TARGET.chmod(0o755)
        shutil.copy2(ENFORCEMENT_ROLLBACK_SOURCE, ENFORCEMENT_ROLLBACK_TARGET)
        ENFORCEMENT_ROLLBACK_TARGET.chmod(0o755)
        shutil.copy2(POLICY_ROLLBACK_SOURCE, POLICY_ROLLBACK_TARGET)
        POLICY_ROLLBACK_TARGET.chmod(0o755)
        shutil.copy2(SSH_PORT_SOURCE, SSH_PORT_TARGET)
        SSH_PORT_TARGET.chmod(0o755)
        shutil.copy2(PEER_EXCEPTIONS_SOURCE, PEER_EXCEPTIONS_TARGET)
        PEER_EXCEPTIONS_TARGET.chmod(0o755)
        if value["peer_sync_target"]:
            shutil.copy2(PEER_SYNC_SOURCE, PEER_SYNC_TARGET)
            PEER_SYNC_TARGET.chmod(0o755)
        shutil.copy2(COMMAND_SOURCE, COMMAND_TARGET)
        COMMAND_TARGET.chmod(0o755)
        POLICY_TARGET.parent.mkdir(parents=True, exist_ok=True)
        if value["replace_policy"] or not POLICY_TARGET.exists():
            shutil.copy2(policy_source, POLICY_TARGET)
            POLICY_TARGET.chmod(0o600)
        STATE_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
        seed_rules(STATE_ROOT)
        if update_node_dropin:
            node_dropin.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(UNIT_SOURCE/'dkbox-node-control-guard-settings.conf',node_dropin)
            node_dropin.chmod(0o644)
        for name in unit_names:
            shutil.copy2(UNIT_SOURCE / name, SYSTEMD / name)
            (SYSTEMD / name).chmod(0o644)
        command([sys.executable, "-m", "py_compile", str(CORE_TARGET)])
        command([sys.executable, "-m", "py_compile", str(UI_TARGET)])
        command([sys.executable, "-m", "py_compile", str(WEB_PROBE_TARGET)])
        command([sys.executable, "-m", "py_compile", str(ROLLBACK_TARGET)])
        command([sys.executable, "-m", "py_compile", str(RESTORE_ADAPTER_TARGET)])
        command([sys.executable, '-m', 'py_compile', str(USER_EXCEPTIONS_TARGET)])
        command([sys.executable, '-m', 'py_compile', str(WEB_RELEASE_TARGET)])
        command([sys.executable, '-m', 'py_compile', str(WEB_LEASE_TARGET)])
        command([sys.executable, '-m', 'py_compile', str(RULE_PLAN_TARGET)])
        command([sys.executable, '-m', 'py_compile', str(STATISTICS_TARGET)])
        command([sys.executable, "-m", "py_compile", str(POLICY_ROLLBACK_TARGET)])
        command([str(COMMAND_TARGET), "validate-policy"])
        command(["systemctl", "daemon-reload"])
        command(["systemctl", "enable", "--now",
                 *[name for name in unit_names if name.endswith(".timer")]])
        command(["systemctl", "start", "dkbox-guard-audit.service"])
        command(["systemctl", "start", "dkbox-guard-collect.service"])
        status = STATE_ROOT / "status.json"
        if not status.is_file():
            raise RuntimeError("служба аудита не создала состояние Guard")
        collector_status = STATE_ROOT / "collector-status.json"
        if not collector_status.is_file():
            raise RuntimeError("сборщик не создал состояние наблюдения Guard")
        marker = {
            "schema_version": 1, "installed_at": datetime.now(timezone.utc).isoformat(),
            "delivery": value["mode"], "enforcement": False,
            "backup": str(backup), "policy": str(POLICY_TARGET),
        }
        core_module().atomic_json(STATE_ROOT / "install.json", marker)
        return {
            **value, "installed": True, "backup": str(backup),
            "status": str(status), "collector_status": str(collector_status),
        }
    except Exception as error:
        restore(targets, backup, present)
        command(["systemctl", "daemon-reload"], check=False)
        for name, was_enabled in enabled.items():
            command(["systemctl", "enable" if was_enabled else "disable", "--now", name], check=False)
        raise RuntimeError(f"установка Guard отменена, файлы восстановлены: {error}") from error


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("standalone", "dkbox"), required=True)
    parser.add_argument("--policy", type=pathlib.Path, required=True)
    parser.add_argument("--replace-policy", action="store_true")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    value = plan(args.mode, args.policy, args.replace_policy)
    result = install(value) if args.apply else {**value, "operation": "preview"}
    if args.apply and args.mode == 'standalone':
        activation = command(['/usr/bin/python3', str(STANDARD_TARGET), '--apply'])
        result['activation'] = json.loads(activation.stdout)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        raise SystemExit(1)
