#!/usr/bin/env python3
"""Safely switch native Lampac code authorization on any DKBOX Lampac node."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone


CONFIG = pathlib.Path("/opt/lampac/init.conf")
USERS = pathlib.Path("/opt/lampac/users.json")
STATE = pathlib.Path("/var/lib/dkbox2/services/state.json")
BACKUPS = pathlib.Path("/root/dkbox-backups/lampac-auth")
MODULE_ROOT = pathlib.Path('/opt/lampac/module')
SERVICE = 'lampac'


def load(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


def atomic_json(path: pathlib.Path, value) -> None:
    previous = path.stat() if path.exists() else None
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        if previous:
            os.chmod(temporary, previous.st_mode & 0o777)
            if hasattr(os, "chown"):
                os.chown(temporary, previous.st_uid, previous.st_gid)
        else:
            os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        pathlib.Path(temporary).unlink(missing_ok=True)


def module_state(config: dict) -> dict:
    skipped = set(config.get("BaseModule", {}).get("SkipModules", []))
    plugins = config.get("LampaWeb", {}).get("initPlugins", {})
    return {
        "online": "Online" not in skipped and bool(plugins.get("online", True)),
        "adult": "SISI" not in skipped and bool(config.get("sisi", {}).get("enable", False))
                 and bool(plugins.get("sisi", False)),
        "torrserver": "TorrServer" not in skipped and bool(plugins.get("torrserver", False)),
    }


def status() -> dict:
    config = load(CONFIG)
    from lampac_accounts import accounts
    users=accounts(config,load(USERS) if USERS.exists() else [])
    return {
        "enabled": bool(config.get("accsdb", {}).get("enable", False)),
        "users": len(users) if isinstance(users, list) else 0,
        "service": subprocess.run(["systemctl", "is-active", "--quiet", SERVICE], check=False).returncode == 0,
        "modules": module_state(config),
    }


def backup() -> pathlib.Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = BACKUPS / stamp
    suffix = 0
    while target.exists():
        suffix += 1
        target = BACKUPS / f"{stamp}-{suffix}"
    target.mkdir(parents=True, mode=0o700)
    for source in (CONFIG, USERS, STATE):
        if source.exists():
            shutil.copy2(source, target / source.name)
    return target


def lampac_ready(enabled: bool) -> bool:
    try:
        url = "http://127.0.0.1:9118/version?type=hash"
        with urllib.request.urlopen(url, timeout=3) as response:
            if response.status >= 500:
                return False
        if enabled:
            clients = load(CONFIG).get("accsdb", {}).get("users", []) or (load(USERS) if USERS.exists() else [])
            if not clients:
                return False
            code = str(clients[0]["id"])
            query = urllib.parse.urlencode({"account_email": code})
            with urllib.request.urlopen(f"http://127.0.0.1:9118/reqinfo?{query}", timeout=3) as response:
                payload = json.loads(response.read())
            return payload.get("user_uid") == code and bool(payload.get("user"))
        return True
    except Exception:
        return False


def set_enabled(enabled: bool) -> dict:
    import lampac_transaction as transaction
    from lampac_accounts import accounts as merged_accounts, expiration
    if not CONFIG.exists():
        raise ValueError("на этой ноде Lampac не установлен")
    expected=transaction.snapshot()
    config = load(CONFIG)
    accounts=merged_accounts(config,load(USERS) if USERS.exists() else [])
    if enabled and not any(not row.get('ban',False) and expiration(row['expires'])>datetime.now(timezone.utc) for row in accounts):
        raise ValueError("Закрытый доступ требует хотя бы одного действующего кода; новые коды автоматически не создаются")
    config.setdefault("accsdb", {})["enable"] = enabled
    if not enabled:
        from lampac_policy import apply
        config = apply(config, [p.name for p in MODULE_ROOT.iterdir() if p.is_dir()])
    def verify():
        for _ in range(45):
            if lampac_ready(enabled):
                sync_media_guard()
                return
            time.sleep(1)
        raise RuntimeError("Lampac не подтвердил выбранный режим авторизации")
    try:
        operation=transaction.apply({CONFIG:(json.dumps(config,ensure_ascii=False,indent=2)+'\n').encode()},expected,verify)
    except BaseException:
        # The Lampac transaction restores its previous access mode. Reconcile
        # Nginx too if verification failed after changing the guard locations.
        sync_media_guard()
        raise
    result = status()
    result.update(operation)
    return result


def sync_media_guard():
    script=pathlib.Path(__file__).with_name('install-media-auth-guard.py')
    subprocess.run(['/usr/bin/python3',str(script),'--apply'],check=True,capture_output=True,timeout=90)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    sub = result.add_subparsers(dest="command", required=True)
    sub.add_parser("status")
    change = sub.add_parser("set")
    change.add_argument("--enabled", choices=("yes", "no"), required=True)
    return result


def main() -> int:
    if os.geteuid() != 0:
        raise ValueError("управление авторизацией Lampac требует root")
    args = parser().parse_args()
    result=status() if args.command == "status" else set_enabled(args.enabled == "yes")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        print(f"Ошибка: {error}", file=__import__("sys").stderr)
        raise SystemExit(1)
