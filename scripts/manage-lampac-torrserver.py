#!/usr/bin/env python3
"""Admin-only management for the TorrServer embedded in Lampac."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import urllib.request
from datetime import datetime, timezone


SECRETS = pathlib.Path("/var/lib/dkbox2/services/secrets.json")
STATE = pathlib.Path("/var/lib/dkbox2/services/state.json")
LAMPAC_CONFIG = pathlib.Path("/opt/lampac/init.conf")
DATA = pathlib.Path("/opt/lampac/data/ts")
BACKUPS = pathlib.Path("/root/dkbox-backups/lampac-torrserver")
SOURCE_LOCK = pathlib.Path(__file__).resolve().parents[1] / "config/service-source-lock.json"
BACKEND = "http://127.0.0.1:9118/ts"


def load(path: pathlib.Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"некорректный JSON: {path}")
    return value


def credentials() -> tuple[str, str]:
    config = load(LAMPAC_CONFIG)
    clients = config.get("accsdb", {}).get("users", [])
    password = config.get("TorrServer", {}).get("defaultPasswd")
    if config.get("accsdb", {}).get("enable") is not True or not clients or not clients[0].get("id") or not password:
        raise ValueError("Встроенный TorrServer требует закрытый Lampac с существующими кодами и паролем")
    return str(clients[0]["id"]), str(password)


def api(action: str, **fields: object) -> object:
    username, password = credentials()
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    request = urllib.request.Request(
        BACKEND + "/settings",
        data=json.dumps({"action": action, **fields}).encode(),
        headers={"Authorization": f"Basic {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        content = response.read()
    return json.loads(content) if content else None


def service_active(name: str) -> bool:
    return subprocess.run(["systemctl", "is-active", "--quiet", name], check=False).returncode == 0


def locked_source() -> dict:
    source = load(SOURCE_LOCK).get("sources", {}).get("torrserver")
    if not isinstance(source, dict):
        raise ValueError("в source-lock отсутствует TorrServer")
    digest = str(source.get("release_asset_sha256", ""))
    if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
        raise ValueError("в source-lock повреждена контрольная сумма TorrServer")
    if int(source.get("asset_size", 0)) <= 0 or not source.get("release_asset_url") or not source.get("release"):
        raise ValueError("в source-lock не полностью описан TorrServer")
    return source


def file_sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def install_locked_binary(destination: pathlib.Path, source: dict) -> bool:
    expected_size = int(source["asset_size"])
    expected_hash = str(source["release_asset_sha256"])
    if destination.is_file() and destination.stat().st_size == expected_size and file_sha256(destination) == expected_hash:
        return False
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.parent / ".TorrServer-linux.dkbox-new"
    hasher = hashlib.sha256()
    size = 0
    try:
        request = urllib.request.Request(
            str(source["release_asset_url"]), headers={"User-Agent": "DKBOX-TorrServer-repair"},
        )
        with urllib.request.urlopen(request, timeout=120) as response, temporary.open("wb") as output:
            for chunk in iter(lambda: response.read(1024 * 1024), b""):
                output.write(chunk)
                hasher.update(chunk)
                size += len(chunk)
            output.flush()
            os.fsync(output.fileno())
        if size != expected_size:
            raise RuntimeError(f"неполный TorrServer: получено {size} байт")
        if hasher.hexdigest() != expected_hash:
            raise RuntimeError("контрольная сумма TorrServer не совпала")
        temporary.chmod(0o755)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    return True


def save_config(value: dict) -> None:
    metadata = LAMPAC_CONFIG.stat()
    descriptor, name = tempfile.mkstemp(prefix=".init.conf.", dir=LAMPAC_CONFIG.parent)
    temporary = pathlib.Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(metadata.st_mode & 0o777)
        if hasattr(os, "chown") and hasattr(os, "geteuid") and os.geteuid() == 0:
            os.chown(temporary, metadata.st_uid, metadata.st_gid)
        os.replace(temporary, LAMPAC_CONFIG)
    finally:
        temporary.unlink(missing_ok=True)


def prepare_runtime() -> dict:
    """Pin and stage the verified embedded TorrServer without restarting Lampac."""
    source = locked_source()
    config = load(LAMPAC_CONFIG)
    section = config.setdefault("TorrServer", {})
    changed = str(section.get("releases", "")) != str(source["release"])
    section["releases"] = str(source["release"])
    from node_config import load_node
    public_domain = load_node(required=True)['site']
    if public_domain:
        listen = config.setdefault("listen", {})
        if listen.get("host") != public_domain or listen.get("scheme") != "https":
            changed = True
        listen["host"] = public_domain
        listen["scheme"] = "https"
    if changed:
        save_config(config)
    # Fresh installation runs with umask 077 as root. The service must own
    # its runtime directory, not just its executable, to create settings.
    if DATA.is_symlink():
        raise ValueError('TorrServer runtime directory must not be a symlink')
    DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    metadata = LAMPAC_CONFIG.stat()
    if hasattr(os, "chown") and hasattr(os, "geteuid") and os.geteuid() == 0:
        os.chown(DATA, metadata.st_uid, metadata.st_gid)
    binary = DATA / "TorrServer-linux"
    installed = install_locked_binary(binary, source)
    binary.chmod(0o755)
    metadata = LAMPAC_CONFIG.stat()
    if hasattr(os, "chown") and hasattr(os, "geteuid") and os.geteuid() == 0:
        os.chown(binary, metadata.st_uid, metadata.st_gid)
    return {
        "release": source["release"], "public_domain": public_domain,
        "config_changed": changed, "binary_installed": installed,
    }


def read_settings(attempts: int = 15) -> dict:
    last_error: Exception | None = None
    for attempt in range(attempts):
        try:
            settings = api("get")
            if isinstance(settings, dict):
                return settings
            last_error = RuntimeError("встроенный TorrServer вернул неправильный формат")
        except Exception as error:
            last_error = error
        if attempt + 1 < attempts:
            time.sleep(1)
    raise RuntimeError(f"встроенный TorrServer не отвечает: {last_error}")


def backup() -> pathlib.Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = BACKUPS / stamp
    suffix = 0
    while target.exists():
        suffix += 1
        target = BACKUPS / f"{stamp}-{suffix}"
    target.mkdir(parents=True, mode=0o700)
    for source in (LAMPAC_CONFIG, DATA / "config.db", DATA / "settings.json", DATA / "accs.db"):
        if source.exists():
            shutil.copy2(source, target / source.name)
    for item in target.iterdir():
        item.chmod(0o600)
    return target


def status() -> dict:
    config = load(LAMPAC_CONFIG)
    skipped = config.get("BaseModule", {}).get("SkipModules", [])
    if not isinstance(config.get("TorrServer"), dict) or "TorrServer" in skipped:
        return {
            "enabled": False,
            "service": service_active("lampac"),
            "guard": service_active("lampac-torrserver-guard"),
            "cache_mb": None,
            "disconnect_seconds": None,
        }
    settings = read_settings()
    return {
        "enabled": True,
        "service": service_active("lampac"),
        "guard": service_active("lampac-torrserver-guard"),
        "cache_mb": int(settings.get("CacheSize", 0) or 0) // 1024 // 1024,
        "disconnect_seconds": int(settings.get("TorrentDisconnectTimeout", 0) or 0),
    }


def restart() -> dict:
    subprocess.run(["systemctl", "restart", "lampac"], check=True)
    last_error: Exception | None = None
    for _ in range(30):
        try:
            if service_active("lampac"):
                return status()
        except Exception as error:  # service can be active before its child is ready
            last_error = error
        time.sleep(1)
    raise RuntimeError(f"встроенный TorrServer не запустился: {last_error or 'тайм-аут'}")


def repair() -> dict:
    snapshot = backup()
    result = prepare_runtime()
    result.update(restart())
    result["backup"] = str(snapshot)
    return result


def set_cache(megabytes: int) -> dict:
    if not 32 <= megabytes <= 65536:
        raise ValueError("размер кеша должен быть от 32 до 65536 МБ")
    snapshot = backup()
    previous = read_settings()
    settings = dict(previous)
    settings["CacheSize"] = megabytes * 1024 * 1024
    try:
        api("set", sets=settings)
        result = restart()
        if result["cache_mb"] != megabytes:
            raise RuntimeError("встроенный TorrServer не подтвердил новый размер кеша")
    except BaseException:
        api("set", sets=previous)
        restart()
        restored = read_settings()
        if restored.get("CacheSize") != previous.get("CacheSize"):
            raise RuntimeError("Не подтвержден откат кеша TorrServer; сохранена резервная копия")
        raise
    result["backup"] = str(snapshot)
    return result


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    sub = result.add_subparsers(dest="command", required=True)
    sub.add_parser("status")
    sub.add_parser("restart")
    sub.add_parser("prepare")
    sub.add_parser("repair")
    cache = sub.add_parser("set-cache")
    cache.add_argument("--mb", type=int, required=True)
    return result


def main() -> int:
    if os.geteuid() != 0:
        raise ValueError("управление встроенным TorrServer требует root")
    args = parser().parse_args()
    if args.command == "status":
        result = status()
    else:
        from lampac_transaction import locked
        with locked():
            from native_core_update import ensure_idle
            ensure_idle()
            if args.command == "restart":result=restart()
            elif args.command == "prepare":result=prepare_runtime()
            elif args.command == "repair":result=repair()
            else:result=set_cache(args.mb)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        print(f"Ошибка: {error}", file=__import__("sys").stderr)
        raise SystemExit(1)
