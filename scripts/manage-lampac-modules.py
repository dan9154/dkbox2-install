#!/usr/bin/env python3
"""Safely enable and disable supported Lampac modules on any DKBOX Lampac node."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone


CONFIG = pathlib.Path("/opt/lampac/init.conf")
MODULE_ROOT = pathlib.Path("/opt/lampac/module")
LAMPA_INIT = MODULE_ROOT / "LampaWeb/plugins/lampainit.js"
STATE = pathlib.Path("/var/lib/dkbox2/services/state.json")
SECRETS = pathlib.Path("/var/lib/dkbox2/services/secrets.json")
BACKUPS = pathlib.Path("/root/dkbox-backups/lampac-modules")
POLICY_BEGIN = "    // DKBOX-MODULE-POLICY-BEGIN"
POLICY_END = "    // DKBOX-MODULE-POLICY-END"

CLIENT_PLUGIN_NAMES = {
    "online": ["online"],
    "adult": ["sisi", "startpage"], "torrserver": ["ts"],
    "catalog": ["catalog"], "dlna": ["dlna"], "sync": ["sync", "bookmark", "invc-ws"],
    "timecode": ["timecode"], "tracks": ["tracks"],
    "transcoding": ["transcoding"], "weblog": [], "jacred": [],
    "metadata": ["tmdbproxy", "cubproxy"],
}

MODULES = {
    "metadata": {
        "label": "🖼 Постеры и каталог",
        "description": "TMDB и CUB через эту ноду; без универсального открытого прокси",
        "skip": ["TmdbProxy", "CubProxy"],
        "parents": ["Proxy"],
        "manifests": ["Proxy/TmdbProxy/manifest.json", "Proxy/CubProxy/manifest.json"],
        "probes": ["tmdbproxy.js", "cubproxy.js"],
    },
    "online": {
        "label": "🌐 Онлайн-просмотр",
        "description": "онлайн-балансеры фильмов, сериалов и аниме",
        "skip": [
            "Online", "OnlineAnime", "OnlineENG", "OnlineGEO",
            "OnlinePaid", "OnlineRUS", "OnlineUKR",
        ],
        "manifests": ["Online/manifest.json"],
        "globs": ["Online*/**/manifest.json"],
        "probes": [
            "online.js", "animego", "lite/vidsrc", "lite/kinoflix",
            "filmix", "rezka", "ashdi",
        ],
        "requires": ["metadata"],
    },
    "adult": {
        "label": "🔞 Раздел для взрослых",
        "description": "SISI, NextHUB и взрослые источники",
        "skip": ["SISI", "NextHUB"],
        "manifests": ["SISI/manifest.json", "NextHUB/manifest.json"],
        "probe": "sisi.js",
    },
    "torrserver": {
        "label": "📺 Встроенный TorrServer",
        "description": "просмотр торрентов внутри Lampac",
        "skip": ["TorrServer"], "manifests": ["TorrServer/manifest.json"], "probe": "ts/echo",
        "requires": ["metadata"],
    },
    "catalog": {
        "label": "🗂 Каталог",
        "description": "серверный каталог медиатеки",
        "skip": ["Catalog"], "manifests": ["Catalog/manifest.json"], "probe": "catalog.js",
    },
    "dlna": {
        "label": "📡 DLNA",
        "description": "обнаружение и просмотр в локальной сети",
        "skip": ["DLNA"], "manifests": ["DLNA/manifest.json"], "probe": "dlna.js",
    },
    "jacred": {
        "label": "🔎 JacRed",
        "description": "агрегатор торрент-индексаторов",
        "skip": ["JacRed"], "manifests": ["JacRed/manifest.json"], "probe": "api/v1.0/conf",
    },
    "sync": {
        "label": "🔄 Синхронизация",
        "description": "закладки и история между устройствами",
        "skip": ["Sync"], "manifests": ["Sync/Sync/manifest.json"], "probe": "sync.js",
    },
    "timecode": {
        "label": "🕒 Таймкоды",
        "description": "сохранение позиции просмотра",
        "skip": ["TimeCode"], "manifests": ["Sync/TimeCode/manifest.json"],
        "requires": ["sync"],
        "probe": "timecode.js",
    },
    "tracks": {
        "label": "🎧 Дорожки и субтитры",
        "description": "анализ дорожек через FFprobe",
        "skip": ["Tracks"], "manifests": ["Tracks/manifest.json"], "probe": "tracks.js",
    },
    "transcoding": {
        "label": "🎞 Транскодирование",
        "description": "FFmpeg; может сильно нагружать сервер",
        "skip": ["Transcoding"], "manifests": ["Transcoding/manifest.json"], "probe": "transcoding.js",
    },
    "weblog": {
        "label": "📝 WebLog",
        "description": "диагностический журнал запросов",
        "skip": ["WebLog"], "manifests": ["WebLog/manifest.json"], "probe": "weblog",
    },
}


def load(path: pathlib.Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"некорректный JSON: {path}")
    return value


def atomic_json(path: pathlib.Path, value: dict) -> None:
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


def atomic_text(path: pathlib.Path, value: str) -> None:
    previous = path.stat()
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, previous.st_mode & 0o777)
        if hasattr(os, "chown"):
            os.chown(temporary, previous.st_uid, previous.st_gid)
        os.replace(temporary, path)
    finally:
        pathlib.Path(temporary).unlink(missing_ok=True)


def client_policy_block(enabled: set[str]) -> str:
    disabled_plugins = sorted({
        name for key, names in CLIENT_PLUGIN_NAMES.items() if key not in enabled for name in names
    })
    jacred = "jacred" in enabled
    return "\n".join([
        POLICY_BEGIN,
        *([
            "    // Probe the API, not the web UI root (old clients may cache a 301 there).",
            "    if (!window.dkboxTsProbeInstalled) {",
            "      window.dkboxTsProbeInstalled = true;",
            "      Lampa.Listener.follow('request_before', function(e) {",
            "        var p = e && e.params;",
            "        if (p && !p.post_data && (!p.type || String(p.type).toUpperCase() == 'GET')",
            "            && p.url == '{localhost}/ts') p.url += '/echo';",
            "      });",
            "    }",
        ] if "torrserver" in enabled else []),
        f"    var dkboxDisabledPlugins = {json.dumps(disabled_plugins, ensure_ascii=False)};",
        "    var dkboxPlugins = Lampa.Plugins.get();",
        "    dkboxPlugins.slice().forEach(function(plugin) {",
        "      var url = String((plugin && plugin.url) || '');",
        "      if (dkboxDisabledPlugins.some(function(name) {",
        "        return url.indexOf('/' + name + '.js') >= 0 || url.indexOf('/' + name + '/js/') >= 0;",
        "      })) Lampa.Plugins.remove(url);",
        "    });",
        "    Lampa.Plugins.save();",
        # Do not rely on GeoIP deciding that the user is in RU: clients may
        # arrive through a foreign VPN and still cannot reach the image CDN.
        *(["    Lampa.Storage.set('proxy_tmdb', 'true');"] if "metadata" in enabled else []),
        f"    window.lampa_settings.torrents_use = {'true' if jacred else 'false'};",
        f"    Lampa.Storage.set('parser_use', '{'true' if jacred else 'false'}');",
        f"    Lampa.Storage.set('parse_in_search', '{'true' if jacred else 'false'}');",
        "    Lampa.Storage.set('parser_torrent_type', 'jackett');" if jacred else
        "    Lampa.Storage.set('parser_torrent_type', '');",
        "    Lampa.Storage.set('jackett_url', '{jachost}');" if jacred else
        "    Lampa.Storage.set('jackett_url', '');",
        "    Lampa.Storage.set('jackett_key', '1');" if jacred else
        "    Lampa.Storage.set('jackett_key', '');",
        POLICY_END,
    ])


def configure_client_policy(enabled: set[str]) -> None:
    source = LAMPA_INIT.read_text(encoding="utf-8")
    block = client_policy_block(enabled)
    if POLICY_BEGIN in source and POLICY_END in source:
        start = source.index(POLICY_BEGIN)
        end = source.index(POLICY_END, start) + len(POLICY_END)
        source = source[:start] + block + source[end:]
    else:
        anchor = "    // А плагины"
        if anchor not in source:
            raise RuntimeError("не найдена точка клиентской политики в lampainit.js")
        source = source.replace(anchor, block + "\n\n" + anchor, 1)
    atomic_text(LAMPA_INIT, source)


def client_policy_matches(enabled: set[str]) -> bool:
    try:
        return client_policy_block(enabled) in LAMPA_INIT.read_text(encoding="utf-8")
    except OSError:
        return False


def manifest_paths(spec: dict) -> list[pathlib.Path]:
    result = [MODULE_ROOT / item for item in spec.get("manifests", [])]
    for pattern in spec.get("globs", []):
        result.extend(sorted(MODULE_ROOT.glob(pattern)))
    return list(dict.fromkeys(path for path in result if path.is_file()))


def is_enabled(config: dict, key: str) -> bool:
    spec = MODULES[key]
    if any(not is_enabled(config, dependency) for dependency in spec.get("requires", [])):
        return False
    skipped = set(config.get("BaseModule", {}).get("SkipModules", []))
    if any(name in skipped for name in spec["skip"] + spec.get("parents", [])):
        return False
    paths = manifest_paths(spec)
    if paths and any(not bool(load(path).get("enable", True)) for path in paths):
        return False
    if key == "adult":
        return bool(config.get("sisi", {}).get("enable", False)) and bool(
            config.get("LampaWeb", {}).get("initPlugins", {}).get("sisi", False)
        )
    if key == "torrserver":
        return bool(config.get("LampaWeb", {}).get("initPlugins", {}).get("torrserver", False))
    if key == "metadata":
        flags = config.get("LampaWeb", {}).get("initPlugins", {})
        return bool(flags.get("tmdbProxy") and flags.get("cubProxy"))
    return True


def lampac_code() -> str:
    config = load(CONFIG)
    users = config.get("accsdb", {}).get("users", [])
    user_file = pathlib.Path("/opt/lampac/users.json")
    if not users and user_file.exists():
        users = load(user_file)
    return str(users[0]["id"]) if users else ""


def module_route_states(key: str) -> list[bool]:
    code = lampac_code()
    query = urllib.parse.urlencode({"account_email": code}) if code else ""
    probes = MODULES[key].get("probes") or [MODULES[key]["probe"]]
    states = []
    for probe in probes:
        url = f"http://127.0.0.1:9118/{probe}"
        if query:
            url += "?" + query
        try:
            with urllib.request.urlopen(url, timeout=3) as response:
                states.append(response.status != 404)
        except urllib.error.HTTPError as error:
            # 401/403/5xx still proves that the module route exists. Only 404
            # means Lampac did not load it.
            states.append(error.code != 404)
        except Exception:
            states.append(False)
    return states


def module_route_running(key: str) -> bool:
    return any(module_route_states(key))


def module_route_healthy(key: str, enabled: bool) -> bool:
    states = module_route_states(key)
    if key == "online" and enabled:
        # The primary client plugin must be present and at least one provider
        # group must have a live route. Individual dynamic providers may be
        # unavailable in a particular Lampac release or region.
        return bool(states and states[0] and any(states[1:]))
    return all(states) if enabled else not any(states)


def status() -> dict:
    config = load(CONFIG)
    service = subprocess.run(["systemctl", "is-active", "--quiet", "lampac"], check=False).returncode == 0
    configured = {key for key in MODULES if is_enabled(config, key)}
    policy_ok = client_policy_matches(configured)
    modules = []
    for key, spec in MODULES.items():
        enabled = key in configured
        route_states = module_route_states(key) if service else [False]
        running = any(route_states)
        if key == "online" and enabled:
            route_ok = bool(route_states and route_states[0] and any(route_states[1:]))
        else:
            route_ok = all(route_states) if enabled else not running
        healthy = policy_ok and route_ok
        modules.append({
            "key": key, "label": spec["label"], "description": spec["description"],
            "enabled": enabled, "running": running, "healthy": healthy,
        })
    return {
        "service": service,
        "client_policy": policy_ok,
        "modules": modules,
    }


def backup(paths: list[pathlib.Path]) -> pathlib.Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = BACKUPS / stamp
    suffix = 0
    while target.exists():
        suffix += 1
        target = BACKUPS / f"{stamp}-{suffix}"
    target.mkdir(parents=True, mode=0o700)
    shutil.copy2(CONFIG, target / "init.conf")
    if LAMPA_INIT.exists():
        shutil.copy2(LAMPA_INIT, target / "lampainit.js")
    for path in paths:
        relative = path.relative_to(MODULE_ROOT)
        destination = target / "module" / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)
    return target


def configure(config: dict, enabled: set[str]) -> None:
    base = config.setdefault("BaseModule", {})
    skipped = list(dict.fromkeys(base.get("SkipModules", [])))
    if "metadata" in enabled and "Proxy" in skipped:
        # Opening the parent folder must not implicitly enable its other
        # previously disabled proxy modules (Corseu/CorsMedia/CacheMedia/etc.).
        proxy_root = MODULE_ROOT / "Proxy"
        for manifest in proxy_root.glob("*/manifest.json"):
            if manifest.parent.name not in {"TmdbProxy", "CubProxy"}:
                skipped.append(manifest.parent.name)
        skipped = [item for item in dict.fromkeys(skipped) if item != "Proxy"]
    for key, spec in MODULES.items():
        turn_on = key in enabled
        for name in spec["skip"]:
            if turn_on:
                skipped = [item for item in skipped if item != name]
            elif name not in skipped:
                skipped.append(name)
    base["SkipModules"] = skipped
    plugins = config.setdefault("LampaWeb", {}).setdefault("initPlugins", {})
    plugins["torrserver"] = "torrserver" in enabled
    plugins["sisi"] = "adult" in enabled
    plugins["tmdbProxy"] = "metadata" in enabled
    plugins["cubProxy"] = "metadata" in enabled
    if 'metadata' in enabled:
        # Conservative origin transport; retain an explicit operator choice.
        config.setdefault('tmdb', {}).setdefault('httpversion', 1)
    for key in (
        "online", "catalog", "dlna", "sync", "timecode", "tracks",
        "transcoding", "jacred",
    ):
        plugins[key] = key in enabled
    config.setdefault("sisi", {})["enable"] = "adult" in enabled
    # Restore the provider browser when promoting a minimal cover to media use.
    if enabled & {"online", "adult"}:
        config.setdefault("chromium", {})["enable"] = True


def normalize_selection(enabled: set[str]) -> tuple[set[str], set[str]]:
    """Add mandatory dependencies and report what was added automatically."""
    normalized = set(enabled)
    while True:
        dependencies = {
            dependency
            for key in normalized
            for dependency in MODULES[key].get("requires", [])
        }
        missing = dependencies - normalized
        if not missing:
            return normalized, normalized - enabled
        normalized.update(missing)


def lampac_ready(enabled: set[str]) -> bool:
    try:
        with urllib.request.urlopen("http://127.0.0.1:9118/version?type=hash", timeout=3) as response:
            if response.status >= 500:
                return False
    except Exception:
        return False
    if "torrserver" in enabled:
        import socket
        try:
            with socket.create_connection(("127.0.0.1", 9085), timeout=2):
                pass
        except OSError:
            return False
    return client_policy_matches(enabled) and all(
        module_route_healthy(key, key in enabled) for key in MODULES
    )


def apply(enabled: set[str]) -> dict:
    unknown = enabled - set(MODULES)
    if unknown:
        raise ValueError("неизвестные модули: " + ", ".join(sorted(unknown)))
    if enabled - {'metadata'} and not load(CONFIG).get("accsdb", {}).get("enable", False):
        raise ValueError("Открытая маскировка: дополнительные модули запрещены; сначала настройте закрытый доступ")
    enabled, auto_enabled = normalize_selection(enabled)
    state = load(STATE) if STATE.exists() else {}
    # The state records which public camouflage is selected, but Lampac may be
    # installed first during a safe website-to-Lampac migration. Runtime files
    # are therefore the source of truth for module management.
    if not CONFIG.is_file() or not MODULE_ROOT.is_dir():
        raise ValueError("на этой ноде Lampac не установлен")
    config = load(CONFIG)
    touched = [path for spec in MODULES.values() for path in manifest_paths(spec)]
    originals = {path: load(path) for path in touched}
    original_config = json.loads(json.dumps(config))
    original_client = LAMPA_INIT.read_text(encoding="utf-8")
    snapshot = backup(touched)
    try:
        configure(config, enabled)
        atomic_json(CONFIG, config)
        configure_client_policy(enabled)
        for key, spec in MODULES.items():
            for path in manifest_paths(spec):
                manifest = load(path)
                manifest["enable"] = key in enabled
                atomic_json(path, manifest)
        subprocess.run(["systemctl", "restart", "lampac"], check=True)
        for _ in range(45):
            if lampac_ready(enabled):
                break
            time.sleep(1)
        else:
            raise RuntimeError("Lampac не подтвердил готовность после изменения модулей")
        state["lampac_modules"] = {key: key in enabled for key in MODULES}
        atomic_json(STATE, state)
    except Exception:
        atomic_json(CONFIG, original_config)
        atomic_text(LAMPA_INIT, original_client)
        for path, manifest in originals.items():
            atomic_json(path, manifest)
        subprocess.run(["systemctl", "restart", "lampac"], check=False)
        raise
    result = status()
    result["backup"] = str(snapshot)
    result["auto_enabled"] = sorted(auto_enabled)
    return result


def restart() -> dict:
    config = load(CONFIG)
    enabled = {key for key in MODULES if is_enabled(config, key)}
    subprocess.run(["systemctl", "restart", "lampac"], check=True)
    for _ in range(45):
        if lampac_ready(enabled):
            result = status()
            result["restarted"] = True
            return result
        time.sleep(1)
    raise RuntimeError("Lampac не подтвердил готовность после перезапуска")


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    sub = result.add_subparsers(dest="command", required=True)
    sub.add_parser("status")
    sub.add_parser("restart")
    change = sub.add_parser("apply")
    change.add_argument("--enabled", default="")
    return result


def main() -> int:
    if os.geteuid() != 0:
        raise ValueError("управление модулями Lampac требует root")
    args = parser().parse_args()
    if args.command == "status":
        result = status()
    else:
        from lampac_transaction import locked
        with locked():
            from native_core_update import ensure_idle
            ensure_idle()
            result = restart() if args.command == "restart" else apply({item for item in args.enabled.split(",") if item})
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        print(f"Ошибка: {error}", file=__import__("sys").stderr)
        raise SystemExit(1)
