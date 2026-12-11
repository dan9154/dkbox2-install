#!/usr/bin/env python3
"""Verified official Xray release downloader; no service management."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request
import zipfile


LATEST_API = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
RELEASE_ROOT = "https://github.com/XTLS/Xray-core/releases/download"
VERSION_RE = re.compile(r"^v?\d+(?:\.\d+){2,3}$")
MAX_ARCHIVE = 100 * 1024 * 1024
MAX_BINARY = 80 * 1024 * 1024


def architecture(machine: str | None = None) -> tuple[str, str]:
    value = (machine or platform.machine()).lower()
    mapping = {
        "x86_64": ("64", "xray-linux-amd64"), "amd64": ("64", "xray-linux-amd64"),
        "aarch64": ("arm64-v8a", "xray-linux-arm64"), "arm64": ("arm64-v8a", "xray-linux-arm64"),
        "i386": ("32", "xray-linux-386"), "i686": ("32", "xray-linux-386"),
    }
    if value not in mapping:
        raise ValueError(f"неподдерживаемая архитектура: {value}")
    return mapping[value]


def fetch(url: str, limit: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "dkbox-infra-xray-updater"})
    with urllib.request.urlopen(request, timeout=60) as response:
        if getattr(response, "length", None) and response.length > limit:
            raise ValueError(f"файл превышает предел {limit} байт")
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"файл превышает предел {limit} байт")
    return data


def latest_version() -> str:
    value = json.loads(fetch(LATEST_API, 2 * 1024 * 1024))
    tag = str(value.get("tag_name", "")).strip()
    return normalize_version(tag)


def normalize_version(value: str) -> str:
    value = value.strip()
    if value == "latest":
        return latest_version()
    if not VERSION_RE.fullmatch(value):
        raise ValueError("версия Xray должна иметь вид v25.10.15 или latest")
    return value if value.startswith("v") else "v" + value


def digest_from_sidecar(raw: bytes) -> str:
    for line in raw.decode("utf-8", errors="strict").splitlines():
        if line.strip().startswith("SHA2-256="):
            value = line.split("=", 1)[1].strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", value):
                return value
            raise ValueError("официальный SHA2-256 имеет неверный формат")
    raise ValueError("в официальном .dgst отсутствует SHA2-256")


def current_version(binary: pathlib.Path) -> str:
    result = subprocess.run([str(binary), "version"], check=True, capture_output=True, text=True, timeout=15)
    first = result.stdout.splitlines()[0] if result.stdout.splitlines() else ""
    match = re.search(r"Xray\s+([vV]?\d+(?:\.\d+){2,3})", first)
    return match.group(1) if match else first.strip() or "неизвестна"


def prepare_candidate(version: str, directory: pathlib.Path) -> pathlib.Path:
    archive_name, target_name = architecture()
    asset = f"Xray-linux-{archive_name}.zip"
    url = f"{RELEASE_ROOT}/{version}/{asset}"
    archive = fetch(url, MAX_ARCHIVE)
    expected = digest_from_sidecar(fetch(url + ".dgst", 64 * 1024))
    observed = hashlib.sha256(archive).hexdigest()
    if observed != expected:
        raise ValueError("SHA-256 архива Xray не совпадает с официальной контрольной суммой")
    archive_path = directory / asset
    archive_path.write_bytes(archive)
    with zipfile.ZipFile(archive_path) as package:
        info = package.getinfo("xray")
        if info.file_size > MAX_BINARY:
            raise ValueError("бинарный файл Xray слишком велик")
        candidate = directory / target_name
        with package.open(info) as source, candidate.open("wb") as destination:
            shutil.copyfileobj(source, destination)
    candidate.chmod(0o755)
    return candidate
