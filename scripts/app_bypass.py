"""Explicit per-installation Android bypass list; never infer owner choices."""
import json
from pathlib import Path
import re


def validate(packages):
    if not isinstance(packages, list) or len(packages) > 1024:
        raise ValueError('Invalid Android bypass list')
    if any(not isinstance(p, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+', p) for p in packages):
        raise ValueError('Invalid Android package name')
    if len(set(packages)) != len(packages):
        raise ValueError('Duplicate Android package name')
    return list(packages)


def load(root):
    path = Path(root) / 'config/android-bypass-packages.json'
    if not path.exists():
        return []
    value = json.loads(path.read_text(encoding='utf-8'))
    return validate(value['packages'])
