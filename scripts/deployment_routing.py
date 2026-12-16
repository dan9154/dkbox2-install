"""Standard routing rules with optional per-installation overrides."""
import copy
import json
import os
from pathlib import Path

DEFAULTS = json.loads((Path(__file__).resolve().parents[1] /
                      'config/routing-policy.defaults.json').read_text(encoding='utf-8'))


def routing_policy(root=None):
    credential=Path(os.environ['CREDENTIALS_DIRECTORY'])/'routing-policy.json' if root is None and os.environ.get('CREDENTIALS_DIRECTORY') else None
    root = Path(root) if root is not None else Path(__file__).resolve().parents[1]
    path = root / 'config/private-routing-policy.json'
    if credential is not None and credential.exists():path=credential
    if not path.exists():
        return copy.deepcopy(DEFAULTS)
    value = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(value, dict) or set(value) != set(DEFAULTS):
        raise ValueError('Invalid explicit routing policy')
    for rows in value.values():
        if not isinstance(rows, list) or len(rows) > 10000 or any(
            not isinstance(row, str) or not row or any(ord(c) < 32 for c in row) for row in rows
        ):
            raise ValueError('Invalid routing entries')
    return value
