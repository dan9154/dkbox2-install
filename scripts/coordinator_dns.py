"""Keep transferred coordinator DNS data separate from a node's own publisher.

Systemd's credential-backed publisher retains its local owner configuration.
Coordinator commands and the replica exporter use the transferred namespace.
No fallback to local owner keys is allowed after that namespace exists.
"""
import os
from pathlib import Path

DIRECTORY = Path('/var/lib/dkbox2/users/coordinator-dns')
FILES = {
    'var/lib/dkbox2/users/dns-keys.json': 'keys.json',
    'var/lib/dkbox2/users/client-dns.json': 'policy.json',
    'etc/dkbox2/client-dns-base.json': 'base.json',
}


def path(original):
    original = Path(original)
    if not os.environ.get('CREDENTIALS_DIRECTORY') and DIRECTORY.is_dir():
        name = FILES.get(original.as_posix().lstrip('/'))
        if name:return DIRECTORY / name
    return original


def copies(relative, root):
    """Node retirement/enrollment must update local and coordinator policies."""
    result=[relative]
    if relative in FILES:
        candidate='var/lib/dkbox2/users/coordinator-dns/'+FILES[relative]
        if (Path(root)/candidate).exists():result.append(candidate)
    return result
