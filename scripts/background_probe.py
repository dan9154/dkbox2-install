"""Lightweight, read-only gate for known terminal DKBOX recovery receipts."""
import json
from pathlib import Path
import sys

# Non-terminal, unknown, missing fields, and malformed receipts must always
# reach the normal handler. It alone owns locking, deadlines and recovery.
FINAL = {
    'transactions': ('committed', 'rolled_back'),
    'connection-transactions': ('committed', 'rolled_back'),
    'chain-entry': ('committed', 'rolled_back'),
    'relay-exit': ('committed', 'withdrawn'),
    'node-cleanup': ('accepted', 'rolled_back'),
    'dns-enrollment-node': ('accepted', 'rolled_back'),
}


def idle(name, base=Path('/var/lib/dkbox2')):
    try:
        final = FINAL[name]
        root = base/name
        if not root.is_dir() or root.is_symlink():
            return False
        for folder in root.iterdir():
            if folder.is_symlink():
                return False
            if not folder.is_dir():
                continue
            receipt = folder/'state.json'
            if receipt.is_symlink() or receipt.stat().st_size > 256 * 1024:
                return False
            if json.loads(receipt.read_bytes())['state'] not in final:
                return False
        return True
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        return False


if __name__ == '__main__':
    # The systemd wrapper treats only this one explicit status as idle.
    sys.exit(42 if idle(sys.argv[1]) else 0)
