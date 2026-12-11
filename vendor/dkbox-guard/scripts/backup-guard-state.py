#!/usr/bin/env python3
"""Snapshot durable Guard state, excluding rollback jobs and test fixtures."""
import argparse
import pathlib
import shutil
import sqlite3
from contextlib import closing

FILES = (
    'rule-settings.json', 'automation-settings.json', 'rule-state.json',
    'offenders.json', 'temporary-bans.json', 'web-reputation-state.json',
    'enforcement.json', 'events.jsonl', 'decision-history.jsonl', 'retention.json',
)


def snapshot(source: pathlib.Path, destination: pathlib.Path) -> None:
    if not source.is_dir():
        return
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in FILES:
        path = source / name
        if path.is_file() and not path.is_symlink():
            shutil.copy2(path, destination / name)
    # Lists are reproducible; fetch them again. Do not restore stale cursors,
    # cached health checks, confirmation tickets or pending rollback actions.
    database = source / 'statistics.sqlite3'
    if database.is_file():
        with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True, timeout=15)) as src:
            with closing(sqlite3.connect(destination / database.name)) as dst:
                src.backup(dst)
                dst.execute('PRAGMA journal_mode=DELETE')
                if dst.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
                    raise RuntimeError('Guard statistics backup failed integrity check')
        (destination / database.name).chmod(0o600)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=pathlib.Path, default=pathlib.Path('/var/lib/dkbox-guard'))
    parser.add_argument('--destination', type=pathlib.Path, required=True)
    args = parser.parse_args()
    snapshot(args.source.resolve(), args.destination.resolve())
