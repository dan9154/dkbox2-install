#!/usr/bin/env python3
"""Apply queued Guard exceptions for signed, registered DKBOX nodes."""

from __future__ import annotations

try:
    import fcntl
except ImportError:  # Windows unit tests; deployed worker runs on Linux.
    fcntl = None
import importlib.util
import ipaddress
import json
import pathlib
import subprocess
from datetime import datetime, timezone


MANAGER_SOURCE = pathlib.Path('/opt/dkbox-infra/scripts/manage-node-registry.py')
RUNTIME = pathlib.Path('/var/lib/dkbox-installer')
QUEUE = RUNTIME / 'guard-peer-queue.json'
LOCK = RUNTIME / 'guard-peer-queue.lock'
STATUS = RUNTIME / 'guard-peer-sync-status.json'
POLICY = pathlib.Path('/etc/dkbox-guard/policy.json')
LINK = RUNTIME / 'primary-link.json'
HELPER = pathlib.Path('/usr/local/lib/dkbox-guard/guard-peer-exceptions.py')


def manager():
    spec = importlib.util.spec_from_file_location('dkbox_guard_peer_registry', MANAGER_SOURCE)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def approved(job: dict, records: list[dict]) -> bool:
    try:
        address = str(ipaddress.ip_address(job['ipv4']))
        if not ipaddress.ip_address(address).is_global:
            return False
        return any(
            record.get('id') == job.get('node_id') and record.get('ipv4') == address
            and record.get('enabled', True) and record.get('source') == 'one-time-enrollment'
            and bool((record.get('identity') or {}).get('public_key'))
            for record in records
        )
    except (KeyError, TypeError, ValueError):
        return False


def read_queue(owner) -> list[dict]:
    if not QUEUE.is_file():
        return []
    value = owner.load_object(QUEUE)
    if value.get('schema_version') != 1 or not isinstance(value.get('nodes'), list) or len(value['nodes']) > 100:
        raise ValueError('неверная очередь исключений Guard')
    return value['nodes']


def execute(job: dict) -> bool:
    if not HELPER.is_file():
        return False
    try:
        result = subprocess.run(
            ['/usr/bin/python3', str(HELPER), 'sync', '--peer-ip', job['ipv4']],
            capture_output=True, text=True, timeout=70, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def missing_registered_peers(records, policy):
    trusted = set(policy.get('trusted', {}).get('management_cidrs', []))
    jobs = []
    for record in records:
        job = {'node_id': record.get('id'), 'ipv4': record.get('ipv4')}
        if approved(job, records) and job['ipv4'] + '/32' not in trusted:
            jobs.append(job)
    return jobs


def process() -> dict:
    owner = manager()
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    policy = owner.load_object(POLICY) if POLICY.is_file() else {}
    if policy.get('node', {}).get('role') == 'dkbox-additional':
        link = owner.load_object(LINK) if LINK.is_file() else {}
        address = link.get('primary_ipv4')
        valid = bool(link.get('identity_fingerprint') and link.get('node_id'))
        try:
            valid = valid and ipaddress.ip_address(address).version == 4 and ipaddress.ip_address(address).is_global
        except (TypeError, ValueError):
            valid = False
        result = {'state': 'configured' if valid and execute({'ipv4': address}) else 'pending'}
        report = {'schema_version': 1, 'checked_at': datetime.now(timezone.utc).isoformat(),
                  'results': [result], 'remaining': int(result['state'] != 'configured')}
        owner.atomic_json(STATUS, report)
        return report
    records = owner.read_registry().get('nodes', [])
    with LOCK.open('a') as lock:
        if fcntl is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        queued = read_queue(owner)
        pairs = {(j.get('node_id'), j.get('ipv4')) for j in queued if isinstance(j, dict)}
        queued.extend(j for j in missing_registered_peers(records, policy) if (j['node_id'], j['ipv4']) not in pairs)
        owner.atomic_json(QUEUE, {'schema_version': 1, 'nodes': queued})
        pending = queued[:3]
    results = []
    for job in pending:
        valid = isinstance(job, dict) and approved(job, records)
        state = 'configured' if valid and execute(job) else 'pending' if valid else 'rejected'
        results.append({'node_id': str(job.get('node_id', '')) if isinstance(job, dict) else '',
                        'ipv4': str(job.get('ipv4', '')) if isinstance(job, dict) else '',
                        'state': state})
    with LOCK.open('a') as lock:
        if fcntl is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        current = read_queue(owner)
        completed = {(row['node_id'], row['ipv4']) for row in results
                     if row['state'] in {'configured', 'rejected'}}
        remaining = [job for job in current if not isinstance(job, dict) or
                     (job.get('node_id'), job.get('ipv4')) not in completed]
        owner.atomic_json(QUEUE, {'schema_version': 1, 'nodes': remaining})
    report = {'schema_version': 1, 'checked_at': datetime.now(timezone.utc).isoformat(),
              'results': results, 'remaining': len(remaining)}
    owner.atomic_json(STATUS, report)
    return report


if __name__ == '__main__':
    print(json.dumps(process(), ensure_ascii=False))
