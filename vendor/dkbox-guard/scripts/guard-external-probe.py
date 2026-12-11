#!/usr/bin/env python3
"""Measure a target from another node; never run this on the target itself."""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import ssl
import time
from datetime import datetime, timezone


def observer_address(target: ipaddress._BaseAddress) -> str:
    family = socket.AF_INET6 if target.version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as route:
        route.connect((str(target), 443))
        return str(ipaddress.ip_address(route.getsockname()[0]))


def probe(target: str, port: int, timeout: float, tls_host: str = '') -> dict:
    address = ipaddress.ip_address(target)
    if not 1 <= port <= 65535:
        raise ValueError('port must be between 1 and 65535')
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    start = time.monotonic()
    row = {'port': port, 'protocol': 'tcp', 'state': 'unknown',
           'tls': 'not-tested'}
    try:
        with socket.socket(family, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect((str(address), port))
            row['state'] = 'reachable'
            row['latency_ms'] = round((time.monotonic() - start) * 1000)
            if tls_host:
                context = ssl.create_default_context()
                with context.wrap_socket(connection, server_hostname=tls_host) as secure:
                    row['tls'] = 'verified'
                    row['tls_version'] = secure.version()
                    row['tls_host'] = tls_host
    except (OSError, ssl.SSLError) as error:
        if row['state'] == 'reachable':
            row['tls'] = 'failed'
        elif isinstance(error, ConnectionRefusedError):
            row['state'] = 'refused'
        elif isinstance(error, TimeoutError):
            row['state'] = 'timeout'
        else:
            row['state'] = 'error'
        row['detail'] = str(error)[:160]
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description='Check a DKBOX node from an independent host')
    parser.add_argument('--target', required=True, help='Target IPv4 or IPv6 address')
    parser.add_argument('--observer', required=True, help='Name of this observer node')
    parser.add_argument('--port', type=int, action='append', required=True)
    parser.add_argument('--tls-host', default='', help='Expected HTTPS certificate name')
    parser.add_argument('--tls-port', type=int, default=443)
    parser.add_argument('--timeout', type=float, default=4.0)
    args = parser.parse_args()
    try:
        target = ipaddress.ip_address(args.target)
    except ValueError:
        parser.error('target must be an IPv4 or IPv6 address')
    if not args.observer or len(args.observer) > 64:
        parser.error('observer name must be 1-64 characters')
    if not 0.5 <= args.timeout <= 10:
        parser.error('timeout must be between 0.5 and 10 seconds')
    if any(not 1 <= port <= 65535 for port in args.port):
        parser.error('ports must be between 1 and 65535')
    try:
        observer_ip = observer_address(target)
    except OSError as error:
        parser.error(f'cannot find a route to the target: {error}')
    if observer_ip == str(target):
        parser.error('observer and target are the same address')
    checks = [probe(str(target), port, args.timeout,
                    args.tls_host if port == args.tls_port else '')
              for port in sorted(set(args.port))]
    print(json.dumps({'schema_version': 1, 'checked_at': datetime.now(timezone.utc).isoformat(),
                      'observer': args.observer, 'observer_ip': observer_ip,
                      'target': str(target), 'checks': checks}, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
