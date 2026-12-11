#!/usr/bin/env python3
"""Read-only local HTTP probe through DKBOX's trusted PROXY protocol listener."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import ssl


def probe(host: str, source_ip: str, *, port: int = 1443) -> int:
    address = ipaddress.ip_address(source_ip)
    if address.version != 4:
        raise ValueError('This probe currently supports IPv4 source addresses only')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,251}[A-Za-z0-9]', host):
        raise ValueError('A DNS hostname is required')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(['http/1.1'])
    with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
        raw.settimeout(5)
        raw.sendall(f'PROXY TCP4 {address} 127.0.0.1 40123 {port}\r\n'.encode('ascii'))
        with context.wrap_socket(raw, server_hostname=host) as secure:
            request = (f'GET /__dkbox_guard_probe__ HTTP/1.1\r\nHost: {host}\r\n'
                       'Connection: close\r\n\r\n')
            secure.sendall(request.encode('ascii'))
            first_line = bytearray()
            while len(first_line) < 128 and not first_line.endswith(b'\n'):
                chunk = secure.recv(1)
                if not chunk:
                    break
                first_line.extend(chunk)
    words = first_line.decode('ascii', errors='replace').split()
    if len(words) < 2 or not words[0].startswith('HTTP/') or not words[1].isdigit():
        raise RuntimeError('Nginx did not return an HTTP status line')
    return int(words[1])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', required=True)
    parser.add_argument('--banned-ip', required=True)
    parser.add_argument('--control-ip', default='198.18.0.10')
    parser.add_argument('--port', type=int, default=1443)
    args = parser.parse_args()
    banned = probe(args.host, args.banned_ip, port=args.port)
    control = probe(args.host, args.control_ip, port=args.port)
    print(json.dumps({'host': args.host, 'banned_ip': args.banned_ip,
                      'banned_http_status': banned, 'control_ip': args.control_ip,
                      'control_http_status': control,
                      'verified': banned == 403 and control != 403}))
    return 0 if banned == 403 and control != 403 else 1


if __name__ == '__main__':
    raise SystemExit(main())
