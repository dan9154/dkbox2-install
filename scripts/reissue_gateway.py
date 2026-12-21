"""Narrow, socket-activated endpoint for the shared HTTPS subscription site.

Nginx supplies only four allowlisted headers and a buffered, bounded POST.
Only the credential digest crosses the coordinator channel with the PIN.
No shell arguments, request logs, redirects, retries or user-supplied node ids.
"""
from contextlib import closing
import json
from pathlib import Path
import socket
import sqlite3

import cluster_menu as menu
import reissue_page as page

FRONT = Path('/etc/nginx/conf.d/29-dkbox2-subscription.conf')
SOCKET = Path('/run/dkbox2-reissue.sock')
PATH = '/_dkbox/key'


def enabled():
    return SOCKET.is_socket() and 'location = '+PATH+' {' in FRONT.read_text()


def origin():
    from subscription_replica_export import replica_geo_host
    node = json.loads(Path('/opt/dkbox2/config/node.json').read_bytes())
    host = replica_geo_host(node, FRONT)
    if not host or not enabled():
        raise ValueError('Inactive site')
    return 'https://' + host


def eligible(c, link):
    # Reject missing links and pages without an issued PIN before SSH.
    with closing(sqlite3.connect(Path(c['database']).as_uri()+'?mode=ro', uri=True, timeout=1)) as db:
        item = db.execute('select response from subscription_responses where path_hash=?',(link,)).fetchone()
    return bool(item and 'id="rekey"' in json.loads(item[0])['variants']['page']['body'])


def coordinate(c, sender, epoch, data):
    page.validate(data)
    status = menu.local(c, 'status')
    state = status['state']
    if (type(epoch) is not int or epoch != state['epoch'] or status['frozen']
            or sender not in state['members'] or c['node'] != state['primary']):
        raise ValueError('Coordinator changed')
    if not eligible(c, data['link']):
        return {}
    # Re-check under the writer fence in propose/confirm. A stale snapshot
    # or a pending recovery must never authorize a second substitution.
    return page.exchange(data)


def forward(c, data):
    page.validate(data)
    if not eligible(c, data['link']):
        return {}
    status = menu.local(c, 'status')
    state = status['state']
    primary = state['primary']
    if status['frozen'] or c['node'] not in state['members'] or primary not in state['members']:
        raise ValueError('Unavailable')
    if primary == c['node']:
        result = coordinate(c, primary, state['epoch'], data)
    else:
        from cluster_transfer_rpc import Remote
        result = Remote(c, primary).self_reissue(state['epoch'], data)
    if result == {}:
        return {}
    if 'pin' in data:
        if not isinstance(result,dict) or set(result) != {'suffix','proof','seconds'} or result['seconds'] != 600:
            raise ValueError('Invalid proposal')
        page.validate(dict(link=data['link'], suffix=result['suffix'], proof=result['proof']))
        return result
    if result != {'committed':True}:
        raise ValueError('Unconfirmed')
    return {'committed':True}


def receive(stream):
    if stream.readline(100) not in (b'POST /_dkbox/key HTTP/1.0\r\n', b'POST /_dkbox/key HTTP/1.1\r\n'):
        raise ValueError('Invalid request')
    headers = {}
    for _ in range(16):
        line = stream.readline(512)
        if line == b'\r\n':
            break
        if not line.endswith(b'\r\n'):
            raise ValueError('Invalid header')
        key, value = line[:-2].decode('ascii').split(':',1)
        key = key.strip().lower()
        if key in headers or key == 'transfer-encoding':
            raise ValueError('Unexpected header')
        headers[key] = value.strip()
    else:
        raise ValueError('Too many headers')
    size = int(headers['content-length'])
    if not 1 <= size <= 512:
        raise ValueError('Bad length')
    body = stream.read(size)
    if len(body) != size:
        raise ValueError('Truncated body')
    fields = {k:headers[k.lower()] for k in ('Origin','Sec-Fetch-Site','Content-Type','X-DKBOX-Action')}
    return page.command(origin(), 'POST', fields, body)


def serve(conn):
    conn.settimeout(5)
    try:
        with conn.makefile('rb') as stream:
            data = receive(stream)
    except Exception:
        status, result = '400 Bad Request', {}
    else:
        try:
            result = forward(menu.settings(), data)
            status = '200 OK' if result else '403 Forbidden'
        except Exception:
            status, result = '503 Service Unavailable', {}
    body = json.dumps(result, separators=(',',':')).encode()
    conn.sendall(('HTTP/1.0 '+status+'\r\nCache-Control: no-store\r\nContent-Type: application/json\r\n'
                  'X-Content-Type-Options: nosniff\r\nConnection: close\r\nContent-Length: '+
                  str(len(body))+'\r\n\r\n').encode()+body)


if __name__ == '__main__':
    with socket.socket(fileno=0) as conn:
        if conn.family != socket.AF_UNIX or conn.getsockname() != str(SOCKET):
            raise SystemExit(1)
        serve(conn)
