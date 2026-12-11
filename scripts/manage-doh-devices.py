#!/usr/bin/env python3
"""Manage independent router/phone DoH keys with durable Nginx rollback."""
import argparse
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import time
import uuid
from native_transaction import atomic, digest
from doh_devices import change, device_id, inventory, parse
from node_config import load_node

MAP=Path('/etc/nginx/conf.d/00-dkbox2-dns.conf')
REGISTRY=Path('/var/lib/dkbox2/dns-devices/registry.json')
BASE=REGISTRY.parent/'transactions'
QUERY=bytes.fromhex('abcd01000001000000000000076578616d706c6503636f6d0000010001')


def run(*args):return subprocess.run(args,check=True,capture_output=True,timeout=60)


def registry():return json.loads(REGISTRY.read_text()) if REGISTRY.exists() else {'version':1,'devices':{}}


def snapshot():return {'map':digest(MAP.read_bytes()),'registry':digest(REGISTRY.read_bytes()) if REGISTRY.exists() else None}


def probe_once(key,expected=200):
    # Verify the site's real certificate, bypassing external DNS and Xray entirely.
    node=load_node(required=True);host=node['site']
    with socket.create_connection(('127.0.0.1',8443),timeout=15) as raw:
        with ssl.create_default_context().wrap_socket(raw,server_hostname=host) as stream:
            headers=('POST /resolve/'+key+' HTTP/1.1\r\nHost: '+host+'\r\nContent-Type: application/dns-message\r\nContent-Length: '+str(len(QUERY))+'\r\nConnection: close\r\n\r\n').encode()
            stream.sendall(headers+QUERY);response=http.client.HTTPResponse(stream);response.begin();body=response.read(65536)
            if response.status!=expected:raise RuntimeError('DoH access check: expected '+str(expected)+', received '+str(response.status))
            if expected==200 and (len(body)<12 or body[:2]!=QUERY[:2] or not body[2]&128 or body[3]&15):raise RuntimeError('DoH response verification failed')


def probe(key,expected=200):
    # Nginx reload acknowledges the master before new workers become ready.
    # Each attempt opens a new connection, so old keep-alive workers cannot mask
    # successful revocation. Keep retries bounded; failure still rolls back.
    for attempt in range(3):
        try:return probe_once(key,expected)
        except (RuntimeError,OSError,http.client.HTTPException):
            if attempt==2:raise
            time.sleep(.5)


def rollback(identifier):
    if not isinstance(identifier,str) or not __import__('re').fullmatch('[a-f0-9]{32}',identifier):raise ValueError('Invalid transaction')
    folder=BASE/identifier;state=json.loads((folder/'state.json').read_text())
    if state['state'] in ('committed','rolled_back'):return state
    current=snapshot()
    for name in current:
        if current[name] not in (state['before'][name],state['after'][name]):raise RuntimeError('DNS key files changed outside transaction; refusing stale restore')
    atomic(MAP,(folder/'map.before').read_bytes(),MAP.stat())
    if state['before']['registry'] is None:REGISTRY.unlink(missing_ok=True)
    else:atomic(REGISTRY,(folder/'registry.before').read_bytes())
    run('nginx','-t');run('systemctl','reload','nginx')
    if snapshot()!=state['before']:raise RuntimeError('Restored DNS key files differ')
    state['state']='rolled_back';atomic(folder/'state.json',json.dumps(state).encode());return state


def apply(action,identifier):
    device_id(identifier)
    before=snapshot();old_map=MAP.read_text();old_registry=registry()
    key=None if action=='revoke' else secrets.token_hex(32)
    text,updated=change(old_map,old_registry,action,identifier,key)
    folder=BASE/uuid.uuid4().hex;folder.mkdir(mode=0o700)
    atomic(folder/'map.before',MAP.read_bytes())
    if REGISTRY.exists():atomic(folder/'registry.before',REGISTRY.read_bytes())
    data=json.dumps(updated).encode();state={'state':'prepared','before':before,'after':{'map':digest(text.encode()),'registry':digest(data)}}
    atomic(folder/'state.json',json.dumps(state).encode());timer='dkbox2-doh-device-'+folder.name
    run('systemd-run','--unit='+timer,'--on-active=5m','/usr/bin/python3',str(Path(__file__).resolve()),'rollback','--id',folder.name)
    try:
        atomic(MAP,text.encode(),MAP.stat());atomic(REGISTRY,data)
        run('nginx','-t');run('systemctl','reload','nginx')
        if key:probe(key)
        if action in ('rotate','revoke'):probe(old_registry['devices'][identifier],403)
        probe('invalid',403)
        if snapshot()!=state['after']:raise RuntimeError('Key files changed during apply')
        state['state']='committed';atomic(folder/'state.json',json.dumps(state).encode())
        run('systemctl','stop',timer+'.timer')
    except BaseException:
        if state['state']!='committed':rollback(folder.name)
        raise RuntimeError('DoH device operation failed; inspect local transaction state') from None
    return {'id':identifier,'action':action,'verified':True,'transaction':folder.name,'scope':'this node only','secret_not_printed':True}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['list','issue','rotate','revoke','access','rollback']);p.add_argument('--id');a=p.parse_args()
    if os.geteuid()!=0:raise PermissionError('root required')
    os.umask(0o077);BASE.mkdir(parents=True,exist_ok=True,mode=0o700);REGISTRY.parent.chmod(0o700)
    with (REGISTRY.parent/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if a.action=='list':result=inventory(MAP.read_text(),registry())
        elif a.action=='rollback':result=rollback(a.id)
        elif a.action=='access':
            device_id(a.id);owned=registry()['devices'];keys,_=parse(MAP.read_text())
            if a.id not in owned or keys.get(a.id)!=owned[a.id]:raise ValueError('Managed device not found or changed')
            if not sys.stdout.isatty():raise ValueError('Display the private URL only in an interactive operator console')
            node=load_node(required=True)
            host=node.get('dns_host',node['address'])
            print('DoH: https://'+host+'/resolve/'+owned[a.id])
            print('DoT: '+host+' · порт 853 · публичный, без этого ключа')
            print('Этот DoH-ключ действует только на выбранной ноде. В системном «Частном DNS» Android используется DoT, а не URL DoH.')
            return
        else:result=apply(a.action,a.id)
    print(json.dumps(result,ensure_ascii=False))


if __name__=='__main__':main()
