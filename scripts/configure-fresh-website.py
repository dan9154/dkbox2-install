#!/usr/bin/env python3
"""Publish the selected ordinary site only inside a fresh installation."""
import os
from pathlib import Path
import socket
import subprocess
import urllib.request
import install_safety
from cover_website import render
from fresh_website import configure,PORT
from native_transaction import atomic
from node_config import load_node


def main():
    if os.geteuid()!=0 or install_safety.active() is None:raise ValueError('Fresh installation required')
    node=load_node(required=True)
    cover=Path('/etc/nginx/conf.d/dkbox-local-cover.conf')
    old=cover.read_bytes();html=render(node['cover_website'])
    candidate=configure(old.decode(),node)
    root=Path('/var/www/dkbox2-cover')
    if root.exists() or root.is_symlink():raise ValueError('Existing website protected')
    with socket.socket() as sock:sock.bind(('127.0.0.1',PORT))
    backup=install_safety.RECEIPT.parent/'website-original.conf'
    with backup.open('xb') as f:f.write(old)
    backup.chmod(0o600)
    root.mkdir(mode=0o755,parents=True)
    (root/'index.html').write_bytes(html);(root/'index.html').chmod(0o644)
    try:
        atomic(cover,candidate.encode())
        subprocess.run(['nginx','-t'],check=True,capture_output=True,timeout=30)
        subprocess.run(['systemctl','reload','nginx'],check=True,capture_output=True,timeout=30)
        with urllib.request.urlopen('http://127.0.0.1:'+str(PORT)+'/',timeout=10) as response:
            if response.status!=200 or response.read()!=html:raise ValueError('Website verification failed')
    except BaseException:
        atomic(cover,old)
        subprocess.run(['nginx','-t'],check=True,capture_output=True,timeout=30)
        subprocess.run(['systemctl','reload','nginx'],check=True,capture_output=True,timeout=30)
        raise
    print('Ordinary website verified; Lampac and transport locations preserved')


if __name__=='__main__':main()
