"""Run certbot only for the isolated pilot, with an isolated nginx deploy hook."""
import json
import os
from pathlib import Path
import ssl
import socket
import subprocess
import sys
import time

BASE = Path(__file__).resolve().parent


def reload_pilot(domain):
    live = BASE / 'certs' / 'live' / domain
    if Path(os.environ['RENEWED_LINEAGE']) != live:
        raise ValueError('Unexpected certificate lineage')
    cert = live / 'fullchain.pem'
    subprocess.run(['openssl','x509','-in',cert,'-noout','-checkhost',domain,
                    '-checkend','86400'],check=True)
    subprocess.run(['nginx','-t','-p',str(BASE)+'/', '-c',BASE/'test.conf'],check=True)
    subprocess.run(['systemctl','kill','--kill-whom=main','-s','HUP',
                    'dkbox-https-pilot.service'],check=True)
    expected = ssl.PEM_cert_to_DER_cert((live/'cert.pem').read_text())
    for _ in range(10):
        time.sleep(1)
        with socket.create_connection(('127.0.0.1',8449),timeout=4) as conn:
            with ssl.create_default_context().wrap_socket(conn, server_hostname=domain) as tls:
                if tls.getpeercert(binary_form=True) == expected:
                    return
    raise RuntimeError('HTTPS did not load new certificate')


if __name__ == '__main__':
    domain = json.loads((BASE/'pilot.json').read_text())['zone']
    if sys.argv[1:] == ['deploy']:
        reload_pilot(domain)
    elif sys.argv[1:] == ['renew']:
        cmd = ['certbot','--config-dir',BASE/'certs','--work-dir',BASE/'certwork',
               '--logs-dir',BASE/'certlogs','--non-interactive','--no-directory-hooks',
               'renew','--cert-name',domain,'--no-random-sleep-on-renew',
               '--deploy-hook',f'/usr/bin/python3 {Path(__file__).resolve()} deploy']
        subprocess.run(cmd,check=True,timeout=900)
    else:
        sys.exit(2)
