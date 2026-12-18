"""DNS-01 contributions for a delegated zone, signed independently by each issuer."""
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature


def issue(zone, key, value, now):
    if not re.fullmatch('[a-zA-Z0-9_-]{43}', value):
        raise ValueError('Bad DNS challenge')
    text=f'{now}.{value}'
    sig=key.sign((zone+' '+text).encode())
    return text+'.'+base64.urlsafe_b64encode(sig).decode()


def accept(zone, public, record, now):
    stamp,value,sig=record.split('.')
    if not re.fullmatch('[a-zA-Z0-9_-]{43}',value) or not -30<=now-int(stamp)<=600:
        raise ValueError('Invalid or expired challenge')
    key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
    key.verify(base64.b64decode(sig,altchars=b'-_',validate=True),f'{zone} {stamp}.{value}'.encode())
    return value


def lookup(server, name):
    r=subprocess.run(['dig','@'+server,name,'TXT','+tcp','+short','+tries=1','+time=2'],
                     capture_output=True,text=True,timeout=4)
    if r.returncode:raise ValueError('DNS not reachable')
    return [s.strip('"') for s in r.stdout.splitlines() if s.startswith('"')]


def records(config, now):
    zone=config['zone']
    def fetch(peer):
        try:
            if peer['node']==config['local']:
                entries=[Path(config['challenge']).read_text().strip()]
            else:
                entries=lookup(peer['ip'],'_proof.'+zone)
            if len(entries)!=1:return None
            raw=entries[0]
            value=accept(zone,peer['public'],raw,now)
            return (raw if peer['node']==config['local'] else '',value)
        except (ValueError,InvalidSignature,OSError,subprocess.TimeoutExpired):
            return None
    lines=[]
    with ThreadPoolExecutor(max_workers=5) as pool:
        for record in pool.map(fetch,config['issuers']):
            if not record:continue
            local,value=record
            if local:lines.append(f'_proof 10 IN TXT "{local}"')
            lines.append(f'_acme-challenge 10 IN TXT "{value}"')
    return sorted(set(lines))


def hook(config,action):
    domain=os.environ['CERTBOT_DOMAIN']
    if domain!=config['zone']:raise ValueError('Unrelated hostname')
    challenge=os.environ['CERTBOT_VALIDATION']
    path=Path(config['challenge'])
    if action=='cleanup':
        if path.exists() and path.read_text().split('.')[1]==challenge:path.unlink()
        return
    if action!='auth':raise ValueError('Invalid hook')
    key=Ed25519PrivateKey.from_private_bytes(Path(config['signing_key']).read_bytes())
    raw=issue(domain,key,challenge,int(time.time()))
    if path.exists() and int(time.time())-int(path.read_text().split('.')[0])<600:
        raise ValueError('Another active authorization')
    tmp=path.with_suffix('.next')
    tmp.write_text(raw)
    tmp.chmod(0o644)
    tmp.replace(path)
    name='_acme-challenge.'+domain
    servers=[p['ip'] for p in config['issuers']]
    deadline=time.monotonic()+360
    try:
        while time.monotonic()<deadline:
            time.sleep(5)
            try:
                if all(challenge in lookup(ip,name) for ip in servers):
                    time.sleep(35)
                    return
            except (ValueError,subprocess.TimeoutExpired):
                continue
        raise TimeoutError('Challenge propagation failed')
    except BaseException:
        if path.exists() and path.read_text()==raw:path.unlink()
        raise


if __name__=='__main__':
    hook(json.loads(Path(sys.argv[1]).read_text()),sys.argv[2])
