#!/usr/bin/python3
"""Publish only the public DNS-01 challenge; the observer handles DNS."""
import json,os,re,sys,time
from pathlib import Path
from urllib.request import urlopen

def main():
    domain=os.environ['CERTBOT_DOMAIN']
    delegated=Path('/etc/dkbox2/orbit-zone/zone.json')
    if delegated.exists():
        config=json.loads(delegated.read_text())
        if config['zone']==domain:
            from subscription_zone_acme import hook
            os.environ['PATH']='/opt/dkbox-orbit/runtime/usr/bin:/usr/bin:/bin'
            os.environ['LD_LIBRARY_PATH']='/opt/dkbox-orbit/runtime/usr/lib/'+os.uname().machine+'-linux-gnu'
            return hook(config,sys.argv[1])
    value=os.environ['CERTBOT_VALIDATION']
    if not re.fullmatch('[a-z0-9.-]{3,253}',domain) or not re.fullmatch('[A-Za-z0-9_-]{43}',value):
        raise ValueError('Unexpected DNS-01 challenge')
    path=Path('/var/lib/dkbox2-acme')/domain
    if sys.argv[1]=='cleanup':
        if path.exists() and path.read_text()==value:
            path.unlink()
        return
    if sys.argv[1]!='auth':
        raise ValueError('Unknown action')
    tmp=path.with_suffix('.tmp')
    tmp.write_text(value)
    tmp.chmod(0o644)
    tmp.replace(path)
    name='_acme-challenge.'+domain
    for _ in range(50):
        time.sleep(6)
        try:
            with urlopen('https://dns.google/resolve?name='+name+'&type=TXT',timeout=4) as resp:
                data=json.load(resp)
            if any(r['type']==16 and r['data'].strip('"')==value for r in data.get('Answer',[])):
                time.sleep(15)
                return
        except (OSError,ValueError):
            pass
    raise RuntimeError('DNS-01 propagation not confirmed')

if __name__=='__main__':
    main()
