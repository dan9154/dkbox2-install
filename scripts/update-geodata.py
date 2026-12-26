#!/usr/bin/env python3
"""Build verified combined geodata and atomically select a versioned pair."""
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import shutil
import sys
import tempfile
import time
import urllib.request
import uuid

ROOT = Path('/var/lib/dkbox2/geo')
XRAY = '/usr/local/lib/dkbox-xray/xray'
SOURCES = ['runetfreedom/russia-v2ray-rules-dat', 'Loyalsoldier/v2ray-rules-dat']

def fetch(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent':'DKBOX2-geodata'}), timeout=90) as r:
        data = r.read(100*1024*1024+1)
    if len(data)>100*1024*1024: raise ValueError('Oversized asset')
    return data

def defer_scheduled(updater, now):
    # Called under the same lock as runtime_update.apply/accept/rollback.
    # Avoid a background restart during verification and for 15 minutes afterwards.
    for stage in updater.stages():
        if stage['state'] in ('applying', 'awaiting_acceptance', 'rolling_back', 'recovery_needed'):
            return True
        finished = stage.get('accepted') if stage['state']=='committed' else stage.get('restored')
        if finished is not None and 0 <= now - finished < 900:
            return True
    return False


def scheduled_skip():
    # A timer loaded before the upgrade may still have yesterday's timestamp
    # in systemd. Allow the 04:30 UTC timer, its 30 min random delay and
    # up to five minutes for timer coalescing and validation of the new files.
    now = time.time()
    utc = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
    if not (4 * 60 + 30 <= utc.hour * 60 + utc.minute < 5 * 60 + 5):
        reason = 'outside_daily_window'
    else:
        from runtime_update import Updater
        if not defer_scheduled(Updater(), now):
            return False
        reason = 'runtime_update'
    print(json.dumps({'deferred':reason,'retry':'next_daily_timer','service_restarted':False}))
    return True


def main(scheduled=False):
    if scheduled:
        from native_core_update import config_lock
        with config_lock():
            if scheduled_skip():
                return
    ROOT.mkdir(parents=True, exist_ok=True, mode=0o755)
    ROOT.parent.chmod(0o751)
    ROOT.chmod(0o755)
    with (ROOT/'.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            td=Path(td)
            manifest=[]
            for i,source in enumerate(SOURCES):
                release=json.loads(fetch('https://api.github.com/repos/'+source+'/releases/latest'))
                assets={a['name']:a['browser_download_url'] for a in release['assets']}
                for name in ['geosite.dat','geoip.dat']:
                    data=fetch(assets[name]);digest=fetch(assets[name+'.sha256sum']).decode().split()[0]
                    if not re.fullmatch('[a-fA-F0-9]{64}',digest) or hashlib.sha256(data).hexdigest()!=digest.lower():
                        raise ValueError('Checksum mismatch: '+source+'/'+name)
                    if len(data)<100000:raise ValueError('Undersized asset')
                    (td/f'{i}-{name}').write_bytes(data)
                    manifest.append({'source':source,'release':release['tag_name'],'file':name,'sha256':digest})
            output=td/'merged';output.mkdir()
            for name in ['geosite.dat','geoip.dat']:
                subprocess.run(['python3',str(Path(__file__).with_name('merge-geodata.py')),'--kind',name[:-4],'--primary',str(td/('0-'+name)),'--secondary',str(td/('1-'+name)),'--output',str(output/name)],check=True,capture_output=True)
            from client_policy import profile
            from node_config import load_node
            policy=profile(load_node()['address'])
            domains=sorted({x for k in ['DirectSites','ProxySites','BlockSites'] for x in policy[k] if x.startswith('geosite:')})
            ips=sorted({x for k in ['DirectIp','ProxyIp'] for x in policy[k] if x.startswith('geoip:')})
            cfg={'outbounds':[{'tag':'direct','protocol':'freedom'}],'routing':{'rules':[{'type':'field','domain':domains,'outboundTag':'direct'},{'type':'field','ip':ips,'outboundTag':'direct'}]}}
            check=td/'check.json';check.write_text(json.dumps(cfg))
            env={**os.environ,'XRAY_LOCATION_ASSET':str(output)}
            subprocess.run([XRAY,'run','-test','-c',str(check)],check=True,env=env,capture_output=True)
            live=Path('/etc/dkbox-xray/server.json')
            if live.exists():subprocess.run([XRAY,'run','-test','-c',str(live)],check=True,env=env,capture_output=True)
            for name in ['geosite.dat','geoip.dat']:
                (output/(name+'.sha256')).write_text(hashlib.sha256((output/name).read_bytes()).hexdigest()+'\n')
                (output/(name+'.sha256sum')).write_text(hashlib.sha256((output/name).read_bytes()).hexdigest()+'  '+name+'\n')
            (output/'sources.json').write_text(json.dumps(manifest,indent=2))
            current=ROOT/'current'
            if current.is_symlink() and all(hashlib.sha256((current/n).read_bytes()).digest()==hashlib.sha256((output/n).read_bytes()).digest() for n in ['geosite.dat','geoip.dat']):
                print(json.dumps({'unchanged':True,'service_restarted':False}));return
            import geodata_transaction as transaction
            from native_core_update import config_lock
            with config_lock():
                # Check again under the write lock after the slow network/build step.
                if scheduled and scheduled_skip():
                    return
                version=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S')+'-'+uuid.uuid4().hex[:8]
                dest=ROOT/version;output.rename(dest)
                dest.chmod(0o755)
                for p in dest.iterdir():p.chmod(0o644)
                result=transaction.apply(version)
            previous=result.get('previous')
            print(json.dumps({**result,'sources':SOURCES,'validated_categories':len(domains)+len(ips)}))
            versions=sorted(p for p in ROOT.iterdir() if p.is_dir() and not p.is_symlink() and re.fullmatch(r'\d{8}T\d{6}(?:-[a-f0-9]{8})?',p.name))
            for p in versions[:-3]:
                if p.name not in [version,previous] and p.resolve().parent==ROOT.resolve():shutil.rmtree(p)

if __name__=='__main__':main(scheduled='--scheduled' in sys.argv[1:])
