#!/usr/bin/env python3
"""Apply reviewed domain mapping with old SNI retained and real traffic checks.

Server preparation and subscription publication are separate, ordered steps.
No DNS deletion or old certificate retirement is performed by this command.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import time
import urllib.request
import uuid
import native_transaction as tx
from domain_transition import hostname, node_candidate, replace_names, server_candidate

ROOT=Path('/opt/dkbox2')
BASE=Path('/var/backups/dkbox2/domain-publication')
PROFILES=['pilot-client.json','xhttp-client.json','xhttp-reality-client.json','ws-client.json','grpc-client.json','mlkem-client.json']
AUX={
    'warp-tests':('/var/lib/dkbox-warp-tests/config.json','dkbox-warp-tests',[
        'cascade-warp-test-ru-youtube-client.json','cascade-warp-test-de-youtube-client.json','cascade-warp-test-both-client.json']),
    'warp-interhop':('/var/lib/dkbox2/warp-interhop-tests/config.json','dkbox-warp-interhop-tests',[
        'cascade-warp-test-interhop-warp-client.json','cascade-warp-test-interhop-direct-client.json'])}


def load_probe():
    spec=importlib.util.spec_from_file_location('host_probe',ROOT/'scripts/probe-profile-host.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module.probe


def probe_ready(probe,*args,**kwargs):
    # A running Xray process is not proof that its AUTO observatory has selected
    # an outbound. Give that process time to become ready without restarting it.
    for attempt in range(4):
        try:return {**probe(*args,**kwargs),'attempts':attempt+1}
        except (ValueError,OSError):
            if attempt==3:raise
            time.sleep(2)


def request(path):
    req=urllib.request.Request('http://127.0.0.1:2097'+path+'?format=json',headers={'User-Agent':'Incy/4'})
    with urllib.request.urlopen(req,timeout=15) as response:
        value=json.load(response)
        if not isinstance(value,list):raise ValueError('Invalid subscription response')
        return value


def subscriptions():
    owner=json.loads(Path('/etc/dkbox-xray/subscription.json').read_text())
    paths=[owner['path']]
    registry=Path('/var/lib/dkbox2/users/registry.json')
    if registry.exists():paths.extend(u['path'] for u in json.loads(registry.read_text())['users'] if u['enabled'])
    return {path:request(path) for path in paths}


def rollback(folder):
    meta=json.loads((folder/'state.json').read_text())
    if meta['state'] in ('committed','rolled_back'):return
    # Check every file before restoring any, so an unrelated operation wins.
    for row in meta['files']:
        if tx.digest(Path(row['path']).read_bytes()) not in (row['before'],row['after']):raise ValueError('Publication rollback conflict')
        if tx.digest((folder/row['backup']).read_bytes())!=row['before']:raise ValueError('Damaged backup')
    for row in meta['files']:
        path=Path(row['path']);tx.atomic(path,(folder/row['backup']).read_bytes(),path.stat())
    unit=meta.get('unit','dkbox2-subscription')
    if unit not in ['dkbox2-subscription',*[v[1] for v in AUX.values()]]:raise ValueError('Unknown recovery service')
    tx.run(['systemctl','restart',unit])
    meta['state']='rolled_back';tx.atomic(folder/'state.json',json.dumps(meta).encode())


def publish(mapping,zone):
    from native_core_update import ensure_idle
    from node_config import validate_node
    ensure_idle()
    baseline=subscriptions()
    registry=Path('/var/lib/dkbox2/users/registry.json')
    registry_before=registry.read_bytes() if registry.exists() else None
    paths=list((ROOT/'config').glob('*.json'))+list(Path('/etc/dkbox-xray').glob('*-client.json'))
    dns_node=Path('/etc/dkbox2-dns/node.json')
    if dns_node.exists():paths.append(dns_node)
    paths.extend(Path('/var/lib/dkbox2/warp-interhop-tests').glob('*-client.json'))
    changes=[]
    for path in paths:
        original=path.read_bytes();value=json.loads(original)
        if path.parent==ROOT/'config' or path==dns_node:
            if not isinstance(value,dict) or not {'node','site','own_zones','ipv4'}<=set(value):continue
            updated=node_candidate(value,mapping,zone);validate_node(updated)
        else:updated=replace_names(value,mapping)
        if updated!=value:changes.append((path,original,(json.dumps(updated,ensure_ascii=False,indent=2)+'\n').encode()))
    if not changes:return {'changed':False}
    folder=BASE/uuid.uuid4().hex;folder.mkdir(parents=True,mode=0o700)
    meta={'state':'prepared','files':[]}
    for index,(path,before,after) in enumerate(changes):
        name=str(index)+'.json';tx.atomic(folder/name,before)
        meta['files'].append({'path':str(path),'backup':name,'before':tx.digest(before),'after':tx.digest(after)})
    tx.atomic(folder/'state.json',json.dumps(meta).encode())
    unit='dkbox-domain-publication-'+folder.name
    tx.run(['systemd-run','--unit='+unit,'--on-active=5m','--timer-property=AccuracySec=1s','/usr/bin/python3',str(Path(__file__).resolve()),'recover','--receipt',folder.name])
    tx.run(['systemctl','is-active','--quiet',unit+'.timer'])
    try:
        for path,before,after in changes:
            if path.read_bytes()!=before:raise ValueError('Concurrent configuration change')
            tx.atomic(path,after,path.stat())
        tx.run(['systemctl','restart','dkbox2-subscription']);time.sleep(1)
        after=subscriptions()
        if set(after)!=set(baseline):raise ValueError('Subscription keys changed')
        # Compare UUIDs, routing and transport settings. Only reviewed names and
        # the additional own-zone exception may differ.
        def normalized(value):
            value=replace_names(value,mapping)
            for profile in value:
                for rule in profile.get('routing',{}).get('rules',[]):
                    if 'domain' in rule:rule['domain']=[v for v in rule['domain'] if v!='domain:'+zone]
            return value
        for path in baseline:
            if normalized(baseline[path])!=normalized(after[path]):raise ValueError('Unexpected subscription change')
        if registry.exists() and registry.read_bytes()!=registry_before:raise ValueError('User registry changed')
        meta.update(state='committed',subscriptions_checked=len(after),profiles_checked=sum(map(len,after.values())))
        tx.atomic(folder/'state.json',json.dumps(meta).encode());tx.run(['systemctl','stop',unit+'.timer'])
        return {k:v for k,v in meta.items() if k!='files'}|{'changed_files':len(changes),'backup':str(folder),'registry_unchanged':True}
    except BaseException:
        if meta['state']!='committed':rollback(folder)
        raise


def auxiliary(mapping,name):
    from native_core_update import ensure_idle
    ensure_idle()
    path,service,profiles=AUX[name];path=Path(path)
    original=path.read_bytes();candidate=server_candidate(json.loads(original),mapping)
    if candidate==json.loads(original):return {'changed':False,'service':service}
    probe=load_probe()
    for profile in profiles:probe_ready(probe,Path('/etc/dkbox-xray')/profile)
    data=(json.dumps(candidate,ensure_ascii=False,indent=2)+'\n').encode()
    folder=BASE/uuid.uuid4().hex;folder.mkdir(parents=True,mode=0o700)
    tx.atomic(folder/'before.json',original);tx.atomic(folder/'after.json',data);tx.validate('xray',folder/'after.json')
    meta={'state':'prepared','unit':service,'files':[{'path':str(path),'backup':'before.json','before':tx.digest(original),'after':tx.digest(data)}]}
    tx.atomic(folder/'state.json',json.dumps(meta).encode())
    timer='dkbox-domain-aux-'+folder.name
    tx.run(['systemd-run','--unit='+timer,'--on-active=5m','--timer-property=AccuracySec=1s','/usr/bin/python3',str(Path(__file__).resolve()),'recover','--receipt',folder.name])
    tx.run(['systemctl','is-active','--quiet',timer+'.timer'])
    try:
        if path.read_bytes()!=original:raise ValueError('Concurrent auxiliary change')
        tx.atomic(path,data,path.stat());tx.run(['systemctl','restart',service]);tx.run(['systemctl','is-active','--quiet',service])
        checks=[probe_ready(probe,Path('/etc/dkbox-xray')/profile) for profile in profiles]
        if path.read_bytes()!=data:raise ValueError('Auxiliary state changed during validation')
        meta.update(state='committed',checks=checks);tx.atomic(folder/'state.json',json.dumps(meta).encode())
        tx.run(['systemctl','stop',timer+'.timer'])
        return {'service':service,'changed':True,'checks':checks,'backup':str(folder)}
    except BaseException:
        if meta['state']!='committed':rollback(folder)
        raise


def enable(mapping,zone,probe_url):
    path=Path('/etc/dkbox-xray/server.json');original=path.read_bytes();before=json.loads(original)
    candidate=server_candidate(before,mapping)
    for rule in candidate.get('routing',{}).get('rules',[]):
        domains=rule.get('domain',[])
        if any('domain:'+old in domains for old in mapping if '.' in old):
            additions=[replace_names(v,mapping) for v in domains]
            rule['domain']=list(dict.fromkeys(domains+additions))
    node=json.loads((ROOT/'config/node.json').read_text());new=mapping.get(node['site'],node['site'])
    probe=load_probe();baseline=probe(Path('/etc/dkbox-xray/pilot-client.json'),url=probe_url)
    activate=tx.activate;checks=[]
    def checked_activate(kind):
        activate(kind)
        if json.loads(path.read_text())!=candidate:return # recovery of old state
        for name in PROFILES:
            client=Path('/etc/dkbox-xray')/name
            if client.exists():checks.append(probe(client,new,url=probe_url))
        checks.append(probe(Path('/etc/dkbox-xray/pilot-client.json'),url=probe_url))
    tx.activate=checked_activate
    try:result=tx.apply('xray',candidate,tx.digest(original))
    finally:tx.activate=activate
    return {**result,'old_client_before':baseline,'traffic_checks':checks}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['prepare','enable','publish','recover','aux'])
    p.add_argument('--plan',type=Path);p.add_argument('--receipt');p.add_argument('--probe-url',default='https://www.cloudflare.com/cdn-cgi/trace')
    p.add_argument('--service',choices=list(AUX))
    a=p.parse_args()
    if os.geteuid()!=0:raise ValueError('Root required')
    import fcntl
    with open('/run/dkbox-domain-stage.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if a.action=='recover':
            if not a.receipt or len(a.receipt)!=32 or any(c not in '0123456789abcdef' for c in a.receipt):raise ValueError('Invalid receipt')
            rollback(BASE/a.receipt);return
        plan=json.loads(a.plan.read_text());mapping=plan['mapping'];zone=hostname(plan['new_zone'])
        if not mapping or len(mapping)>32:raise ValueError('Invalid mapping')
        for old,new in mapping.items():hostname(old);hostname(new)
        if a.action=='prepare':
            original=json.loads(Path('/etc/dkbox-xray/server.json').read_text());candidate=server_candidate(original,mapping)
            import tempfile
            with tempfile.TemporaryDirectory() as name:
                path=Path(name)/'candidate.json';tx.atomic(path,json.dumps(candidate).encode());tx.validate('xray',path)
            result={'configuration_valid':True,'changes_required':candidate!=original}
        elif a.action=='enable':result=enable(mapping,zone,a.probe_url)
        elif a.action=='aux':
            if not a.service:raise ValueError('Auxiliary service required')
            result=auxiliary(mapping,a.service)
        else:result=publish(mapping,zone)
        print(json.dumps(result,ensure_ascii=False))


if __name__=='__main__':main()
