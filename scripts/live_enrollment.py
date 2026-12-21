"""Add or withdraw one personal VLESS account without a core restart.

The persisted node config and the compiled runtime have different routing.
Derive each independently from its own templates. The entry journal records
intent before the first API call and may replay either direction.
"""
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import ingress_meter as meter
import native_transaction as tx
import user_registry as registry


def toggle(before, after):
    return bool(before and before['enabled']) != bool(after and after['enabled'])


def operation(before, after, catalog):
    if not toggle(before,after):
        return None
    adding=bool(after and after['enabled'])
    active=after if adding else before
    user=copy.deepcopy(active)
    user['assignments']={k:v for k,v in active['assignments'].items() if k in catalog}
    if not user['assignments'] or user['id']=='owner':
        raise ValueError('Missing personal entry')
    registry.validate(dict(version=1,users=[user]))
    addresses={catalog[k]['address'] for k in user['assignments']}
    address,=addresses
    return dict(add=adding,user=user,address=address,
                catalog={k:{'address':address,'uuid':catalog[k]['uuid']} for k in user['assignments']})


def fingerprint(config):
    return meter.digest(json.dumps(config,sort_keys=True))


def states(config, change):
    """Both documents are reconstructed, so retries cannot absorb alien changes."""
    from cluster_users import canonical_config
    user=change['user']
    empty=registry.candidate(config,dict(user,enabled=False),change['catalog'],change['address'])
    full=registry.candidate(empty,user,change['catalog'],change['address'])
    if canonical_config(config)==canonical_config(full):
        # Keep original user order and the matching meter digest on withdrawal.
        full=config
    elif canonical_config(config)!=canonical_config(empty):
        raise ValueError('Personal routes or credentials differ from the template')
    return empty,full


def roster(group):
    result={}
    for client in group['settings']['clients']:
        label=client.get('email','').lower()
        if label in result:
            raise ValueError('Duplicate inbound label')
        result[label]=(client['id'],client.get('flow',''),client.get('level',0))
    return result


def changes(empty,full,user):
    owner=meter.digest(user['id'])
    requested={v:'user-'+owner[:24]+'-'+meter.digest(k)[:16]+'@dkbox'
               for k,v in user['assignments'].items()}
    targets={}
    for a,b in zip(empty['inbounds'],full['inbounds'],strict=True):
        if a==b:
            continue
        tag=b['tag']
        if (b['protocol']!='vless' or not re.fullmatch('[a-zA-Z0-9._-]{1,100}',tag) or tag in targets):
            raise ValueError('Unsupported entry for online provisioning')
        clients=b['settings']['clients'][len(a['settings']['clients']):]
        for client in clients:
            if (client.get('email')!=requested.pop(client['id']) or
                    set(client)-{'email','id','flow','level'} or client.get('level',0)!=0):
                raise ValueError('Unsupported personal account')
        targets[tag]=(roster(a),roster(b),clients)
    if requested or not targets:
        raise ValueError('Incomplete personal credential set')
    return targets


def plan(manifest,empty,full,user,adding):
    if manifest['config'] not in (fingerprint(empty),fingerprint(full)):
        raise ValueError('Unexpected meter configuration')
    result=copy.deepcopy(manifest)
    owner=meter.digest(user['id'])
    for ident in user['assignments'].values():
        key=meter.digest(ident)
        if key in result['plan'] and result['plan'][key]!=owner:
            raise ValueError('Incorrect traffic owner')
        if adding:
            result['plan'][key]=owner
        else:
            result['plan'].pop(key,None)
    target=full if adding else empty
    if result['plan']:
        meter.bind(target,result['plan'])
    result['config']=fingerprint(target)
    return result


def api(live,command,*args):
    # Reload of a populated GeoSite/GeoIP table can take tens of seconds.
    # A client deadline does not guarantee that the server cancelled the reload.
    limit=90 if command=='adrules' else 4
    p=subprocess.run([live.binary,'api',command,'--server=127.0.0.1:10095',f'-timeout={limit}',*args],
                     env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'),
                     capture_output=True,timeout=limit+4)
    if p.returncode:
        raise ValueError('Local routing API unavailable')
    return p.stdout.decode()


def verify_rules(live,routing):
    actual=json.loads(api(live,'lsrules')).get('rules',[])
    expected=[(r.get('ruleTag',''),r.get('outboundTag','')) for r in routing['rules']]
    if [(r.get('ruleTag',''),r.get('tag','')) for r in actual]!=expected:
        raise ValueError('Active restrictions or unreviewed route changes')


def override(live,tag):
    raw=api(live,'bi',tag)
    header,sep,rest=raw.partition('- Selecting Override:')
    selection,split,_=rest.partition('- Selects:')
    values=selection.strip().split()
    if not sep or not split or not values or values[0]!='1' or len(values)>2:
        raise ValueError('Cannot verify current exit')
    return values[1] if len(values)==2 else None


def routes(live,routing):
    # Reuse the same ordered routing transaction as IP seats. Do not discard
    # a dynamic denial, or choose a default exit over an operator override.
    choices={}
    for b in routing.get('balancers',[]):
        tag=b['tag']
        selected=override(live,tag)
        if selected:
            choices[tag]=selected
    with tempfile.TemporaryDirectory(dir=live.runtime.parent) as tmp:
        path=Path(tmp)/'routing.json'
        tx.atomic(path,json.dumps(dict(routing=routing)).encode())
        verify_rules(live,routing)
        try:
            api(live,'adrules',str(path))
        finally:
            for tag,selected in choices.items():
                if not override(live,tag):
                    api(live,'bo','-b',tag,selected)
                    if override(live,tag)!=selected:
                        raise ValueError('Exit restoration not confirmed')
    verify_rules(live,routing)


def sync(live,change,*,reverse=False,prepare=False):
    from cluster_users import canonical_config
    adding=change['add']!=reverse
    epoch,runtime=live.running()
    raw=live.runtime.read_bytes()
    services=runtime.get('api',{})
    if (live.runtime.is_symlink() or json.loads(raw)!=runtime or
            services.get('listen')!='127.0.0.1:10095' or 'HandlerService' not in services.get('services',())):
        raise ValueError('Локальное управление Xray недоступно. Перезапуск запрещён.')
    empty,full=states(runtime,change)
    desired,source=(full,empty) if adding else (empty,full)
    targets=changes(empty,full,change['user'])
    if prepare and canonical_config(source)!=canonical_config(runtime):
        raise ValueError('Entry already changed')
    reroute=empty['routing']!=full['routing']
    if reroute:
        if 'RoutingService' not in services.get('services',()):
            raise ValueError('Local routing unavailable')
        verify_rules(live,runtime['routing'])
    for tag,(base,all_users,clients) in targets.items():
        current=live.roster(tag)
        if (not base.items()<=current.items()<=all_users.items()
                or (prepare and current!=(base if adding else all_users))):
            raise ValueError('Active users differ from the reviewed entry')
    if live.manifest is not None:
        if live.manifest.is_symlink():
            raise ValueError('Invalid meter path')
        manifest=live.manifest.read_bytes()
        record=json.loads(manifest)
        if prepare and record['config']!=fingerprint(runtime):
            raise ValueError('Traffic accounting out of sync')
        updated=plan(record,empty,full,change['user'],adding)
    if prepare:
        return
    if live.running()[0]!=epoch:
        raise ValueError('Core changed during enrollment')
    # Never accept a credential until all of its routing constraints exist.
    if adding and reroute:
        routes(live,full['routing'])
    for tag,(base,all_users,clients) in targets.items():
        for client in clients:
            name=client['email']
            current=live.roster(tag)
            if not base.items()<=current.items()<=all_users.items():
                raise ValueError('Concurrent user change')
            if adding and name not in current:
                live.put(tag,client)
            elif not adding and name in current:
                live.api('rmu','-tag='+tag,name)
        if live.roster(tag)!=(all_users if adding else base):
            raise ValueError('Personal change not confirmed by Xray')
    if not adding and reroute:
        routes(live,empty['routing'])
    if live.running()[0]!=epoch or live.runtime.read_bytes()!=raw:
        raise ValueError('Core changed before persistence')
    if desired!=runtime:
        tx.atomic(live.runtime,json.dumps(desired,separators=(',',':')).encode(),live.runtime.stat())
    if live.manifest is not None:
        if live.manifest.is_symlink() or json.loads(live.manifest.read_bytes())!=record:
            raise ValueError('Traffic accounting changed')
        tx.atomic(live.manifest,json.dumps(updated).encode(),live.manifest.stat())
