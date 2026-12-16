"""Primary coordinator for independently authenticated managed cascades.

Exit reservation precedes entry publication. Each side has durable recovery;
uncertain replies are reconciled by operation ID, never retried as a new issue.
Only newly managed profiles are owned; existing users and relays are untouched.
"""
import json
import os
from pathlib import Path
import subprocess
import time
import uuid
from contextlib import contextmanager
import connection_policy as policy
import native_connections as native
import native_transaction as tx
import relay_model as model
from node_config import load_node

BASE=Path('/var/lib/dkbox2/relay-management')
ROLE=Path('/etc/dkbox2/management.json')
SSH=Path('/etc/dkbox2/peers/ssh_config')
USERS=Path('/var/lib/dkbox2/users')


def folder(token):return BASE/model.operation(token)
def read(token):return json.loads((folder(token)/'state.json').read_text())
def save(token,state):tx.atomic(folder(token)/'state.json',json.dumps(state).encode())


@contextmanager
def locked():
    import fcntl
    if json.loads(ROLE.read_text())['role']!='primary':raise ValueError('Primary node required')
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700);BASE.chmod(0o700)
    USERS.mkdir(parents=True,exist_ok=True,mode=0o750)
    with (USERS/'.lock').open('a') as users,(BASE/'.lock').open('a') as operation:
        fcntl.flock(users,fcntl.LOCK_EX);fcntl.flock(operation,fcntl.LOCK_EX);yield


def peers():
    from management_ui import peer_nodes
    return peer_nodes(SSH)


def call(peer,request):
    if peer not in peers():raise ValueError('Register the node management channel first')
    result=subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=8','-F',str(SSH),'dkbox2-'+peer,'relay'],input=json.dumps(request),text=True,capture_output=True,timeout=150)
    if result.returncode:raise RuntimeError('Relay node did not confirm operation')
    if len(result.stdout)>65536:raise RuntimeError('Relay response too large')
    data=json.loads(result.stdout)
    if data.get('ok') is not True:raise RuntimeError('Relay node refused operation')
    return data


def local_transaction(state):
    if state.get('local_transaction'):return state['local_transaction']
    if state['intent']=='create':
        matches=[]
        for p in native.BASE.glob('*/profile.after'):
            profile=json.loads(p.read_bytes())
            if profile.get('managed_route',{}).get('relay',{}).get('operation')==state['operation']:matches.append(p.parent.name)
        if len(matches)>1:raise ValueError('Ambiguous entry transaction; manual recovery required')
        return matches[0] if matches else None
    # A removal receipt is identified by its exact prior profile, not just its
    # reusable name. No newer operation can be mistaken for this removal.
    matches=[]
    for p in native.BASE.glob('*/state.json'):
        meta=json.loads(p.read_bytes())
        if meta['name']==state['name'] and meta['action']=='remove' and meta['before']['profile']==state['profile_hash'] and p.stat().st_mtime>=state['created']:
            matches.append(p.parent.name)
    if len(matches)>1:raise ValueError('Ambiguous removal; manual recovery required')
    return matches[0] if matches else None


def public(state):
    return {k:state[k] for k in ('operation','intent','name','peer','family','state','deadline','local_transaction') if k in state}


def history():return [public(json.loads(p.read_text())) for p in sorted(BASE.glob('*/state.json'))]
def pending():return [r for r in history() if r['state'] not in ('committed','rolled_back','removed')]


def inventory(peer=None):
    node=load_node(required=True);catalog=policy.load_catalog(native.CONFIG);config=json.loads((native.CONFIG/'server.json').read_bytes())
    result={'primary':json.loads(ROLE.read_text())['role']=='primary','peers':peers(),'sources':[{**s,'label':policy.source_label(catalog[s['id']],node)} for s in policy.sources(config,catalog,node)],'operations':history(),
            'managed':[{'id':c['managed_route']['id'],'label':policy.managed_title(c)} for c in catalog.values() if c.get('managed_route',{}).get('relay')]}
    if peer:
        data=call(peer,{'action':'inventory'})
        if data['node']!=peer:raise ValueError('Registered peer identity mismatch')
        result['exit']=data
    return result


def create(name,source,peer,exit_source,family,ipv6=None):
    with locked():
        policy.identifier(name)
        from chain_management import pending as chain_pending
        if pending() or chain_pending():raise ValueError('Recover or accept the pending relay or chain operation first')
        from native_core_update import ensure_idle
        ensure_idle()
        info=inventory(peer);node=load_node(required=True)
        if source not in {s['id'] for s in info['sources']} or exit_source not in {s['id'] for s in info['exit']['sources']}:raise ValueError('Choose registered entry and exit transports')
        if family not in ('v4','v6','auto') or (family!='v4' and ipv6 not in info['exit']['ipv6']):raise ValueError('Select an available address family')
        if family=='v4' and ipv6 is not None:raise ValueError('IPv4 route must not select IPv6')
        catalog=policy.load_catalog(native.CONFIG)
        if policy.profile_id(name) in catalog:raise ValueError('Existing profile is protected')
        expected=native.snapshot(name);config=json.loads((native.CONFIG/'server.json').read_bytes())
        token=uuid.uuid4().hex;folder(token).mkdir(mode=0o700)
        state={'operation':token,'intent':'create','name':name,'peer':peer,'family':family,'state':'preparing','created':time.time(),'deadline':time.time()+480}
        save(token,state)
        try:
            call(peer,{'action':'prepare','operation':token,'entry':node['node'],'source':exit_source,'ipv6':ipv6})
            reply=call(peer,{'action':'offer','operation':token});offer=reply['offer']
            if offer['exit']!=peer or offer['operation']!=token or offer['profile']['dial_ipv4']!=info['exit']['ipv4'] or offer.get('ipv6')!=ipv6:raise ValueError('Exit offer does not match previewed node')
            if family=='v4' and len(info['exit']['ipv6'])==1:
                offer=dict(offer,ipv6=info['exit']['ipv6'][0])
            updated,profile=model.compose(config,catalog,node,name,source,offer,family)
            if time.time()+330>=reply['deadline']:raise ValueError('Exit lease has insufficient time for acceptance')
            local=native.apply(name,updated,profile,expected)
            state.update(state='awaiting_acceptance',local_transaction=local['id'],deadline=local['deadline']);save(token,state)
        except BaseException:
            try:recover(token)
            except Exception:pass
            raise
        return {**public(state),'external_test_required':True,'existing_users_unchanged':True,'exit_owner_credential_reused':False}


def recover(token):
    state=read(token)
    if state['state'] in ('committed','rolled_back','removed'):return public(state)
    local=local_transaction(state)
    if local:
        receipt=native.read(local)
        if receipt['state']=='committed':
            if state['intent']=='create':
                remote=call(state['peer'],{'action':'status','operation':state['operation']})
                if remote['state']!='committed':raise ValueError('Entry accepted but exit not confirmed; inspect both nodes')
                state['state']='committed'
            else:
                call(state['peer'],{'action':'withdraw','operation':state['exit_operation']});state['state']='removed'
            save(token,state);return public(state)
        native.rollback(local)
    if state['intent']=='create':call(state['peer'],{'action':'withdraw','operation':state['operation']})
    state['state']='rolled_back';save(token,state);return public(state)


def accept(token,external_tested):
    if external_tested is not True:raise ValueError('Test the new profile and unchanged subscriptions externally first')
    with locked():
        state=read(token)
        if state['state']!='awaiting_acceptance' or state['deadline']<=time.time():raise ValueError('Acceptance window closed')
        local=local_transaction(state)
        if not local:raise ValueError('Entry transaction unavailable')
        try:
            if state['intent']=='create':call(state['peer'],{'action':'accept','operation':state['operation']})
            native.accept(local,True)
            # Committed entry publication is authoritative even if stopping its
            # redundant timer lost a reply. Recovery reconciles that receipt.
            return recover(token)
        except BaseException:
            try:recover(token)
            except Exception:pass
            raise


def remove(name):
    with locked():
        from chain_management import pending as chain_pending
        if pending() or chain_pending():raise ValueError('Finish the pending relay or chain operation first')
        catalog=policy.load_catalog(native.CONFIG);profile=catalog.get(policy.profile_id(name),{})
        relay=profile.get('managed_route',{}).get('relay')
        if not relay:raise ValueError('Only dedicated managed cascades can be removed here')
        registry=json.loads((USERS/'registry.json').read_bytes()) if (USERS/'registry.json').exists() else {'users':[]}
        original=json.loads((native.CONFIG/'server.json').read_bytes());expected=native.snapshot(name)
        updated=policy.remove(original,catalog,registry,name,allow_relay=True)
        updated=model.detach(updated,profile['managed_route'])
        token=uuid.uuid4().hex;folder(token).mkdir(mode=0o700)
        state={'operation':token,'intent':'remove','name':name,'peer':relay['exit'],'exit_operation':relay['operation'],'state':'preparing','created':time.time(),'deadline':time.time()+300,'profile_hash':expected['profile']}
        save(token,state)
        try:
            result=native.apply(name,updated,None,expected)
            state.update(state='awaiting_acceptance',local_transaction=result['id'],deadline=result['deadline']);save(token,state)
        except BaseException:
            try:recover(token)
            except Exception:pass
            raise
        return public(state)


def recover_due():
    results=[]
    with locked():
        for item in pending():
            if item['deadline']>time.time():continue
            try:results.append(recover(item['operation']))
            except Exception:results.append({'operation':item['operation'],'state':'recovery_needed'})
    return results
