"""Two-phase enrollment for ordinary two-node cascades.

No server config travels over the peer channel. Each node composes its
candidate locally. Only an accepted batch may write subscription credentials.
"""
from pathlib import Path
import ipaddress
import subprocess
import json
from contextlib import nullcontext
import time
import uuid

import chain_entry as entry
import chain_management as chains
import chain_model
import connection_policy as policy
import native_connections as native
import native_transaction as tx
import relay_exit as relay
import relay_model
from node_config import load_node

BASE = Path('/var/lib/dkbox2/cascade-candidates')
DECISIONS = Path('/var/lib/dkbox2/cascade-decisions')
LIMIT = 1024


def check(ok, message):
    if not ok:
        raise ValueError(message)


def encode(value):
    return json.dumps(value, ensure_ascii=False, indent=2).encode() + b'\n'


def save(folder, value):
    tx.atomic(folder/'state.json', encode(value))


def read(folder):
    return json.loads((folder/'state.json').read_bytes())


def same(path, digest):
    check(tx.digest(path.read_bytes()) == digest, 'Configuration changed outside batch')


def unique(folder, state):
    path = folder/'state.json'
    if path.exists():
        check(read(folder) == state, 'Conflicting operation')
    else:
        folder.mkdir(exist_ok=True, mode=0o700, parents=True)
        save(folder, state)


def private(addr):
    return any(ipaddress.IPv4Address(addr) in ipaddress.ip_network(net)
               for net in ('10.0.0.0/8','192.168.0.0/16','172.16.0.0/12'))


def exit_address(address):
    if not private(address):
        return address
    answer = tx.run(['curl','-q','-fsS','--noproxy','*','-4','--max-time','15',
                     'https://api.ipify.org']).stdout.decode().strip()
    ip = ipaddress.IPv4Address(answer)
    check(ip.is_global and not ip.is_multicast, 'Invalid NAT address')
    return str(ip)


def counters(leases):
    raw = json.loads((native.CONFIG/'server.json').read_bytes())
    api = raw['api']['listen']
    check(api.startswith('127.0.0.1:') and api[10:].isdigit(), 'Local statistics API required')
    result = tx.run(['/usr/local/lib/dkbox-xray/xray','api','statsquery',
                     '--server='+api,'-pattern','user>>>relay-'])
    values = {r['name']:int(r.get('value',0)) for r in json.loads(result.stdout).get('stat',[])}
    return {key:[values.get('user>>>relay-'+key+'@dkbox>>>traffic>>>'+d,0)
                 for d in ('uplink','downlink')] for key in leases}


def allocate(state, cfg, node, rows):
    catalog = policy.load_catalog(native.CONFIG)
    ipv6 = relay.ipv6_addresses()
    replies = []
    for row in rows:
        check(set(row)=={'lease','entry','source','ipv6'}, 'Invalid allocation')
        key = relay_model.operation(row['lease'])
        source = row['source']
        check(policy.identifier(row['entry']) != node['node'], 'Loop')
        check(not relay.path(key).exists() and key not in state['leases'], 'Duplicate lease')
        check(row['ipv6'] is None or row['ipv6'] in ipv6, 'Unavailable IPv6')
        cfg, offer = relay_model.allocate(cfg,catalog,node,source,key)
        offer['ipv6'] = row['ipv6']
        state['leases'][key] = dict(state='committed', entry=row['entry'], source=source,
                                    ipv6=row['ipv6'], deadline=state['deadline'], offer=offer)
        replies.append(offer)
    return cfg, replies


def compose(state, cfg, node, rows):
    catalog = policy.load_catalog(native.CONFIG)
    existing = {v['name'] for v in state['entries'].values()}
    for row in rows:
        check(set(row)=={'name','source','operation','hop'}, 'Invalid entry')
        op = relay_model.operation(row['operation'])
        name = policy.identifier(row['name'])
        check(not entry.folder(op).exists() and op not in state['entries'], 'Duplicate operation')
        check(name not in existing, 'Duplicate name')
        existing.add(name)
        for key in ('profile','dropin'):
            path = native.paths(name)[key]
            check(not path.exists() and not path.is_symlink(), 'Profile already exists')
        cfg, profile = chain_model.compose(cfg,catalog,node,name,row['source'],[row['hop']])
        profile['managed_route']['chain']['operation'] = op
        state['entries'][op] = dict(name=name,profile=profile,verified=False)
        catalog[policy.profile_id(name)] = profile
    return cfg, []


def write_once(path, data, mode):
    check(not path.is_symlink(), 'Unexpected symlink')
    if path.exists():
        check(path.read_bytes()==data, 'Existing profile differs')
    else:
        tx.atomic(path,data)
        path.chmod(mode)


def publish(state):
    for lease, value in state['leases'].items():
        unique(relay.path(lease),value)
    if not state['entries']:
        return
    native.DROPINS.mkdir(exist_ok=True, parents=True)
    for op, row in state['entries'].items():
        name = row['name']
        paths = native.paths(name)
        unique(entry.folder(op),dict(operation=op,intent='create',state='committed',name=name,
               entry=state['node'],users=[],deadline=state['deadline'],batch=state['id']))
        write_once(paths['profile'], encode(row['profile']), 0o600)
        credential = '[Service]\nLoadCredential='+policy.profile_id(name)+'.json:'+str(paths['profile'])+'\n'
        write_once(paths['dropin'],credential.encode(),0o644)
    tx.run(['systemctl','daemon-reload'])
    tx.run(['systemctl','restart','dkbox2-subscription'])
    tx.run(['systemctl','is-active','--quiet','dkbox2-subscription'])


def abort(folder, state):
    if state['phase']=='aborted':
        return
    check(state['phase'] not in ('publishing','committed'), 'Commit already decided')
    server = native.CONFIG/'server.json'
    if state['phase'] in ('applying','active','voted'):
        if tx.digest(server.read_bytes()) == state['after']:
            same(folder/'before.json', state['before'])
            tx.apply('xray',json.loads((folder/'before.json').read_bytes()),state['after'])
        check(json.loads(server.read_bytes())==json.loads((folder/'before.json').read_bytes()),
              'Concurrent change, manual review required')
    state['phase']='aborted'
    save(folder,state)


def ready(cfg):
    """Wait for the local stats API and stable process before probing TLS."""
    api = cfg.get('api',{}).get('listen','')
    until = time.monotonic()+15
    while time.monotonic()<until:
        try:
            if api.startswith('127.0.0.1:') and api[10:].isdigit():
                tx.run(['/usr/local/lib/dkbox-xray/xray','api','statsquery','--server='+api,
                        '-pattern','dkbox-startup-check'])
            tx.run(['systemctl','is-active','--quiet','dkbox-xray'])
            return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            time.sleep(.2)
    raise RuntimeError('Xray not ready')


def handle(request):
    check(set(request)=={'action','batch','step','rows'}, 'Invalid batch message')
    key = relay_model.operation(request['batch'])
    step,rows = request['step'],request['rows']
    check(isinstance(rows,list) and len(rows)<=16, 'Invalid chunk')
    folder = BASE/key
    server = native.CONFIG/'server.json'
    node = load_node(required=True)
    BASE.mkdir(parents=True, mode=0o700,exist_ok=True)
    with entry.locked(),relay.locked(), (nullcontext() if step in ('apply','abort') else native.lock()):
        if step=='abort' and not (folder/'state.json').exists():
            folder.mkdir(mode=0o700,exist_ok=True)
            save(folder,dict(phase='aborted',node=node['node'],deadline=0))
        if step=='open':
            check(not native.pending() and not tx.pending(), 'Pending local transaction')
            check(not folder.exists(), 'Batch already opened or cancelled')
            check(not any(read(p.parent)['phase'] not in ('committed','aborted')
                          for p in BASE.glob('*/state.json')), 'Another batch pending')
            folder.mkdir(mode=0o700)
            data = server.read_bytes()
            tx.atomic(folder/'before.json',data)
            tx.atomic(folder/'candidate.json',data)
            save(folder,dict(id=key,node=node['node'],phase='building',deadline=time.time()+3600,
                             entries={},leases={},before=tx.digest(data)))
            return dict(ok=True)
        state = read(folder)
        phase = state['phase']
        if step=='abort':
            abort(folder,state)
            return dict(ok=True)
        check(state['node']==node['node'], 'Wrong participant')
        if step=='commit':
            if phase!='committed':
                check(phase in ('voted','publishing'), 'Unverified batch')
                same(server,state['after'])
                state['phase']='publishing'
                save(folder,state)
                publish(state)
                state['phase']='committed'
                save(folder,state)
            return dict(ok=True)
        check(state['deadline']>time.time(), 'Expired batch')
        path = folder/'candidate.json'
        if step in ('allocate','compose','validate'):
            check(phase=='building', 'Batch sealed')
            check(len(state['entries'])+len(state['leases'])+len(rows)<=LIMIT, 'Batch too large')
            same(server,state['before'])
            cfg = json.loads(path.read_bytes())
            if step=='validate':
                check(state['entries'] or state['leases'], 'Empty participant')
                tx.validate('xray',path)
                state.update(phase='validated',after=tx.digest(path.read_bytes()))
                if state['leases']:
                    state['exit']=exit_address(node['ipv4'])
                save(folder,state)
                return dict(ok=True,exit=state.get('exit'))
            cfg,replies = (allocate if step=='allocate' else compose)(state,cfg,node,rows)
            tx.atomic(path,encode(cfg))
            save(folder,state)
            return dict(ok=True,offers=replies)
        if step=='apply':
            check(phase=='validated' and not native.pending(), 'Not validated')
            same(path,state['after'])
            state['phase']='applying'
            save(folder,state)
            cfg = json.loads(path.read_bytes())
            tx.apply('xray',cfg,state['before'])
            same(server,state['after'])
            ready(cfg)
            state['phase']='active'
            save(folder,state)
            return dict(ok=True)
        check(phase=='active','Batch is not active')
        same(server,state['after'])
        if step=='counters':
            check(all(k in state['leases'] for k in rows), 'Unknown relay')
            return dict(ok=True,counters=counters(rows))
        if step=='probe':
            from chain_probe import probe
            op,expected=rows
            row=state['entries'][op]
            result=probe(row['profile'],str(ipaddress.IPv4Address(expected)))
            check(result.get('tcp') and result.get('udp') and result.get('https')==200, 'Probe failed')
            row['verified']=True
            save(folder,state)
            return dict(ok=True,probe=result)
        check(step=='vote' and all(v['verified'] for v in state['entries'].values()), 'Unverified entry')
        tx.run(['systemctl','is-active','--quiet','dkbox-xray'])
        state['phase']='voted'
        save(folder,state)
        return dict(ok=True)


def trust_internal(outbound):
    """Optional small subset of system roots for internal TLS peers.

    Xray expands certificateFile into every runtime outbound. Repeating the
    system bundle can exceed the control API's 4 MiB response limit.
    """
    import ssl
    import re
    tls=outbound.get('streamSettings',{}).get('tlsSettings')
    servers=outbound.get('settings',{}).get('vnext',[])
    if tls is None or 'certificates' in tls or not servers:
        return
    try:
        addr=ipaddress.IPv4Address(servers[0]['address'])
    except (ValueError,TypeError,KeyError):
        return
    ca=Path('/etc/dkbox2/peer-ca.crt')
    if not private(addr) or not ca.is_file():
        return
    st=ca.stat()
    check(not ca.is_symlink() and st.st_uid==0 and not st.st_mode & 0o022 and st.st_size<=8192,
          'Invalid internal CA file')
    pem=ca.read_text().strip()
    certs=re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',pem,re.S)
    roots=ssl.create_default_context().get_ca_certs(binary_form=True)
    check(certs and ''.join(pem.split())==''.join(''.join(certs).split()) and
          all(ssl.PEM_cert_to_DER_cert(c) in roots for c in certs), 'Unknown internal CA')
    tls['certificates']=[dict(usage='verify',certificateFile=str(ca))]


def rpc(record, node, step, rows=None):
    return chains.entry_call(node,dict(action='cascade-batch',batch=record['id'],step=step,rows=rows or []))


def groups(rows):
    for pos in range(0,len(rows),12):
        yield rows[pos:pos+12]


def finish(folder, record):
    """Retry the durable decision. Never undo an acknowledged publication."""
    import cascade_enrollment as enrollment
    if record['phase'] in ('completed','aborted'):
        return
    if record['phase']=='preparing':
        record['phase']='aborting'
        save(folder,record)
    if record['phase']=='aborting':
        errors=[]
        for node in reversed(record['opened']):
            try:
                rpc(record,node,'abort')
            except Exception:
                errors.append(node)
        check(not errors, 'Повтор отката требуется на '+', '.join(errors))
        record['phase']='aborted'
        save(folder,record)
        return
    check(record['phase']=='committing','Invalid decision')
    for node in record['nodes']:
        rpc(record,node,'commit')
    for item in record['items']:
        op=item['operation']
        spec=item['spec']
        nodes=[spec['entry'],spec['hops'][0]['node']]
        unique(chains.folder(op),dict(operation=op,intent='create',state='committed',
               nodes=nodes,name=spec['name'],spec=spec,leases=[item['lease']],
               deadline=record['deadline'],created=record['created'],assignment_state='not_requested'))
        enrollment.publish_profile(op)
        item['state']='committed'
    record['phase']='completed'
    save(folder,record)


def prepare(record, progress):
    """Build per-node candidates, even when a new node has many partners."""
    items=record['items']
    exits={}
    entries={}
    for item in items:
        spec=item['spec']
        check(set(spec)=={'name','entry','source','hops'} and len(spec['hops'])==1,
              'Only ordinary pairs can be combined')
        _,(left,right)=chains.validate_spec(spec)
        item.update(operation=uuid.uuid4().hex,lease=uuid.uuid4().hex)
        exits.setdefault(right,[]).append(item)
        entries.setdefault(left,[]).append(item)
    check(not set(entries).intersection(exits), 'Mixed batch roles')
    import cluster_users
    if not cluster_users.enabled():
        check(set(entries)=={load_node(required=True)['node']}, 'Для удалённого входа нужен общий адаптер подписок')
    record['nodes']=sorted(exits)+sorted(entries)
    check(set(record['nodes'])<=set(chains.inventory()['nodes']), 'Unknown node')
    check(not chains.pending() and not chains.relays.pending(), 'Pending cascade')
    folder=DECISIONS/record['id']
    folder.mkdir(mode=0o700,parents=True)
    save(folder,record)
    for node in record['nodes']:
        record['opened'].append(node)
        save(folder,record)
        rpc(record,node,'open')
    offers={}
    for node,plans in exits.items():
        info=chains.inventory(node)['relay']
        for chunk in groups(plans):
            req=[]
            for item in chunk:
                spec=item['spec']
                hop=spec['hops'][0]
                req.append(dict(lease=item['lease'],entry=spec['entry'],source=hop['source'],ipv6=hop['ipv6']))
            reply=rpc(record,node,'allocate',req)['offers']
            check(len(reply)==len(req),'Missing relay offers')
            for item,offer in zip(chunk,reply):
                hop=item['spec']['hops'][0]
                check(offer['exit']==node and offer['operation']==item['lease']
                      and offer['profile']['dial_ipv4']==info['ipv4']==item['exit_ipv4']
                      and offer['ipv6']==hop['ipv6'], 'Relay differs from preview')
                if hop['family']=='v4' and len(info['ipv6'])==1:
                    offer['ipv6']=info['ipv6'][0]
                offers[item['lease']]=offer
    for node,plans in entries.items():
        for chunk in groups(plans):
            req=[]
            for item in chunk:
                spec=item['spec']
                req.append(dict(operation=item['operation'],name=spec['name'],source=spec['source'],
                                hop=dict(family=spec['hops'][0]['family'],offer=offers[item['lease']])))
            rpc(record,node,'compose',req)
    expected={n:rpc(record,n,'validate')['exit'] for n in record['nodes']}
    progress('Конфигурации проверены. Запускаю выходы, затем входы.')
    for node in record['nodes']:
        rpc(record,node,'apply')
    # The first REALITY stream can race the cold start of the fallback chain.
    if any('xhttp-reality' in i['pair'] for i in items):
        time.sleep(3)
    for index,item in enumerate(items,1):
        left=item['spec']['entry']
        right=item['spec']['hops'][0]['node']
        progress(f"{index}/{len(items)} · {left.upper()} → {right.upper()} · {item['transport']}")
        nat=private(item['exit_ipv4'])
        lease=item['lease']
        if nat:
            before=rpc(record,right,'counters',[lease])['counters'][lease]
        else:
            check(expected[right]==item['exit_ipv4'], 'Public IPv4 changed')
        result=rpc(record,left,'probe',[item['operation'],expected[right]])['probe']
        check(result.get('tcp') and result.get('udp') and result.get('https')==200
              and result.get('exit_ipv4')==expected[right], 'Unverified traffic')
        if nat:
            after=rpc(record,right,'counters',[lease])['counters'][lease]
            delta=[a-b for a,b in zip(after,before)]
            check(len(delta)==2 and min(delta)>0, 'No traffic on the selected relay')
            result['relay_bytes']=delta
        item['probe']=result
        if result.get('attempts',1)>1:
            progress('TLS подтверждён со второй попытки')
    for node in record['nodes']:
        rpc(record,node,'vote')
    record['phase']='committing'
    save(folder,record)


def run(token, items, progress):
    key=relay_model.operation(token.removeprefix('batch-'))
    folder=DECISIONS/key
    with chains.relays.locked():
        if not (folder/'state.json').exists():
            record=dict(id=key,items=json.loads(encode(items)),opened=[],phase='preparing',
                        created=time.time(),deadline=time.time()+3600)
            try:
                prepare(record,progress)
            except BaseException:
                if (folder/'state.json').exists():
                    finish(folder,read(folder))
                raise
        record=read(folder)
        check([x['spec'] for x in items]==[x['spec'] for x in record['items']], 'Plan changed')
        finish(folder,record)
        check(record['phase']=='completed','Пакет отменён. Повторите подбор.')
        for item,done in zip(items,record['items']):
            item.update(done)


def recover_due():
    """Called outside the normal chain lock by the existing coordinator timer."""
    import cascade_enrollment as enrollment
    results=[]
    for path in DECISIONS.glob('*/state.json'):
        info=read(path.parent)
        if info['phase'] in ('completed','aborted'):
            continue
        if info['phase']=='preparing' and info['deadline']>time.time():
            continue
        try:
            token='batch-'+info['id']
            if info['phase']=='committing':
                enrollment.run(token,lambda _:None)
            else:
                with chains.relays.locked():
                    finish(path.parent,read(path.parent))
            results.append(dict(operation=info['id'],state=read(path.parent)['phase']))
        except Exception:
            results.append(dict(operation=info['id'],state='recovery_needed'))
    return results
