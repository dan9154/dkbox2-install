"""Local-admin, staged dependency cleanup. No arbitrary commands or paths in input.

Each node prepares its own durable candidates. Applying requires the preview
fingerprint. A separate systemd timer restores unaccepted changes after 8 min.
The coordinator must prepare all nodes before applying, publish subscriptions
last, and accept only after external checks. This is not a VPS disk wipe.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid
# Also usable as an isolated, root-owned recovery tool during a staged rollout.
sys.path.append('/opt/dkbox2/scripts')
import native_transaction as tx
import node_retirement_policy as policy
from node_retirement import validate_identity

BASE = Path('/var/lib/dkbox2/node-cleanup')
ROOT = Path('/')
CORES = {
    'etc/dkbox-xray/server.json': 'dkbox-xray.service',
    'var/lib/dkbox-warp-tests/config.json': 'dkbox-warp-tests.service',
    'var/lib/dkbox2/warp-interhop-tests/config.json': 'dkbox-warp-interhop-tests.service',
}
CORES.update({'var/lib/dkbox2/warp-slots/'+mode+'/config.json':'dkbox2-warp-slot-'+mode+'.service'
              for mode in ('auto','ipv4-only','ipv6-only')})


def encoded(value): return (json.dumps(value, ensure_ascii=False, indent=2)+'\n').encode()
def digest(value): return hashlib.sha256(value).hexdigest() if value is not None else None


def profile_catalog(root, load):
    """Include both local credentials and the catalog used by replica exports."""
    from node_config import explicit_profile_address
    catalog, paths = {}, {}
    for folder in ('etc/dkbox-xray', 'var/lib/dkbox2/users/catalog'):
        directory = root/folder
        if directory.is_symlink() or any(p.is_symlink() for p in directory.parents if p != root):
            raise ValueError('Недопустимая ссылка на каталог подключений')
        for path in sorted(directory.glob('*client.json')):
            if path.is_symlink() or not path.is_file():
                raise ValueError('Недопустимый файл подключения')
            name = path.relative_to(root).as_posix()
            profile = load(name)
            if path.stem in catalog and catalog[path.stem] != profile:
                # The replica export pins the local implicit dial address.
                # Only the node's verified default may explain this difference.
                node = load('opt/dkbox2/config/node.json')
                if explicit_profile_address(catalog[path.stem], node) != explicit_profile_address(profile, node):
                    raise ValueError('Разные профили с одним именем в локальном и общем каталогах')
            catalog[path.stem] = profile
            paths.setdefault(path.stem, []).append(name)
    return catalog, paths


def dependencies(identity):
    identity=validate_identity(identity)
    catalog,_=profile_catalog(ROOT,lambda name: json.loads((ROOT/name).read_bytes()))
    removed=policy.dependent_profiles(catalog,identity)
    chains=[catalog[k]['managed_route'] for k in removed if catalog[k].get('managed_route',{}).get('chain')]
    return {'profiles':removed,'chains':[{'id':c['id'],'hops':[
        {k:h[k] for k in ('node','operation')}
        for h in c['chain']['hops']]} for c in chains]}


def build(request, root=Path('/')):
    identity = validate_identity(request['identity'])
    node = identity['node']
    local = json.loads((root/'opt/dkbox2/config/node.json').read_text())
    if local['node'] == node: raise ValueError('Этот этап выполняется только на сохраняемой ноде')
    # Refuse to silently orphan non-VPN services or queued mutations. Their
    # owning service must migrate/revoke them first; retain audit history.
    import sqlite3
    for dbname,table,query in (
        ('operations.sqlite','user_service_links','select count(*) from user_service_links where node=?'),
        ('jobs.sqlite','jobs',"select count(*) from jobs where node=? and state in ('prepared','queued','running','unknown')")):
        dbpath=root/'var/lib/dkbox2/management'/dbname
        if dbpath.exists():
            db=sqlite3.connect('file:'+str(dbpath)+'?mode=ro',uri=True)
            try:
                if not request.get('service_retirement') and db.execute('select 1 from sqlite_master where name=?',(table,)).fetchone() and db.execute(query,(node,)).fetchone()[0]:
                    raise ValueError('Есть доступы сервисов или незавершённые задания уходящей ноды')
            finally:db.close()
    if set(request) - {'identity', 'chain_names', 'relay_operations', 'dns_inventory','service_retirement'}: raise ValueError('Unknown cleanup input')
    if 'service_retirement' in request and request['service_retirement'] is not True:raise ValueError('Invalid retirement mode')
    from node_retirement_records import snapshot
    rows=snapshot(root,node) if request.get('service_retirement') else None
    changes = {}
    readset = {}
    def read(name):
        path = root/name
        data = path.read_bytes() if path.exists() else None
        readset[name] = digest(data)
        return data
    def load(name, default=None):
        data = read(name)
        return json.loads(data) if data is not None else copy.deepcopy(default)
    def put(name, value):
        old = read(name)
        new = encoded(value) if value is not None else None
        if old is not None and value is not None and name.endswith('.json'):
            if json.loads(old) == value: return
        if old != new: changes[name] = new
    catalog, profile_paths = profile_catalog(root, load)
    removed = policy.dependent_profiles(catalog, identity)
    import warp_priority, warp_reserve
    retired_groups={f(key) for key in removed for f in (warp_priority.group,warp_reserve.marker)}
    choices_path='var/lib/dkbox2/video-names/choices.json'
    choices=load(choices_path)
    if choices is not None:
        if not isinstance(choices,dict):raise ValueError('Неизвестная карта оптимизации YouTube')
        put(choices_path,{k:v for k,v in choices.items() if k not in removed})
    registry_path = 'var/lib/dkbox2/users/registry.json'
    registry = load(registry_path, {'version':1, 'users':[]})
    updated, users, stranded = policy.remove_profile_assignments(registry, removed)
    if stranded: raise ValueError('У пользователей не останется VPN: '+', '.join(stranded))
    if readset[registry_path] is not None: put(registry_path, updated)
    owner_ids = {catalog[k]['uuid'] for k in removed if catalog[k]['address'] == local['address']}
    remaining_ids = {v['uuid'] for k,v in catalog.items() if k not in removed}
    if owner_ids & remaining_ids: raise ValueError('Общий UUID с сохраняемым профилем')
    revoked = owner_ids | {ident for u in registry['users'] for key,ident in u['assignments'].items() if key in removed}
    extra_outbounds = set()
    forward_leases = {}
    names = set(request.get('chain_names', []))
    for key in removed:
        chain = catalog[key].get('managed_route', {}).get('chain', {})
        extra_outbounds.update(h['tag'] for h in chain.get('hops', []))
        if chain: names.add(catalog[key]['managed_route']['id'])
        for name in profile_paths[key]:
            put(name, None)
    # Explicit, catalog-derived relay lease IDs; never infer by UUID/name prefix.
    for operation in request.get('relay_operations', []):
        if not re.fullmatch('[a-f0-9]{32}', operation): raise ValueError('Invalid relay lease')
        name = 'var/lib/dkbox2/relay-exit/'+operation+'/state.json'
        state = load(name)
        if state is None: raise ValueError('Missing relay lease '+operation)
        if state['state'] == 'withdrawn': continue
        if state['state'] != 'committed' or state.get('forward_pending'):
            raise ValueError('Сначала завершите незавершённую операцию ступени каскада')
        if state.get('forward'):
            if state['forward']['state'] != 'ready':
                raise ValueError('Политика WARP ступени ещё не подтверждена')
            forward_leases[operation] = state['forward']['owned']
        revoked.add(state['offer']['client']['id'])
        state['state'] = 'withdrawn'; state['retired_with_node'] = node
        put(name, state)
    for base in ('chain-management', 'chain-entry'):
        for path in (root/('var/lib/dkbox2/'+base)).glob('*/state.json'):
            name = str(path.relative_to(root)).replace('\\', '/')
            state = load(name)
            if state.get('name') not in names and node not in state.get('nodes', []): continue
            if state['state'] in ('removed', 'rolled_back'): continue
            if state['state'] != 'committed': raise ValueError('Pending chain operation')
            # chain-entry recovery treats committed as terminal; retain that
            # status and annotate, while the central listing uses removed.
            if base == 'chain-management': state['state'] = 'removed'
            state['retired_with_node'] = node
            put(name, state)
    for path in (root/'var/lib/dkbox2/subscriber-dns').glob('*/state.json'):
        name=str(path.relative_to(root)).replace('\\','/')
        state=load(name)
        if node not in state.get('nodes',[]) or state['state'] in ('revoked','rolled_back'):continue
        if state['state']!='committed' or state.get('unresolved'):raise ValueError('Нужно восстановить незавершённую выдачу DNS')
        state['nodes']=[n for n in state['nodes'] if n!=node]
        if not state['nodes']:raise ValueError('Сначала перенесите последний персональный DNS')
        state['confirmed']=[n for n in state.get('confirmed',[]) if n!=node]
        put(name,state)
    services = []
    found = set()
    for name, service in CORES.items():
        config = load(name)
        if config is None: continue
        found |= {c.get('id') for i in config.get('inbounds', []) for c in i.get('settings', {}).get('clients', [])}
        candidate = config
        if name == 'etc/dkbox-xray/server.json':
            from warp_chain_model import detach
            for operation, expected in forward_leases.items():
                candidate = detach(candidate, operation, expected)
        candidate = policy.prune_core(candidate, identity, revoked, extra_outbounds, retired_groups)
        put(name, candidate)
        if name in changes: services.append(service)
    if forward_leases and readset.get('etc/dkbox-xray/server.json') is None:
        raise ValueError('Не найдено ядро со ступенью WARP')
    if not owner_ids <= found: raise ValueError('Не найдены все отзываемые входные доступы')
    # This is an old installation proposal, not the live core. Archive it so a
    # later manual activation cannot resurrect removed users/outbounds/DNS.
    name = 'etc/dkbox2-dns/xray-candidate.json'
    candidate = load(name)
    if candidate is not None and policy.prune_core(candidate, identity, revoked, extra_outbounds, retired_groups) != candidate:
        put(name, None)
    hosts_name = 'etc/dkbox2/dns-hosts.json'
    dns_name = 'var/lib/dkbox2/users/client-dns.json'
    hosts = load(hosts_name, {})
    dns = load(dns_name, {'version':1,'users':{}})
    hosts, dns, dns_users = policy.remove_dns_node(hosts, dns, node)
    if 'dns_inventory' in request:
        import ipaddress
        hosts = copy.deepcopy(request['dns_inventory'])
        if not isinstance(hosts,dict) or node in hosts or len(hosts)>64: raise ValueError('Invalid surviving DNS inventory')
        for key,item in hosts.items():
            if not re.fullmatch('[a-z][a-z0-9-]{0,20}',key) or set(item)!={'host','ipv4'}:raise ValueError('Invalid DNS inventory')
            if not re.fullmatch('[a-z0-9][a-z0-9.-]*',item['host']):raise ValueError('Invalid DNS host')
            ipaddress.IPv4Address(item['ipv4'])
        put(hosts_name,hosts)
    if readset[hosts_name] is not None: put(hosts_name, hosts)
    if readset[dns_name] is not None: put(dns_name, dns)
    from coordinator_dns import copies
    for extra in copies(dns_name,root)[1:]:
        central=load(extra)
        _,central,_=policy.remove_dns_node(load(hosts_name,{}),central,node)
        put(extra,central)
    name = 'etc/dkbox2/link-inventory.json'
    inventory = load(name)
    if inventory is not None:
        inventory['nodes'] = [v for v in inventory['nodes'] if v['node'] != node]
        put(name, inventory)
    name = 'etc/dkbox2/link-monitor.json'
    monitor = load(name)
    if monitor is not None: put(name, policy.remove_monitor_target(monitor, node))
    name = 'etc/dkbox-xray/observer-users.json'
    observer = load(name)
    if observer is not None:
        if not isinstance(observer.get('peers'),dict):raise ValueError('Unknown observer mapping')
        observer['peers'].pop(node,None);put(name,observer)
    # Older private deployments required exactly four DNS nodes. Install the
    # bundled dynamic reader in the same transaction, before restarting the
    # adapter; syntax and the inventory are checked during preparation.
    name = 'opt/dkbox2/scripts/dns_policy.py'
    bundled = Path(__file__).with_name('dns_policy.py')
    if bundled.exists():
        data = bundled.read_bytes();compile(data,str(bundled),'exec')
        if read(name) != data: changes[name]=data
    elif hosts_name in changes:
        raise ValueError('Нужен проверенный динамический адаптер DNS рядом с инструментом')
    removed_names = {k+'.json' for k in removed}
    # systemd credentials are snapshots: remove declarations and restart the
    # adapter, otherwise it retains stale profiles or fails on the next boot.
    units = [root/'etc/systemd/system/dkbox2-subscription.service']
    units += sorted((root/'etc/systemd/system/dkbox2-subscription.service.d').glob('*.conf'))
    for path in units:
        if not path.exists(): continue
        name = str(path.relative_to(root)).replace('\\', '/')
        old = read(name)
        if (path.name=='dkbox-direct-'+node+'.conf' and
                old.startswith(b'[Service]\n# DKBOX direct enrollment\n')):
            # An orphaned source in LoadCredential prevents the next start.
            if any(not l.startswith('LoadCredential=direct-'+node+'-') for l in old.decode().splitlines()[2:]):
                raise ValueError('Mixed local direct profile declarations')
            changes[name]=None
            continue
        lines = old.decode().splitlines(keepends=True)
        new = ''.join(line for line in lines if not (
            line.strip().startswith('LoadCredential=') and
            line.strip().split('=',1)[1].split(':',1)[0] in removed_names)).encode()
        if new != old: changes[name] = new
    if any(n.endswith('/dkbox-direct-'+node+'.conf') for n in changes) or removed or hosts_name in changes or dns_name in changes or 'opt/dkbox2/scripts/dns_policy.py' in changes:
        services.append('dkbox2-subscription.service')
    import ingress_meter
    return {'node':local['node'], 'target':node, 'identity':identity, 'records':rows, 'changes':changes, 'readset':readset,
            'revoked_inputs':sorted(ingress_meter.digest(v) for v in revoked),
            'services':list(dict.fromkeys(services)), 'removed_profiles':removed,
            'changed_users':[{'user':u['user'],'removed':len(u['profiles'])} for u in users],
            'dns_users':len(dns_users)}


def folder(operation):
    if not re.fullmatch('[a-f0-9]{32}', operation): raise ValueError('Invalid cleanup operation')
    return BASE/operation


def load_state(operation): return json.loads((folder(operation)/'state.json').read_text())
def save(operation, state): tx.atomic(folder(operation)/'state.json', encoded(state))
def public(operation, state):
    return {'operation':operation, **{k:state[k] for k in ('node','target','state','fingerprint','services','removed_profiles','changed_users','dns_users')},
            'service_links':len((state.get('records') or {}).get('links',[])),
            'queued_jobs':len((state.get('records') or {}).get('jobs',[])),
            'deadline':state.get('deadline'),'changed_files':[f['path'] for f in state['files']]}


def prepare(request):
    plan = build(request, ROOT)
    operation = uuid.uuid4().hex
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = folder(operation); dest.mkdir(mode=0o700)
    records = []
    for index,(name,data) in enumerate(sorted(plan.pop('changes').items())):
        path = ROOT/name
        original = path.read_bytes() if path.exists() else None
        if digest(original) != plan['readset'][name]: raise ValueError('Конфигурация изменилась во время подготовки')
        st = path.stat() if path.exists() else None
        record = {'path':name,'before':digest(original),'after':digest(data),
                  'mode':st.st_mode & 0o777 if st else (0o644 if name in ('opt/dkbox2/scripts/dns_policy.py','etc/dkbox2/dns-hosts.json') else 0o600),'uid':st.st_uid if st else 0,'gid':st.st_gid if st else 0,'index':index}
        for suffix,raw in [('before',original),('after',data)]:
            if raw is not None: tx.atomic(dest/(str(index)+'.'+suffix+'.json'), raw)
        if name in CORES and data is not None: tx.validate('xray',dest/(str(index)+'.after.json'))
        if name=='etc/dkbox-xray/server.json' and ROOT==Path('/'):
            import ingress_transition as accounting
            plan['meter']=accounting.stage(dest,json.loads(original),json.loads(data),revoked=plan['revoked_inputs'])
        records.append(record)
    state = {**plan, 'files':records,'state':'prepared'}
    state['fingerprint'] = digest(encoded(state))
    save(operation,state)
    return public(operation,state)


def restore_files(operation, state, suffix):
    verified={}
    # Validate the WHOLE archive before the first write, including rollback.
    for item in state['files']:
        if item[suffix] is None:continue
        source=folder(operation)/(str(item['index'])+'.'+suffix+'.json')
        raw=source.read_bytes()
        if digest(raw)!=item[suffix]:raise ValueError('Повреждён архив операции')
        if item['path'] in CORES:tx.validate('xray',source)
        verified[item['index']]=raw
    for item in state['files']:
        path = ROOT/item['path']
        expected = item[suffix]
        if expected is None:
            path.unlink(missing_ok=True)
        else:
            raw = verified[item['index']]
            tx.atomic(path,raw)
            os.chmod(path,item['mode']); os.chown(path,item['uid'],item['gid'])


def activate(state):
    tx.run(['systemctl','daemon-reload'])
    for service in state['services']:
        tx.run(['systemctl','restart',service])
        tx.run(['systemctl','is-active','--quiet',service])


def verify_files(state, suffix):
    for item in state['files']:
        path = ROOT/item['path']
        if digest(path.read_bytes() if path.exists() else None) != item[suffix]:
            raise ValueError('Файл изменился: '+item['path'])


def rollback(operation, due=False):
    state = load_state(operation)
    if state['state'] in ('accepted','rolled_back','prepared'): return public(operation,state)
    if due and (state['state']=='held' or time.time() < state['deadline']): return public(operation,state)
    for item in state['files']:
        path = ROOT/item['path']
        if digest(path.read_bytes() if path.exists() else None) not in (item['before'],item['after']):
            raise ValueError('Внешнее изменение; автоматический откат остановлен: '+item['path'])
    if state.get('meter'):
        import ingress_transition as accounting
        accounting.close_candidate(state['meter'])
    restore_files(operation,state,'before')
    if state.get('records'):
        from node_retirement_records import rollback as restore_records
        restore_records(ROOT,operation)
    activate(state); verify_files(state,'before')
    if state.get('meter'):accounting.verify(folder(operation),state['meter'],'before')
    state['state']='rolled_back'; save(operation,state)
    return public(operation,state)


def apply(operation, fingerprint, services_stopped=False):
    state = load_state(operation)
    if state['state'] != 'prepared' or state['fingerprint'] != fingerprint: raise ValueError('Повторите предпросмотр')
    if state.get('records') and not services_stopped:raise ValueError('Сначала подтвердите остановку услуг уходящей ноды')
    from native_core_update import ensure_idle
    ensure_idle()
    if tx.pending(): raise ValueError('Есть незавершённое изменение конфигурации')
    if any(p.parent.name!=operation and json.loads(p.read_text()).get('state') in ('applying','awaiting_acceptance','held') for p in BASE.glob('*/state.json')):
        raise ValueError('Есть неподтверждённая очистка ноды')
    for name,expected in state['readset'].items():
        path = ROOT/name
        if digest(path.read_bytes() if path.exists() else None) != expected: raise ValueError('Источники изменились: '+name)
    if state.get('meter'):
        import ingress_transition as accounting
        accounting.check_ready(state['meter'])
        accounting.sample(state['meter'],'before',state['meter']['epoch'])
    state['deadline']=time.time()+480
    unit='dkbox2-node-cleanup-'+operation
    tx.run(['systemd-run','--unit='+unit,'--on-active=8m','--timer-property=AccuracySec=1s',
            '/usr/bin/python3',str(Path(__file__).resolve()),'recover',operation])
    tx.run(['systemctl','is-active','--quiet',unit+'.timer'])
    state['state']='applying'; save(operation,state)
    try:
        if state.get('records'):
            from node_retirement_records import apply as apply_records
            apply_records(ROOT,state['records'],operation,services_stopped=services_stopped)
        restore_files(operation,state,'after'); activate(state); verify_files(state,'after')
        if state.get('meter'):accounting.verify(folder(operation),state['meter'],'after')
        state['state']='awaiting_acceptance'; save(operation,state)
    except BaseException:
        rollback(operation)
        raise
    return public(operation,state)


def accept(operation):
    state = load_state(operation)
    if state['state'] not in ('awaiting_acceptance','held') or state['state']!='held' and time.time() >= state['deadline']: raise ValueError('Срок проверки истёк')
    if 'identity' in state and state['state']!='held':
        verification=state.get('verification',{})
        if verification.get('verified') is not True or not 0 <= time.time()-verification.get('at',0) < 120:
            raise ValueError('Сначала выполните свежую автоматическую проверку подписок и зависимостей')
    verify_files(state,'after')
    for service in state['services']: tx.run(['systemctl','is-active','--quiet',service])
    held=state['state']=='held'
    state['state']='accepted'; state['accepted_at']=time.time(); save(operation,state)
    if not held:tx.run(['systemctl','stop','dkbox2-node-cleanup-'+operation+'.timer'])
    return public(operation,state)


def verify(operation):
    """Live post-apply checks; never emit subscription URLs or credentials."""
    state=load_state(operation)
    if state['state'] not in ('awaiting_acceptance','held','accepted'):
        raise ValueError('Очистка ещё не применена или уже отменена')
    verify_files(state,'after')
    from node_retirement_records import snapshot
    rows=snapshot(ROOT,state['target'])
    if rows['links'] or rows['jobs']:raise ValueError('Остались сервисные доступы или задания уходящей ноды')
    for service in state['services']:tx.run(['systemctl','is-active','--quiet',service])
    from node_retirement import scan
    report=scan(state['identity'],ROOT)
    if report['dependencies'] or report['problems']:
        raise ValueError('После очистки остались зависимости или неизвестное состояние')
    from subscription import load_catalog
    from subscription_check import run
    from app_bypass import load
    creds=ROOT/'etc/dkbox-xray'
    node=json.loads((ROOT/'opt/dkbox2/config/node.json').read_text())
    path=ROOT/'var/lib/dkbox2/users/registry.json'
    registry=json.loads(path.read_text()) if path.exists() else {'version':1,'users':[]}
    args=(creds,registry,node,load_catalog(creds),load(ROOT/'opt/dkbox2'))
    checked=run(*args)
    # A newly started adapter may still be binding its socket behind nginx.
    # Retry only temporary gateway/transport failures, never the mutation.
    for delay in (0.5,1,2):
        failures=[row.get('error') for row in checked.get('results',[]) if row.get('status')=='error']
        if not failures or len(failures)!=checked['errors'] or any(
                error not in ('HTTP 502','HTTP 503','HTTP 504','HTTPS-ответ не получен; проверьте DNS, TLS и доступность')
                for error in failures):break
        time.sleep(delay)
        checked=run(*args)
    if checked['errors'] or checked['checked']==0:
        raise ValueError('Подписки после очистки не прошли HTTPS-проверку')
    result={'verified':True,'node':state['node'],'at':time.time(),
            'subscriptions_checked':checked['checked'],'dependencies':0,
            'scope':'configuration, services, HTTPS subscriptions; not device tunnel traffic'}
    state['verification']=result;save(operation,state)
    return result


def hold(operation):
    state=load_state(operation)
    if state['state']=='held':return public(operation,state)
    if state['state']!='awaiting_acceptance' or time.time()>=state['deadline']:raise ValueError('Срок проверки истёк')
    verify(operation);state=load_state(operation)
    if time.time()>=state['deadline']:raise ValueError('Срок проверки истёк')
    state['state']='held';save(operation,state)
    tx.run(['systemctl','stop','dkbox2-node-cleanup-'+operation+'.timer'])
    return public(operation,state)


def install_recovery():
    script = str(Path(__file__).resolve())
    service = '[Unit]\nDescription=Recover unaccepted DKBOX node cleanup\nAfter=network.target\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 '+script+' recover-due\n'
    timer = '[Unit]\nDescription=Recover DKBOX node cleanup after interruption or reboot\n[Timer]\nOnBootSec=45s\nOnUnitInactiveSec=30s\n[Install]\nWantedBy=timers.target\n'
    for extension,content in [('service',service),('timer',timer)]:
        path=Path('/etc/systemd/system/dkbox2-node-cleanup-recovery.'+extension)
        tx.atomic(path,content.encode());path.chmod(0o644)
    tx.run(['systemctl','daemon-reload'])
    tx.run(['systemctl','enable','--now','dkbox2-node-cleanup-recovery.timer'])
    return {'recovery_installed':True}


def control(request):
    """Fixed RPC dispatcher, invoked only by management_control's allowlist."""
    action=request.get('operation')
    if action=='dependencies' and set(request)=={'operation','identity'}:return dependencies(request['identity'])
    if action=='prepare' and set(request)=={'operation','request'}:return prepare(request['request'])
    if action=='apply' and set(request) in ({'operation','id','fingerprint'},{'operation','id','fingerprint','services_stopped'}):
        if 'services_stopped' in request and request['services_stopped'] is not True:raise ValueError('Invalid service fence confirmation')
        install_recovery();return apply(request['id'],request['fingerprint'],request.get('services_stopped',False))
    if set(request)=={'operation','id'}:
        if action=='status':return public(request['id'],load_state(request['id']))
        if action=='verify':return verify(request['id'])
        if action=='hold':return hold(request['id'])
        if action=='accept':return accept(request['id'])
        if action=='rollback':return rollback(request['id'])
    raise ValueError('Unsupported node cleanup operation')


if __name__ == '__main__':
    import sys, fcntl
    from contextlib import ExitStack
    if os.geteuid()!=0: raise SystemExit('Administrator required')
    if os.environ.get('SSH_ORIGINAL_COMMAND') and sys.argv[1:2]!=['control']:raise SystemExit('Fixed control dispatcher required')
    tx.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with ExitStack() as stack:
        users=Path('/var/lib/dkbox2/users/.lock')
        if users.parent.is_dir():
            user_lock=stack.enter_context(users.open('a'));fcntl.flock(user_lock,fcntl.LOCK_EX)
        lock=stack.enter_context((tx.BASE/'.lock').open('a'))
        fcntl.flock(lock,fcntl.LOCK_EX)
        action=sys.argv[1]
        if action=='control':result=control(json.loads(sys.argv[2]))
        elif action=='install-recovery': result=install_recovery()
        elif action=='recover-due':
            result=[rollback(p.parent.name,due=True) for p in BASE.glob('*/state.json')
                    if json.loads(p.read_text()).get('state') in ('applying','awaiting_acceptance')]
        elif action=='prepare': result=prepare(json.load(sys.stdin))
        elif action=='apply': result=apply(sys.argv[2],sys.argv[3])
        elif action=='accept': result=accept(sys.argv[2])
        elif action in ('rollback','recover'): result=rollback(sys.argv[2],due=action=='recover')
        elif action=='status': result=public(sys.argv[2],load_state(sys.argv[2]))
        else: raise SystemExit('Unknown cleanup action')
    print(json.dumps(result,ensure_ascii=False))
