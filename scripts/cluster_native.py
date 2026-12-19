"""Conservative native-state preparation for a planned role transfer.

Shared registries are staged separately from node-local VPN/service settings.
Conflicting existing data blocks transfer; it is never silently overwritten.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from contextlib import closing
import uuid
from management_snapshot import inspect,stage

CENTRAL=('var/lib/dkbox2/users/','var/lib/dkbox2/onboarding/','var/lib/dkbox2/user-access/',
         'var/lib/dkbox2/chain-management/','var/lib/dkbox2/relay-management/','var/lib/dkbox2/cascade-enrollment/',
         'var/lib/dkbox2/subscriber-dns/','var/lib/dkbox2/dns-enrollment/','var/lib/dkbox2/management/')
SHARED=('etc/dkbox-xray/subscription.json','etc/dkbox2/client-dns-base.json','etc/dkbox2/dns-hosts.json','etc/dkbox2/dns-fleet.json','etc/dkbox2/cascade-enrollment.json','opt/dkbox2/config/private-routing-policy.json','opt/dkbox2/config/android-bypass-packages.json')
LOCAL_AUDIT={'var/lib/dkbox2/management/peer-registration.jsonl'}


def sha(data):return hashlib.sha256(data).hexdigest()


def atomic(path,data):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    tmp=path.with_name('.'+path.name+'.'+uuid.uuid4().hex)
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        if os.name!='nt':
            d=os.open(path.parent,os.O_RDONLY);os.fsync(d);os.close(d)
    finally:tmp.unlink(missing_ok=True)


def safe(root,name):
    p=root/name
    p.resolve().relative_to(root.resolve())
    for ancestor in [p,*p.parents]:
        if ancestor==root:break
        if ancestor.is_symlink():raise ValueError('Symlink in management path')
    return p


def directory(root,ident):
    if not re.fullmatch('[a-f0-9]{32}',ident):raise ValueError('Invalid transfer identifier')
    p=safe(Path(root),'var/lib/dkbox2/cluster-handover/'+ident);p.mkdir(parents=True,exist_ok=True,mode=0o700);return p


def empty_registry(path):
    value=json.loads(path.read_text())
    return set(value)=={'version','users'} and value['version']==1 and value['users']==[]


def previous_registry(root,node,old,new):
    """Only reuse the exact registry exported by this former coordinator."""
    from user_registry import validate
    before=validate(json.loads(old))
    current={u['id']:u for u in new['users']}
    if not before['users'] or set(current)!={u['id'] for u in before['users']}:return False
    for u in before['users']:
        nxt=current[u['id']]
        if any(u[k]!=nxt[k] for k in ('name','path','enabled')):return False
        if not u['assignments'].items()<=nxt['assignments'].items():return False
    role=safe(root,'etc/dkbox2/management.json')
    if not role.is_file():return False
    config=json.loads(role.read_text())
    if config.get('node')!=node or config.get('role')!='secondary':return False
    for f in safe(root,'var/lib/dkbox2/cluster-handover').glob('*/source.tar'):
        if not re.fullmatch('[a-f0-9]{32}',f.parent.name):continue
        folder=safe(root,f.parent.relative_to(root))
        if not (folder/'native-ready.json').is_file():continue
        cert=json.loads(safe(folder,'certificate.json').read_text())
        if cert['previous']['primary']!=node or cert['next']['primary']!=config['primary']:continue
        if json.loads(safe(folder,'native-ready.json').read_text())!={'state':cert['next'],'node':node}:continue
        if inspect(safe(folder,'source.tar')).get('var/lib/dkbox2/users/registry.json')==old:return True
    return False


def same_dns(name,old,data):
    if name not in ('etc/dkbox2/dns-hosts.json','etc/dkbox2/dns-fleet.json'):return False
    before,after=json.loads(old),json.loads(data)
    if name.endswith('fleet.json'):
        for value in (before,after):
            for key in ('order','keys'):
                if not isinstance(value.get(key),list) or len(value[key])!=len(set(value[key])):return False
                value[key]=sorted(value[key])
    return json.dumps(before,sort_keys=True)==json.dumps(after,sort_keys=True)


def jobs_hash(path):
    import tempfile
    from management_snapshot import sqlite_copy
    with tempfile.TemporaryDirectory() as temp:
        target=Path(temp)/'jobs'
        sqlite_copy(path,target,'jobs')
        return sha(target.read_bytes())


def check_local_audit(path):
    # A local terminal log must survive coordinator changes. Reject pending
    # transactions and unreadable stores rather than shadowing live work.
    from management_snapshot import TERMINAL
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        if db.execute('pragma integrity_check').fetchall()!=[('ok',)]:
            raise ValueError('Unreadable local operation history')
        if any(state not in TERMINAL for state, in db.execute('select distinct state from operations')):
            raise ValueError('Local operations remain pending')


def prepare(root,ident,archive,node):
    """Prepare only shared management data; require empty/identical destination.

    Keeping conflicts explicit is essential: a secondary may already have local
    service accounts. An archive must not erase them during a role change.
    """
    root=Path(root);folder=directory(root,ident);archive=Path(archive)
    payload=inspect(archive);plan_path=folder/'native-plan.json'
    archive_hash=sha(archive.read_bytes())
    if plan_path.exists():
        saved=json.loads(plan_path.read_text())
        if saved['archive_hash']!=archive_hash:raise ValueError('Different archive for transfer ID')
        return saved
    selected={k:v for k,v in payload.items() if k.startswith(CENTRAL) or k in SHARED}
    sources={k:k for k in selected}
    # A newly installed target already has an owner DNS key and policy. They
    # belong to its credential-backed local publisher, not the transferred
    # coordinator. Never overwrite them or silently merge two owner tokens.
    from coordinator_dns import FILES as dns_files
    for source,basename in dns_files.items():
        target='var/lib/dkbox2/users/coordinator-dns/'+basename
        if source in selected:
            if target not in selected:selected[target]=selected[source];sources[target]=source
            del selected[source]
    # Central subscription templates must not overwrite the new coordinator's
    # own local Xray templates or owner endpoint. Subsequent transfers use the
    # already separated central catalog, not that node's local pilot profile.
    prefix='var/lib/dkbox2/users/catalog/'
    for k,v in payload.items():
        if k.startswith('etc/dkbox-xray/') and k.endswith('-client.json'):
            target=prefix+Path(k).name
            if target not in selected:selected[target]=v;sources[target]=k
    owner='var/lib/dkbox2/users/owner-subscription.json'
    if 'etc/dkbox-xray/subscription.json' in selected:
        if owner not in selected:
            selected[owner]=selected['etc/dkbox-xray/subscription.json'];sources[owner]='etc/dkbox-xray/subscription.json'
        del selected['etc/dkbox-xray/subscription.json']
    if 'var/lib/dkbox2/users/registry.json' not in selected:raise ValueError('User registry missing')
    from user_registry import validate
    registry=validate(json.loads(selected['var/lib/dkbox2/users/registry.json']))
    # Assignments keep their original entry addresses. The cluster user
    # coordinator applies subsequent mutations to those entries through RPC.
    rows=[]
    retained=[]
    kept=[]
    fleet='etc/dkbox2/dns-fleet.json'
    if fleet in selected and safe(root,fleet).exists() and safe(root,fleet).read_bytes()!=selected[fleet]:
        preference='var/lib/dkbox2/users/coordinator-dns/preference.json'
        if preference not in selected:
            selected[preference]=selected[fleet];sources[preference]=fleet
    for name,data in selected.items():
        if name=='var/lib/dkbox2/management/operations.sqlite' and safe(root,name).exists():
            check_local_audit(safe(root,name))
            # The incoming history is retained in the private transfer archive.
            # Do not replace the target's database or its SQLite WAL.
            retained.append(dict(path=name,sha256=sha(data)))
            continue
        p=safe(root,name);old=p.read_bytes() if p.exists() else None
        if old is not None and name=='var/lib/dkbox2/management/jobs.sqlite' and jobs_hash(p)==sha(data):
            kept.append({'path':name,'sha256':sha(data),'sqlite':True})
            continue
        if old is not None and old!=data:
            if same_dns(name,old,data):
                kept.append({'path':name,'sha256':sha(old),'sqlite':False})
                continue
            allowed=name=='var/lib/dkbox2/users/registry.json' and (empty_registry(p) or previous_registry(root,node,old,registry))
            if name in ('var/lib/dkbox2/management/jobs.sqlite','var/lib/dkbox2/management/operations.sqlite'):
                table='jobs' if name.endswith('jobs.sqlite') else 'operations'
                with closing(sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True)) as db:allowed=db.execute('select count(*) from '+table).fetchone()[0]==0
            if not allowed:raise ValueError('Existing management data conflicts: '+name)
        rows.append({'path':name,'source':sources[name],'before':sha(old) if old is not None else None,'after':sha(data)})
    # Unlisted local registries must not be stranded outside the imported view.
    for prefix in CENTRAL:
        base=safe(root,prefix)
        if base.exists():
            for p in base.rglob('*'):
                if p.is_symlink():raise ValueError('Symlink registry')
                if p.is_file() and p.name!='.lock' and not p.name.endswith(('-wal','-shm','-journal')):
                    name=p.relative_to(root).as_posix()
                    if name not in selected and name not in dns_files and name not in LOCAL_AUDIT:raise ValueError('Unmerged local management data: '+name)
    staging=folder/'staged'
    if staging.exists():
        if any(not safe(staging,k).is_file() or safe(staging,k).read_bytes()!=v for k,v in payload.items()):raise ValueError('Existing staging differs from archive')
    else:
        temporary=folder/('staged-'+uuid.uuid4().hex)
        stage(archive,temporary);os.replace(temporary,staging)
    plan={'version':1,'node':node,'archive_hash':archive_hash,'files':rows}
    if kept:plan['retained_local']=kept
    if retained:plan['retained_audits']=retained
    atomic(plan_path,json.dumps(plan,sort_keys=True).encode());return plan


def apply(root,ident,certificate,node,import_archive):
    """Called only AFTER a durable distributed decision and while fenced.

    Repeated calls roll forward partial writes from the same immutable plan.
    VPN, Nginx, DNS services and operator SSH keys are never touched here.
    """
    root=Path(root);folder=directory(root,ident)
    if certificate['id']!=ident or node not in certificate['next']['members']:raise ValueError('Invalid participant')
    cert_path=folder/'certificate.json';raw=json.dumps(certificate,sort_keys=True).encode()
    if cert_path.exists() and cert_path.read_bytes()!=raw:raise ValueError('Conflicting decision')
    atomic(cert_path,raw)
    plan=json.loads((folder/'native-plan.json').read_text()) if import_archive else {'files':[]}
    for local in plan.get('retained_local',[]):
        source=safe(root,local['path'])
        if (jobs_hash(source) if local['sqlite'] else sha(source.read_bytes()))!=local['sha256']:
            raise ValueError('Local data changed after preparation')
    for audit in plan.get('retained_audits',[]):
        check_local_audit(safe(root,audit['path']))
        if sha(safe(folder/'staged',audit['path']).read_bytes())!=audit['sha256']:
            raise ValueError('Archived operation history changed')
    prepared=[]
    for row in plan['files']:
        p=safe(root,row['path']);existing=p.read_bytes() if p.exists() else None
        if p.suffix=='.sqlite' and any(Path(str(p)+suffix).exists() for suffix in ('-wal','-shm','-journal')):raise ValueError('Database sidecar is still present; close existing readers/writers first')
        current=sha(existing) if existing is not None else None
        if current not in (row['before'],row['after']):raise ValueError('Data changed outside transfer')
        data=safe(folder/'staged',row.get('source',row['path'])).read_bytes()
        if sha(data)!=row['after']:raise ValueError('Staged content changed')
        prepared.append((row,p,existing,data))
    role_path=safe(root,'etc/dkbox2/management.json');role=json.loads(role_path.read_text())
    if role['node']!=node or role['primary'] not in (certificate['previous']['primary'],certificate['next']['primary']):raise ValueError('Native role conflicts')
    backup=folder/'before';backup.mkdir(exist_ok=True,mode=0o700)
    for row,p,existing,data in prepared:
        if existing is not None and sha(existing)==row['before']:
            old=safe(backup,row['path'])
            if not old.exists():atomic(old,existing)
        if row['path'] in ('var/lib/dkbox2/users/app-bypass.json','opt/dkbox2/config/android-bypass-packages.json'):
            from app_bypass import publisher_stat
            from native_transaction import atomic as publish
            p.parent.mkdir(parents=True,exist_ok=True,mode=0o750)
            # Receiver-local group, also repair a replay of a root-only import.
            publish(p,data,publisher_stat(p))
        elif existing!=data:atomic(p,data)
    if not (backup/'management.json').exists():atomic(backup/'management.json',role_path.read_bytes())
    role.update(primary=certificate['next']['primary'],role='primary' if node==certificate['next']['primary'] else 'secondary')
    atomic(role_path,json.dumps(role,sort_keys=True).encode())
    # DynamicUser cannot read a root-only imported policy directly. Credentials
    # keep the policy private while allowing a subsequent publisher restart.
    if safe(root,'opt/dkbox2/config/private-routing-policy.json').exists():
        atomic(safe(root,'etc/systemd/system/dkbox2-subscription.service.d/routing-policy.conf'),
               b'[Service]\nLoadCredential=routing-policy.json:/opt/dkbox2/config/private-routing-policy.json\n')
    atomic(folder/'native-ready.json',json.dumps({'state':certificate['next'],'node':node},sort_keys=True).encode())


def ready(root,ident,certificate,node,import_archive):
    root=Path(root);folder=directory(root,ident)
    try:
        value=json.loads((folder/'native-ready.json').read_text());role=json.loads(safe(root,'etc/dkbox2/management.json').read_text())
        if value!={'state':certificate['next'],'node':node} or role['primary']!=certificate['next']['primary'] or role['role']!=('primary' if node==certificate['next']['primary'] else 'secondary'):return False
        if import_archive:
            plan=json.loads((folder/'native-plan.json').read_text())
            return all(sha(safe(root,r['path']).read_bytes())==r['after'] for r in plan['files'])
        return True
    except (OSError,ValueError,KeyError):return False
