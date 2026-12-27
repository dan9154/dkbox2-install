"""Coordinator-owned users, bounded per-entry credentials and durable recovery.

No server configuration is accepted over RPC. Each entry builds its own
candidate from locally installed templates. Pending operations fence writers.
"""
import copy
from contextlib import closing,contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3
import uuid
import user_registry as registry
from cluster_native import atomic,sha

ENTRY=Path('/var/lib/dkbox2/user-entry-transactions')
DB=Path('/var/lib/dkbox2/users/distributed.sqlite')
REGISTRY=Path('/var/lib/dkbox2/users/registry.json')
CATALOG=Path('/var/lib/dkbox2/users/catalog')
OWNER=Path('/var/lib/dkbox2/users/owner-subscription.json')
TERMINAL={'committed','rolled_back'}


def encoded(value):return json.dumps(value,ensure_ascii=False,sort_keys=True).encode()


def catalog_directory(creds):
    return CATALOG if Path(creds)==Path('/etc/dkbox-xray') and enabled() and CATALOG.is_dir() else Path(creds)


def owner_state(creds):
    path=OWNER if Path(creds)==Path('/etc/dkbox-xray') and enabled() and OWNER.exists() else Path(creds)/'subscription.json'
    return json.loads(path.read_text())


def canonical_config(value):
    value=copy.deepcopy(value)
    for inbound in value['inbounds']:
        clients=inbound.get('settings',{}).get('clients')
        if clients is not None:clients.sort(key=lambda c:encoded(c))
    for rule in value['routing']['rules']:
        if 'user' in rule:rule['user'].sort()
    return value


def token(value):
    if not isinstance(value,str) or not re.fullmatch('[a-f0-9]{32}',value):raise ValueError('Invalid user operation')
    return value


def pending(path=None):
    path=DB if path is None else path
    if not Path(path).exists():return False
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        return db.execute("select 1 from user_operations where state not in ('committed','rolled_back') limit 1").fetchone() is not None


def recovery_needed():
    """Skip an empty recovery pass without skipping management reconciliation."""
    if not DB.exists():return False
    with closing(sqlite3.connect(DB.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        # A crash can also leave a committed operation without its menu receipt.
        if not db.execute("select 1 from sqlite_master where type='table' and name='user_operations'").fetchone():
            return True
        return db.execute("""select 1 from user_operations
            where state not in ('committed','rolled_back')
               or json_extract(plan,'$.management_token') is not null limit 1""").fetchone() is not None


class Journal:
    def __init__(self,path):
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        with self.db() as db:
            db.execute('pragma journal_mode=WAL')
            db.execute('create table if not exists user_operations(id text primary key, state text, plan text)')
            db.execute('create table if not exists user_events(seq integer primary key,id text,state text,at text default CURRENT_TIMESTAMP)')
        self.path.chmod(0o600)
    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.path,timeout=10)) as db:
            db.execute('pragma synchronous=FULL')
            with db:yield db
    def create(self,plan,ident=None):
        ident=token(ident or uuid.uuid4().hex)
        with self.db() as db:
            db.execute('begin immediate')
            old=db.execute('select plan from user_operations where id=?',(ident,)).fetchone()
            if old:
                if json.loads(old[0])!=plan:raise ValueError('User operation ID conflict')
                return ident
            if db.execute("select 1 from user_operations where state not in ('committed','rolled_back')").fetchone():raise ValueError('Сначала восстановите незавершённое изменение пользователя')
            db.execute('insert into user_operations values(?,?,?)',(ident,'preparing',encoded(plan).decode()))
            db.execute('insert into user_events(id,state) values(?,?)',(ident,'preparing'))
        return ident
    def read(self,ident):
        with self.db() as db:row=db.execute('select state,plan from user_operations where id=?',(token(ident),)).fetchone()
        if not row:raise ValueError('Unknown user operation')
        return row[0],json.loads(row[1])
    def state(self,ident,state):
        with self.db() as db:
            db.execute('update user_operations set state=? where id=?',(state,ident))
            db.execute('insert into user_events(id,state) values(?,?)',(ident,state))


def changes(old,new,catalog):
    registry.validate(old);registry.validate(new)
    before={u['id']:u for u in old['users']};after={u['id']:u for u in new['users']}
    pairs=[];addresses=set()
    for ident in sorted(before.keys()|after.keys()):
        a=before.get(ident);b=after.get(ident)
        if a==b:continue
        for user in (a,b):
            if user:
                for key in user['assignments']:
                    if key not in catalog or not registry.assignable(key,catalog[key]):raise ValueError('Assigned profile is unavailable')
                    addresses.add(catalog[key]['address'])
        pairs.append({'before':a,'after':b})
    return pairs,addresses


def drive(journal,ident,peers,read_registry,write_registry):
    state,plan=journal.read(ident)
    if set(peers)!=set(plan['nodes']):raise ValueError('Exact entry set required')
    if state in TERMINAL:return {'transaction':ident,'state':state,'entries':len(peers)}
    def rotate(phase):
        if 'rotation' in plan:
            from subscription_reissue import advance
            advance(ident,plan,phase)
    current=read_registry()
    if current not in (plan['before'],plan['after']):raise ValueError('Registry changed outside operation')
    try:
        if state=='preparing':
            for n,p in peers.items():p.user_prepare(ident,plan['epoch'],plan['nodes'][n])
            journal.state(ident,'applying');state='applying'
        if state=='applying':
            if current==plan['after']:
                journal.state(ident,'committing');state='committing'
            else:rotate('stage')
        if state=='applying':
            for p in peers.values():
                if p.user_apply(ident,plan['epoch'])!='applied':raise ValueError('Entry did not confirm credentials')
            # Registry publication is the commit boundary. A lost reply is
            # reconciled by comparing the durable registry, not by guessing.
            write_registry(plan['after'])
            journal.state(ident,'committing');state='committing'
    except Exception:
        if read_registry()==plan['after']:
            journal.state(ident,'committing');state='committing'
        else:
            journal.state(ident,'rolling_back');state='rolling_back'
    if state=='rolling_back':
        for p in peers.values():
            if p.user_rollback(ident,plan['epoch'])!='rolled_back':raise ValueError('Rollback not confirmed')
        if read_registry()!=plan['before']:raise ValueError('Rollback registry mismatch')
        rotate('prior')
        journal.state(ident,'rolled_back')
        return {'transaction':ident,'state':'rolled_back','entries':len(peers)}
    if state=='committing':
        if read_registry()!=plan['after']:raise ValueError('Committed registry mismatch')
        rotate('final')
        for p in peers.values():
            if p.user_commit(ident,plan['epoch'])!='committed':raise ValueError('Commit not confirmed')
        journal.state(ident,'committed')
    return {'transaction':ident,'state':'committed','entries':len(peers)}


class Entry:
    def __init__(self,root=Path('/'),validate=None,activate=None,live=None):
        self.live=live
        self.root=Path(root);self.base=self.root/ENTRY.relative_to('/');self.server=self.root/'etc/dkbox-xray/server.json'
        self.validate=validate or self.check;self.activate=activate or self.restart
    def check(self,path):
        import native_transaction as tx
        tx.validate('xray',path)
    def restart(self):
        from user_transaction import activate
        activate()
    @contextmanager
    def lock(self):
        import fcntl
        folder=self.root/'var/lib/dkbox2/transactions';folder.mkdir(parents=True,exist_ok=True,mode=0o700)
        with (folder/'.lock').open('a') as f:fcntl.flock(f,fcntl.LOCK_EX);yield
    def folder(self,ident):return self.base/token(ident)
    def save(self,ident,state):atomic(self.folder(ident)/'state.json',encoded(state))
    def load(self,ident,epoch):
        s=json.loads((self.folder(ident)/'state.json').read_text())
        if s['epoch']!=epoch:raise ValueError('Stale user operation epoch')
        return s
    def user_inventory(self):
        node=json.loads((self.root/'opt/dkbox2/config/node.json').read_text())
        return {'node':node['node'],'address':node['address'],'protocol':1}
    def user_prepare(self,ident,epoch,request):
        token(ident)
        if type(epoch) is not int or epoch<1 or set(request) not in ({'pairs','catalog'},{'pairs','catalog','online_only'}) or len(encoded(request))>4*1024*1024:raise ValueError('Invalid user plan')
        with self.lock():
            receipt=self.folder(ident)/'state.json'
            if receipt.exists():
                s=self.load(ident,epoch)
                if s['request']!=request:raise ValueError('Conflicting user plan')
                return s['state']
            for p in self.base.glob('*/state.json'):
                if json.loads(p.read_text())['state'] not in TERMINAL:raise ValueError('Entry operation pending')
            if self.root==Path('/'):
                from native_core_update import ensure_idle
                ensure_idle(check_cluster_users=False)
            from node_config import explicit_profile_address
            node=json.loads((self.root/'opt/dkbox2/config/node.json').read_text())
            catalog={}
            for key in request['catalog']:
                if not re.fullmatch(r'[a-z0-9-]+',key):raise ValueError('Invalid template name')
                path=self.root/'etc/dkbox-xray'/(key+'.json')
                # Direct enrollment names the remote RAW profile by node.
                # The original entry stores this exact credential as pilot-client.
                if not path.exists() and key=='direct-'+node['node']+'-raw-client':
                    path=self.root/'etc/dkbox-xray/pilot-client.json'
                if path.is_symlink():raise ValueError('Unsafe template')
                catalog[key]=json.loads(path.read_text())
            # The coordinator may have materialized the former local default
            # during handover. Compare the same explicit endpoint on both ends.
            if catalog!=request['catalog'] and ({k:explicit_profile_address(v,node) for k,v in catalog.items()} !=
                {k:explicit_profile_address(v,node) for k,v in request['catalog'].items()}):raise ValueError('Entry templates changed')
            address=self.user_inventory()['address'];before=self.server.read_bytes();configured=json.loads(before)
            import live_enrollment
            rekey=False
            enrollment=None
            seen=set()
            revoked=set()
            added={}
            for pair in request['pairs']:
                if set(pair)!={'before','after'}:raise ValueError('Invalid user delta')
                a,b=pair['before'],pair['after'];user=b or a
                if not user or user['id'] in seen:raise ValueError('Duplicate user delta')
                seen.add(user['id'])
                if a and b and a['id']!=b['id']:raise ValueError('User ID changed')
                def local(value):
                    value=copy.deepcopy(value or {**user,'enabled':False,'assignments':{}})
                    registry.validate({'version':1,'users':[value]})
                    value['assignments']={k:v for k,v in value['assignments'].items() if k in catalog}
                    return value
                old=local(a);new=local(b)
                if self.root==Path('/') and old['enabled'] and new['enabled']:
                    from ingress_meter import digest
                    previous=set(old['assignments'].values())
                    desired=set(new['assignments'].values())
                    revoked.update(digest(v) for v in previous-desired)
                    added.update({digest(v):digest(new['id']) for v in desired-previous})
                if request.get('online_only') and self.root!=Path('/') and self.live is None:
                    raise ValueError('Isolated entry needs its own API')
                if live_enrollment.toggle(old,new) and (self.root==Path('/') or self.live is not None):
                    if len(request['pairs'])!=1:
                        raise ValueError('One activation per entry transaction')
                    enrollment=live_enrollment.operation(old,new,catalog)
                if any(c['address']!=address or not registry.assignable(k,c) for k,c in catalog.items()):raise ValueError('Not a local entry template')
                if a and b and a['path']!=b['path'] and a['assignments']!=b['assignments']:
                    if not old['assignments'] and not new['assignments']:continue
                    rekey=True
                    configured=registry.rekey_entry(configured,old,new,catalog)
                    continue
                if canonical_config(registry.candidate(configured,old,catalog,address))!=canonical_config(configured):raise ValueError('Existing user credentials differ from expected state')
                configured=registry.candidate(configured,new,catalog,address)
            if 'online_only' in request and (request['online_only'] is not True or not enrollment):
                raise ValueError('Expected one online user change')
            data=before if json.loads(before)==configured else encoded(configured)
            folder=self.folder(ident);folder.mkdir(parents=True,exist_ok=True,mode=0o700)
            atomic(folder/'before.json',before);atomic(folder/'after.json',data);self.validate(folder/'after.json')
            hot=rekey and (self.root==Path('/') or self.live is not None)
            if hot:
                self.online().sync(json.loads(before),configured,prepare=True)
            if enrollment:
                live_enrollment.sync(self.online(),enrollment,prepare=True)
            receipt=None
            if self.root==Path('/') and not hot and not enrollment and before!=data:
                import ingress_transition as accounting
                receipt=accounting.stage(folder,json.loads(before),configured,revoked=revoked,added=added)
            self.save(ident,{'epoch':epoch,'request':request,'before':sha(before),'after':sha(data),'state':'prepared','hot':hot,'enrollment':enrollment,'meter':receipt})
            return 'prepared'
    def online(self):
        if self.live is None:
            from live_rekey import LiveUsers
            self.live=LiveUsers()
        return self.live
    def transition(self,ident,epoch,action):
        with self.lock():
            if not (self.folder(ident)/'state.json').exists():
                if action=='rollback':
                    # Remember cancellation even if prepare has not arrived.
                    # A delayed request must not resurrect a cancelled plan.
                    self.folder(ident).mkdir(parents=True,exist_ok=True,mode=0o700)
                    current=sha(self.server.read_bytes())
                    self.save(ident,{'epoch':epoch,'request':None,'before':current,'after':current,'state':'rolled_back'})
                    return 'rolled_back'
                raise ValueError('User operation not prepared')
            s=self.load(ident,epoch);current=sha(self.server.read_bytes())
            if s['state'] in TERMINAL:
                return s['state']
            if action=='apply' and s['state']=='applied' and current==s['after']:return 'applied'
            if action=='rollback' and s['state']=='prepared' and current==s['before']:
                # Failed preparation on another entry never justifies a
                # restart here: this candidate was not applied at all.
                s['state']='rolled_back';self.save(ident,s);return s['state']
            if current not in (s['before'],s['after']):raise ValueError('Entry configuration changed outside operation')
            if action=='commit':
                if s['state']!='applied' or current!=s['after']:raise ValueError('Entry not applied')
                s['state']='committed';self.save(ident,s);return s['state']
            target='before' if action=='rollback' else 'after';data=(self.folder(ident)/(target+'.json')).read_bytes()
            if sha(data)!=s[target]:raise ValueError('Damaged user backup/candidate')
            self.validate(self.folder(ident)/(target+'.json'))
            receipt=s.get('meter')
            if receipt:
                import ingress_transition as accounting
                if s['state']=='prepared':
                    accounting.check_ready(receipt)
                    accounting.sample(receipt,'before',receipt['epoch'])
                elif action=='rollback':
                    accounting.close_candidate(receipt)
            # Mark intent first. Repeated apply/restore reruns readiness even
            # when the crash occurred just after the atomic file replacement.
            s['state']='restoring' if action=='rollback' else 'applying';self.save(ident,s)
            if s['before']!=s['after']:
                import native_transaction as tx
                if s.get('enrollment'):
                    from live_enrollment import sync
                    sync(self.online(),s['enrollment'],reverse=action=='rollback')
                    tx.atomic(self.server,data,self.server.stat())
                elif s.get('hot'):
                    source='after' if target=='before' else 'before'
                    previous=(self.folder(ident)/(source+'.json')).read_bytes()
                    if sha(previous)!=s[source]:raise ValueError('Damaged user backup/candidate')
                    self.online().sync(json.loads(previous),json.loads(data))
                    tx.atomic(self.server,data,self.server.stat())
                else:
                    tx.atomic(self.server,data,self.server.stat());self.activate()
                    if receipt:accounting.verify(self.folder(ident),receipt,target)
            if sha(self.server.read_bytes())!=s[target]:raise ValueError('Entry verification failed')
            s['state']='rolled_back' if action=='rollback' else 'applied';self.save(ident,s);return s['state']
    def user_apply(self,ident,epoch):return self.transition(ident,epoch,'apply')
    def user_rollback(self,ident,epoch):return self.transition(ident,epoch,'rollback')
    def user_commit(self,ident,epoch):return self.transition(ident,epoch,'commit')


def enabled():
    from cluster_menu import CONFIG
    return CONFIG.exists()


def read_registry():return json.loads(REGISTRY.read_text()) if REGISTRY.exists() else {'version':1,'users':[]}


def management_outcome(operation):
    if not isinstance(operation,str) or not re.fullmatch('[a-f0-9]{48}',operation) or not DB.exists():return None
    with closing(sqlite3.connect(DB.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        rows=db.execute("select id,state from user_operations where json_extract(plan,'$.management_token')=?",(operation,)).fetchall()
    if not rows:return None
    if len(rows)!=1:raise ValueError('Ambiguous management receipt')
    ident,state=rows[0]
    return {'ok':state=='committed','pending':state not in TERMINAL,'output':json.dumps({'transaction':ident,'state':state})}


def reconcile_management(plan):
    operation=plan.get('management_token');outcome=management_outcome(operation)
    if not outcome or outcome['pending']:return
    from management_control import connect
    with connect() as db:
        db.execute("update operations set state=?,result=? where id=? and action like 'users-%' and state in ('unknown','failed')",('succeeded' if outcome['ok'] else 'failed',json.dumps(outcome),operation))


def peers_for(c,names):
    from cluster_transfer_rpc import Remote,LocalProxy
    return {n:LocalProxy(c,c['node']) if n==c['node'] else Remote(c,n) for n in names}


def publish(old,new,catalog,group,transaction_id=None,*,authorize=None):
    """Called with the canonical users lock held; no secondary registry writes."""
    from cluster_menu import settings,local
    from cluster_fence import access
    from user_transaction import registry_write
    with access(coordinator=True):
        c=settings();state=local(c,'status')['state'];journal=Journal(DB)
        if pending():raise ValueError('Сначала восстановите операцию пользователей в управлении схемой')
        if authorize is not None:authorize()
        pairs,addresses=changes(old,new,catalog);nodes={};found=set()
        from cluster_election import selected_entries
        for name,p in peers_for(c,selected_entries(c,state,addresses)).items():
            inventory=p.user_inventory()
            if inventory['node']!=name or inventory.get('protocol')!=1:raise ValueError('Entry protocol unavailable')
            address=inventory['address']
            if address not in addresses:continue
            if address in found:raise ValueError('Ambiguous entry address')
            found.add(address)
            keys={k for pair in pairs for u in pair.values() if u for k in u['assignments'] if catalog[k]['address']==address}
            nodes[name]={'pairs':pairs,'catalog':{k:catalog[k] for k in keys}}
            from live_enrollment import toggle
            if len(pairs)==1 and toggle(pairs[0]['before'],pairs[0]['after']):
                # Older entry agents must refuse rather than restart the shared core.
                nodes[name]['online_only']=True
        if found!=addresses:raise ValueError('Assigned entry not registered')
        management_token=os.environ.get('DKBOX_USER_MANAGEMENT_TOKEN') or None
        if management_token and not re.fullmatch('[a-f0-9]{48}',management_token):raise ValueError('Invalid management receipt')
        plan={'epoch':state['epoch'],'before':old,'after':new,'nodes':nodes,'group':group,'management_token':management_token}
        if any(a and b and a['path']!=b['path'] and a['assignments']!=b['assignments']
               for a,b in ((p['before'],p['after']) for p in pairs)):
            if len(pairs)!=1:raise ValueError('Rotate one subscription at a time')
            from subscription_reissue import prepare,render,advance
            import account_sync,app_bypass
            rotation=prepare(pairs[0]['before'],pairs[0]['after'],account_sync.policy(),
                             app_bypass.read_policy(REGISTRY.parent),state['members'])
            rotation['entry']=render(rotation,new,previous=pairs[0]['before'])
            plan['rotation']=rotation
            transaction_id=transaction_id or uuid.uuid4().hex
            advance(transaction_id,plan,'check')
        ident=journal.create(plan,transaction_id)
        result=drive(journal,ident,peers_for(c,nodes),read_registry,lambda value:registry_write(encoded(value),group))
        if result['state']!='committed':raise ValueError('Изменение пользователя отменено; прежние доступы восстановлены')
        return result


def recover():
    import fcntl
    from cluster_menu import settings,local
    from cluster_fence import access
    from user_transaction import registry_write
    with access(coordinator=True):
        with (REGISTRY.parent/'.lock').open('a') as f:
            fcntl.flock(f,fcntl.LOCK_EX);c=settings();epoch=local(c,'status')['state']['epoch'];j=Journal(DB);results=[]
            with j.db() as db:ids=[r[0] for r in db.execute("select id from user_operations where state not in ('committed','rolled_back')")]
            for ident in ids:
                _,plan=j.read(ident)
                if plan['epoch']!=epoch:raise ValueError('Pending operation from another epoch')
                results.append(drive(j,ident,peers_for(c,plan['nodes']),read_registry,lambda value:registry_write(encoded(value),plan['group'])))
                reconcile_management(plan)
            # Also reconcile a crash after the user commit but before the
            # outer menu/RPC journal received its result.
            with j.db() as db:
                completed=[json.loads(r[0]) for r in db.execute("select plan from user_operations where state in ('committed','rolled_back') and json_extract(plan,'$.management_token') is not null order by rowid desc limit 100")]
            for plan in completed:reconcile_management(plan)
            return results
