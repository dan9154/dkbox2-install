"""Fixed private DNS enrollment endpoint. Secrets only on stdin/root-only receipts."""
import copy
import json
import os
from pathlib import Path
import re
import time
from types import SimpleNamespace
import native_transaction as tx
import dns_enrollment_policy as policy
from doh_devices import parse

ROOT=Path('/')
BASE=Path('/var/lib/dkbox2/dns-enrollment-node')
MAP='etc/nginx/conf.d/00-dkbox2-dns.conf'
CORE='etc/dkbox-xray/server.json'
INVENTORY='etc/dkbox2/dns-hosts.json'


def encoded(v):return (json.dumps(v,ensure_ascii=False,indent=2)+'\n').encode()
def token(v):
    if not isinstance(v,str) or not re.fullmatch('[a-f0-9]{32}',v):raise ValueError('Invalid operation')
    return v
def folder(v):return BASE/token(v)
def read(v):return json.loads((folder(v)/'state.json').read_text())
def save(v,s):tx.atomic(folder(v)/'state.json',encoded(s))
def raw(p):return p.read_bytes() if p.exists() else None
def digest(v):return tx.digest(v) if v is not None else None
def public(v,s):return {'id':v,'state':s['state'],'fingerprint':s['fingerprint'],'files':len(s['files']),'xray_restart':any(f['path']==CORE for f in s['files'])}


def identity():
    n=json.loads((ROOT/'opt/dkbox2/config/node.json').read_text())
    if not (ROOT/MAP).is_file() or not (ROOT/'etc/dkbox2-dns/config.json').is_file():raise ValueError('Сначала установите собственный DNS на ноде')
    registered=json.loads((ROOT/INVENTORY).read_text()).get(n['node']) if (ROOT/INVENTORY).exists() else None
    if registered and registered.get('ipv4')!=n['ipv4']:raise ValueError('Адрес зарегистрированного DNS изменился; нужна отдельная миграция')
    return policy.member({'id':n['node'],'host':registered['host'] if registered else n.get('dns_host',n['address']),'ipv4':n['ipv4']})

def authorization():
    keys,_=parse((ROOT/MAP).read_text())
    return [{'identity':name,'fingerprint':tx.digest(value.encode())} for name,value in keys.items()]


def build(request):
    if set(request)!={'operation','id','new','members','system_key','credentials','receipts'}:raise ValueError('Invalid prepare fields')
    local=identity();additions=request['new'] if isinstance(request['new'],list) else [request['new']]
    if not additions or len(additions)>16 or len({policy.member(n)['id'] for n in additions})!=len(additions):raise ValueError('Invalid additions')
    members=request['members'];is_new=local in additions
    if not isinstance(members,list) or not 1<=len(members)<=16 or len({policy.member(n)['id'] for n in members})!=len(members):raise ValueError('Invalid DNS members')
    if local not in members or any(n not in members for n in additions):raise ValueError('Node identity mismatch')
    system_key=policy.key(request['system_key']);changes={};before={}
    def load(name,default=None):
        value=raw(ROOT/name);before[name]=digest(value)
        return json.loads(value) if value is not None else copy.deepcopy(default)
    def put(name,value):
        old=raw(ROOT/name);before[name]=digest(old)
        data=value if isinstance(value,bytes) else encoded(value)
        if old!=data:changes[name]=data
    inv=load(INVENTORY,{})
    old_fleet=load('etc/dkbox2/dns-fleet.json',{})
    old_order=old_fleet.get('order',[n for n in ('de','nl','fi','ru') if n in inv]+sorted(set(inv)-{'de','nl','fi','ru'}))
    for node in members:inv=policy.inventory(inv,node)
    put(INVENTORY,inv)
    core=load(CORE)
    if not isinstance(core,dict):raise ValueError('Нужно установленное ядро Xray')
    extra=[n for n in members if n['id']!=local['id']] if is_new else additions
    put(CORE,policy.append_servers(core,extra,system_key))
    text=(ROOT/MAP).read_text();keys,match=parse(text)
    added={'fleet_'+request['id'][:20]:system_key}
    credentials=request['credentials']
    if not isinstance(credentials,list) or len(credentials)>1024:raise ValueError('Too many credentials')
    if is_new:
        for item in credentials:
            if set(item)!={'user','identity','key','receipt'} or not re.fullmatch('[a-z][a-z0-9_-]{0,63}',item['identity']):raise ValueError('Invalid credential')
            value=policy.key(item['key']);name=item['identity']
            if name in keys and keys[name]!=value:
                if item['user']!='owner':raise ValueError('Существующий личный DNS-ключ новой ноды защищён')
                name='fleet_owner_'+request['id'][:20]
            if item['user']!='owner' and any(k==value and n!=name for n,k in keys.items()):
                raise ValueError('Личный DNS-ключ уже принадлежит другой записи')
            added[name]=value
            receipt=item['receipt']
            if receipt is not None:
                op=token(receipt['operation'])
                if receipt['key']!=value or receipt['user']!=item['user'] or receipt['state']!='committed':raise ValueError('Invalid subscriber receipt')
                name='subscriber_'+receipt['user']
                if name!=item['identity']:raise ValueError('Subscriber identity mismatch')
                path='var/lib/dkbox2/subscriber-dns-node/'+op+'/state.json'
                existing=load(path)
                value_state={'user':receipt['user'],'identity':name,'key':value,'state':'committed','created':receipt['created']}
                if existing and any(existing.get(k)!=v for k,v in value_state.items()):raise ValueError('Existing subscriber receipt protected')
                if not existing:put(path,value_state)
    for name,value in added.items():
        if name in keys and keys[name]!=value:raise ValueError('DNS identity collision')
        if value in keys.values():continue
        keys[name]=value
    body='    default "";\n'+''.join('    /resolve/'+v+' '+k+';\n' for k,v in keys.items())
    put(MAP,(text[:match.start(2)]+body+text[match.end(2):]).encode())
    from coordinator_dns import copies
    for client in copies('var/lib/dkbox2/users/client-dns.json',ROOT):
        doc=load(client)
        if doc is not None:
            key_path='var/lib/dkbox2/users/coordinator-dns/keys.json' if '/coordinator-dns/' in client else 'var/lib/dkbox2/users/dns-keys.json'
            local_keys=load(key_path,{})
            eligible={c['user'] for c in credentials if local_keys.get(c['user'])==c['key']}
            for new in additions:doc=policy.overrides(doc,new,eligible)
            put(client,doc)
    # Native subscriptions opt into inventory only after keys are provisioned.
    order=[n for n in old_order if n in inv]+[n for n in inv if n not in old_order]
    put('etc/dkbox2/dns-fleet.json',{'version':1,'enabled':True,'order':order,'keys':[tx.digest(policy.key(c['key']).encode()) for c in credentials]})
    # Primary issue receipts are extended so later disable/revoke reaches new DNS.
    role=json.loads((ROOT/'etc/dkbox2/management.json').read_text())
    if request['receipts'] and role['role']!='primary':raise ValueError('Primary-only receipt updates')
    for expected in request['receipts']:
        op=token(expected['operation']);path='var/lib/dkbox2/subscriber-dns/'+op+'/state.json';state=load(path)
        original={k:v for k,v in expected.items() if k!='operation'}
        if state!=original:raise ValueError('Subscriber state changed')
        for new in additions:
            if new['id'] not in state['nodes']:state['nodes'].append(new['id'])
            if new['id'] not in state['confirmed']:state['confirmed'].append(new['id'])
        put(path,state)
    return changes,before,([system_key]+[c['key'] for c in credentials] if is_new else [system_key])


def prepare(request):
    op=token(request['id'])
    request_hash=tx.digest(encoded(request))
    if folder(op).exists():
        state=read(op)
        if state['request_hash']!=request_hash:raise ValueError('Operation replay mismatch')
        return public(op,state)
    changes,readset,probes=build(request);folder(op).mkdir(parents=True,mode=0o700)
    files=[]
    for i,(name,data) in enumerate(changes.items()):
        path=ROOT/name;old=raw(path);st=path.stat() if path.exists() else None
        if digest(old)!=readset[name]:raise ValueError('State changed during preparation')
        if old is not None:tx.atomic(folder(op)/(str(i)+'.before.json'),old)
        tx.atomic(folder(op)/(str(i)+'.after.json'),data)
        if name==CORE:tx.validate('xray',folder(op)/(str(i)+'.after.json'))
        files.append({'path':name,'index':i,'before':digest(old),'after':digest(data),'mode':st.st_mode&0o777 if st else (0o644 if name.startswith('etc/dkbox2/dns-') else 0o600),'uid':st.st_uid if st else 0,'gid':st.st_gid if st else 0})
    state={'state':'prepared','files':files,'readset':readset,'keys':probes,'new':request['new'],'system_key':request['system_key'],'created':time.time(),'request_hash':request_hash}
    state['fingerprint']=tx.digest(encoded(state));save(op,state);return public(op,state)


def verify_files(state,suffix):
    for f in state['files']:
        if digest(raw(ROOT/f['path']))!=f[suffix]:raise ValueError('Configuration changed externally')


def restore(op,state,suffix):
    content={}
    for f in state['files']:
        data=(folder(op)/(str(f['index'])+'.'+suffix+'.json')).read_bytes() if f[suffix] else None
        if digest(data)!=f[suffix]:raise ValueError('Damaged archive')
        content[f['path']]=data
    for f in state['files']:
        path=ROOT/f['path'];data=content[f['path']]
        if data is None:path.unlink(missing_ok=True)
        else:
            path.parent.mkdir(parents=True,exist_ok=True)
            tx.atomic(path,data,SimpleNamespace(st_mode=f['mode'],st_uid=f['uid'],st_gid=f['gid']))


def activate(state):
    tx.run(['nginx','-t']);tx.run(['systemctl','reload','nginx'])
    if any(f['path']==CORE for f in state['files']):tx.activate('xray')
    if (ROOT/'etc/systemd/system/dkbox2-subscription.service').exists():
        tx.run(['systemctl','restart','dkbox2-subscription']);tx.run(['systemctl','is-active','--quiet','dkbox2-subscription'])


def verify(op):
    state=read(op);verify_files(state,'after')
    from subscriber_dns_node import probe
    for k in state['keys']:probe(k)
    state['verified']=time.time();save(op,state);return public(op,state)


def verify_remote(op):
    import socket,ssl,http.client
    state=read(op);additions=state['new'] if isinstance(state['new'],list) else [state['new']]
    query=bytes.fromhex('abcd01000001000000000000076578616d706c6503636f6d0000010001')
    for node in additions:
        with socket.create_connection((node['ipv4'],443),timeout=15) as raw_socket:
            with ssl.create_default_context().wrap_socket(raw_socket,server_hostname=node['host']) as stream:
                request=('POST /resolve/'+state['system_key']+' HTTP/1.1\r\nHost: '+node['host']+'\r\nContent-Type: application/dns-message\r\nContent-Length: '+str(len(query))+'\r\nConnection: close\r\n\r\n').encode()+query
                stream.sendall(request);response=http.client.HTTPResponse(stream);response.begin();body=response.read(65536)
                if response.status!=200 or len(body)<12 or body[:2]!=query[:2] or not body[2]&128 or body[3]&15:raise ValueError('New remote DoH did not resolve query')
    return public(op,state)


def rollback(op):
    state=read(op)
    if state['state'] in ('prepared','rolled_back'):return public(op,state)
    if state['state']=='accepted':raise ValueError('Accepted enrollment requires a new operation')
    for f in state['files']:
        if digest(raw(ROOT/f['path'])) not in (f['before'],f['after']):raise ValueError('External changes block rollback')
    restore(op,state,'before');activate(state);verify_files(state,'before');state['state']='rolled_back';save(op,state)
    return public(op,state)


def handle(request):
    action=request.get('operation')
    if action=='identity' and set(request)=={'operation'}:return identity()
    if action=='authorization' and set(request)=={'operation'}:return authorization()
    if action=='prepare':return prepare(request)
    op=token(request.get('id'))
    if set(request)!={'operation','id'}|({'fingerprint'} if action=='apply' else set()):raise ValueError('Unknown fields')
    if not folder(op).exists():return {'id':op,'state':'absent'}
    state=read(op)
    if action=='status':return public(op,state)
    if action=='rollback':return rollback(op)
    if action=='verify':return verify(op)
    if action=='verify-remote':return verify_remote(op)
    if action=='apply':
        if state['fingerprint']!=request['fingerprint']:raise ValueError('Stale preview')
        if state['state'] in ('applied','held','accepted'):return verify(op)
        if state['state']!='prepared':raise ValueError('Cannot reapply')
        from native_core_update import ensure_idle
        ensure_idle()
        if tx.pending():raise ValueError('Pending configuration transaction')
        tx.run(['systemctl','is-active','--quiet','dkbox2-dns-enrollment-node-recovery.timer'])
        for name,expected in state['readset'].items():
            if digest(raw(ROOT/name))!=expected:raise ValueError('Configuration changed since preview')
        state.update(state='applying',deadline=time.time()+600);save(op,state)
        try:
            restore(op,state,'after');activate(state);state['state']='applied';save(op,state);return verify(op)
        except BaseException:rollback(op);raise
    if action=='hold':
        if state['state'] not in ('applied','held'):raise ValueError('Not applied')
        verify(op);state=read(op);state['state']='held';save(op,state);return public(op,state)
    if action=='accept':
        if state['state']=='accepted':return public(op,state)
        if state['state']!='held':raise ValueError('All participants must be held before commit')
        verify_files(state,'after');state['state']='accepted';save(op,state);return public(op,state)
    raise ValueError('Unknown operation')


def recover():
    for p in BASE.glob('*/state.json'):
        state=json.loads(p.read_text())
        if state['state'] in ('applying','applied') and state.get('deadline',0)<time.time():rollback(p.parent.name)


def main():
    import sys
    from native_core_update import config_lock
    if os.geteuid()!=0:raise ValueError('Administrator required')
    os.umask(0o077)
    with config_lock():
        if sys.argv[1:]==['recover']:recover();return
        raw_request=sys.stdin.buffer.read(1048577)
        if len(raw_request)>1048576:raise ValueError('Request too large')
        result=handle(json.loads(raw_request));print(json.dumps({'ok':True,'result':result}))


if __name__=='__main__':
    try:main()
    except Exception:
        print(json.dumps({'ok':False,'error':'DNS enrollment failed; inspect private receipt'}));raise SystemExit(1)
