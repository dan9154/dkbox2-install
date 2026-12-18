"""Cold standby of the management archive, separate from native working files."""
import base64
import hashlib
import itertools
import json
import os
from pathlib import Path
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import management_snapshot as ms
import cluster_menu as cm
import orbit_authority as orbit

STORE=Path('/var/lib/dkbox2/cluster/standby')
LIMIT=12*1024*1024


def encode(data):
    return base64.b64encode(data).decode('ascii')


def decode(text):
    return base64.b64decode(text,validate=True)


def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def seal(raw,state):
    """Wrap the data key for every minimal majority. Each node keeps only
    its own random contributions. At most 35 groups for seven nodes."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    members=state['members']
    if not 2<=len(members)<=7 or len(raw)>LIMIT:raise ValueError('Archive outside limits')
    key=os.urandom(32)
    nonce=os.urandom(12)
    header=dict(version=1,state=state,sha256=sha(raw),nonce=encode(nonce))
    cipher=AESGCM(key).encrypt(nonce,raw,canonical(header))
    fragments={m:{} for m in members}
    wraps={}
    for i,group in enumerate(itertools.combinations(members,len(members)//2+1)):
        parts=[os.urandom(32) for _ in group]
        for n,b in zip(group,parts):fragments[n][str(i)]=encode(b)
        wrap=hashlib.sha256(b'dkbox-standby-v1'+b''.join(parts)).digest()
        wraps[str(i)]=encode(AESGCM(wrap).encrypt(nonce,key,canonical([header,group])))
    obj=dict(header=header,cipher=encode(cipher),wraps=wraps)
    return {n:dict(node=n,archive=obj,parts=fragments[n]) for n in members}


def restore(packets,state):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nodes={p['node']:p for p in packets}
    if len(nodes)!=len(packets) or not nodes or not nodes.keys()<=set(state['members']):
        raise ValueError('Invalid standby group')
    obj=packets[0]['archive']
    if any(p['archive']!=obj for p in packets):raise ValueError('Different generations')
    header=obj['header']
    if header['state']!=state or header['version']!=1:raise ValueError('Wrong revision')
    nonce=decode(header['nonce'])
    for i,group in enumerate(itertools.combinations(state['members'],len(state['members'])//2+1)):
        if not set(group)<=nodes.keys():continue
        parts=[decode(nodes[n]['parts'][str(i)]) for n in group]
        wrap=hashlib.sha256(b'dkbox-standby-v1'+b''.join(parts)).digest()
        key=AESGCM(wrap).decrypt(nonce,decode(obj['wraps'][str(i)]),canonical([header,group]))
        data=AESGCM(key).decrypt(nonce,decode(obj['cipher']),canonical(header))
        if sha(data)!=header['sha256']:raise ValueError('Archive integrity failure')
        return data
    raise ValueError('No majority')


def store(packet,node,state,sender,root=STORE):
    obj=packet['archive']
    if (packet['node']!=node or node not in state['members'] or sender!=state['primary']
            or obj['header']['state']!=state or obj['header']['version']!=1
            or len(canonical(packet))>18*1024*1024):
        raise ValueError('Unverified standby')
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    orbit.write(root/'pending',canonical(packet))


def commit(node,state,sender,ident,root=STORE):
    packet=orbit.read(root/'pending')
    if (packet['node']!=node or sender!=state['primary'] or sha(canonical(packet['archive']))!=ident
            or packet['archive']['header']['state']!=state):raise ValueError('Different generation')
    path=root/'current'
    if path.exists():
        old=path.read_bytes()
        if old==canonical(packet):return
        orbit.write(root/'previous',old)
    orbit.write(path,canonical(packet))


def snapshot(state,root='/'):
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        f=Path(tmp)/'snapshot.tar'
        info=ms.export(root,f)
        if f.stat().st_size>LIMIT:raise ValueError('Standby exceeds limit')
        ms.inspect(f)
        data=f.read_bytes()
        if sha(data)!=info['sha256']:raise ValueError('Snapshot changed')
        return data


def replicate(c,state,send,prepared=None):
    if state['primary']!=c['node']:raise ValueError('Only the current publisher can archive')
    done=STORE/'confirmed'
    if done.exists():
        receipt=orbit.read(done)
        if receipt['state']==state and 0<=time.time()-receipt['at']<600:
            from cluster_election import enabled
            if not enabled(c) or receipt.get('sha256')==sha(snapshot(state)):return 'unchanged'
    raw=snapshot(state)
    if raw!=snapshot(state):raise ValueError('Management changes in progress')
    copies=seal(raw,state)
    check=[copies[n] for n in state['members'][:len(copies)//2+1]]
    if restore(check,state)!=raw:raise ValueError('Standby readback failed')
    latest=cm.local(c,'status')
    if latest['frozen'] or latest['state']!=state:raise ValueError('State changed')
    ident=sha(canonical(check[0]['archive']))
    def put(n):
        try:
            if n==c['node']:
                store(copies[n],n,state,n,STORE)
                return True
            return send(c,n,dict(action='standby',packet=copies[n]),25)
        except Exception:return False
    with ThreadPoolExecutor(max_workers=7) as pool:
        staged=[n for n,ok in zip(state['members'],pool.map(put,state['members'])) if ok]
        if len(staged)<=len(copies)//2 or c['node'] not in staged:return 0
        if prepared:prepared(state,ident,sha(raw))
        def promote(n):
            try:
                if n==c['node']:
                    commit(n,state,n,ident,STORE)
                    return True
                return send(c,n,dict(action='commit-standby',ident=ident),12)
            except Exception:return False
        count=sum(pool.map(promote,staged))
    if count==len(copies):
        orbit.write(done,canonical(dict(state=state,at=int(time.time()),count=count,sha256=sha(raw))))
    return count
