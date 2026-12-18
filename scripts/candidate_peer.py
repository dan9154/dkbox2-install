"""Add-only service channels for future coordinators. No operator credentials."""
import ipaddress
import json
import os
from pathlib import Path
import subprocess as sp
import sys

import cluster_menu as cm
import peer_registration as peer


def endpoint(c,node):
    args=cm.remote_args(c,node,'handover')
    out=sp.check_output(['ssh','-G',*args[1:-1]],text=True,timeout=10)
    cfg=dict(line.split(' ',1) for line in out.splitlines() if ' ' in line)
    address=str(ipaddress.IPv4Address(cfg['hostname']))
    port=int(cfg['port'])
    pin=address if port==22 else f'[{address}]:{port}'
    keys=Path(cfg['userknownhostsfile'])
    if not keys.is_absolute() or keys.is_symlink() or keys.stat().st_mode & 0o022:
        raise ValueError('Unsafe host key file')
    matches=[peer.public_key(' '.join(row[1:])) for row in map(str.split,keys.read_text().splitlines())
             if len(row)>=3 and row[0]==pin and row[1]=='ssh-ed25519']
    if len(matches)!=1:raise ValueError('Unknown or ambiguous peer identity')
    return address,port,matches[0]


def check(c,node):
    status=cm.local(c,'status')
    state=status['state']
    if (node==c['node'] or node not in state['members'] or c['node'] not in state['members']
            or status['frozen']):raise ValueError('Invalid member or transfer pending')
    return state


def offer(c,target):
    check(c,target)
    info=peer.prepare(target)
    return dict(sender=c['node'],target=target,key=info['public_key'],fingerprint=info['fingerprint'])


def accept(c,sender,data):
    if os.environ.get('SSH_ORIGINAL_COMMAND'):raise ValueError('Local enrollment required')
    check(c,sender)
    if data['sender']!=sender or data['target']!=c['node']:raise ValueError('Wrong service channel')
    address,_,_=endpoint(c,sender)
    return peer.authorize(sender,address,data['key'],data['fingerprint'],candidate=True)


def register(c,node):
    state=check(c,node)
    address,port,host=endpoint(c,node)
    from management_jobs import nodes
    if node in nodes():
        result=peer.probe(peer.SSH_CONFIG,node,state['primary'],address)
        return result['node']==node
    result=peer.register(node,address,port,host,peer.fingerprint(host),state['primary'],future_primary=c['node'])
    return result['registered']


def enroll(c):
    # Only the local, explicitly opted-in timer may add a restricted key.
    # A peer can return its own public offer, never an arbitrary command.
    from cluster_election import enabled
    if not enabled(c) or os.getenv('SSH_ORIGINAL_COMMAND'):raise ValueError('Not enrolled')
    members=cm.local(c,'status')['state']['members']
    for n in members:
        if n==c['node']:continue
        args=cm.remote_args(c,n,'handover')
        args[-1]='handover-candidate-key'
        reply=sp.run(args,check=True,capture_output=True,timeout=20)
        if len(reply.stdout)>2048:raise ValueError('Oversize key offer')
        data=json.loads(reply.stdout)
        if data.get('existing') is True:continue
        accept(c,n,data)
    from management_jobs import nodes
    for n in members:
        if n!=c['node'] and n not in nodes():register(c,n)


def permitted(c,sender):
    state=check(c,sender)
    if sender!=state['primary']:return False
    role=json.loads(Path('/etc/dkbox2/management.json').read_text())
    if role['primary']!=sender or role['node']!=c['node']:return False
    policy=Path('/etc/dkbox2/coordinator-auto.json')
    if policy.exists() or policy.is_symlink():
        from cluster_election import enabled,tx
        if not enabled(c):return False
        with tx(c) as (_,s,record,frozen,_bundle):
            if frozen or s!=state or record['vote'] or not record['holds']:return False
    return True


def serve(c,sender):
    cmd=os.environ.get('SSH_ORIGINAL_COMMAND','')
    check(c,sender)
    data=None
    if cmd=='control':
        data=sys.stdin.buffer.read(32769)
        if len(data)>32768:raise ValueError('Request too large')
        identity=json.loads(data)=={'action':'node-identity','params':{}}
    else:identity=False
    if not identity and not permitted(c,sender):raise ValueError('Inactive coordinator')
    return sp.run(['/usr/bin/python3',str(Path(__file__).with_name('management-peer.py'))],
                  input=data).returncode


if __name__=='__main__':
    if len(sys.argv)!=2 or os.geteuid()!=0 or not os.getenv('SSH_ORIGINAL_COMMAND'):raise SystemExit('Denied')
    try:raise SystemExit(serve(cm.settings(),peer.identifier(sys.argv[1])))
    except Exception:raise SystemExit('Service channel unavailable') from None
