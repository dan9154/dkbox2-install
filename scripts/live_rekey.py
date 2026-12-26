"""Bounded VLESS key replacement on one verified local Xray instance.

Only a UUID changes. User labels, counters, routes, flow and other clients
must survive. Refuse unavailable APIs rather than restarting a shared core.
"""
import copy
import json
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

import native_transaction as tx


def changes(before, after):
    candidate=copy.deepcopy(before)
    changes=[]
    for inbound, target in zip(candidate['inbounds'],after['inbounds']):
        if inbound==target:
            continue
        tag=inbound['tag']
        if inbound.get('protocol')!='vless' or not re.fullmatch('[a-zA-Z0-9._-]{1,100}',tag):
            raise ValueError('Unsupported entry for online replacement')
        for old,new in zip(inbound['settings']['clients'],target['settings']['clients']):
            if old==new:
                continue
            if (not re.fullmatch('user-[a-f0-9]{24}-[a-f0-9]{16}@dkbox',old.get('email',''))
                    or set(old)-{'id','email','flow','level'} or dict(old,id=new['id'])!=new
                    or any(str(uuid.UUID(c['id']))!=c['id'] for c in (old,new))):
                raise ValueError('Not a personal UUID-only change')
            changes.append((tag,dict(old),dict(new)))
            old['id']=new['id']
    if not changes or candidate!=after:
        raise ValueError('Unexpected changes beside personal credentials')
    return changes


def meter_plan(manifest, runtime, desired, delta):
    """Update only a pinned configuration and its specific personal UUIDs."""
    import hashlib
    from ingress_meter import digest
    def fingerprint(config):
        return hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()
    result=copy.deepcopy(manifest)
    prior=copy.deepcopy(runtime)
    for tag,old,new in delta:
        inbound,=[i for i in prior['inbounds'] if i['tag']==tag]
        user,=[c for c in inbound['settings']['clients'] if c.get('email')==old['email']]
        user['id']=old['id']
    if manifest['config'] not in {fingerprint(prior),fingerprint(desired)}:
        raise ValueError('Unreviewed meter configuration')
    plan=result['plan']
    for _,old,new in delta:
        a,b=digest(old['id']),digest(new['id'])
        if (a in plan)==(b in plan):
            raise ValueError('Unverified credential coverage')
        uid=plan.pop(a if a in plan else b)
        if not old['email'].startswith('user-'+uid[:24]+'-'):
            raise ValueError('Unexpected meter owner')
        plan[b]=uid
    result['config']=fingerprint(desired)
    return result


def requires_manifest(approved, roster, timer=Path('/etc/systemd/system/timers.target.wants/dkbox2-ingress-sample.timer')):
    """The installer always seeds the IP roster, even on unmetered hosts."""
    # A missing pin on an existing meter must still stop changes. In particular
    # retain the guard for an emptied directory and dangling enablement links.
    if timer.is_symlink() or timer.exists():
        return True
    folder = approved.parent
    if folder.is_symlink():
        return True
    if roster.is_symlink():
        raise ValueError('Unsafe IP roster')
    if not roster.exists():
        return folder.exists()
    if not roster.is_file():
        raise ValueError('Invalid IP roster')
    if json.loads(roster.read_bytes()) != 'cluster':
        return True
    if not folder.exists():
        return False
    # Account sync also runs on fresh, unmetered nodes. Its empty coverage
    # snapshot alone is not an enrollment. All other states require the pin.
    coverage = folder/'coverage.json'
    if (not folder.is_dir() or set(folder.iterdir()) != {coverage}
            or coverage.is_symlink() or not coverage.is_file()
            or coverage.stat().st_mode & 0o077 or coverage.stat().st_size > 65536):
        return True
    try:
        data = json.loads(coverage.read_bytes())
    except ValueError:
        return True
    return not (isinstance(data, dict) and set(data) == {'epoch','at','members','plan'}
                and type(data['epoch']) is int and type(data['at']) is int
                and isinstance(data['members'], list) and data['members']
                and all(isinstance(n,str) and n for n in data['members'])
                and data['plan'] == {})


class LiveUsers:
    def __init__(self, runtime=Path('/run/dkbox-xray-pairs/config.json'),
                 binary='/usr/local/lib/dkbox-xray/xray', running=None, manifest=None):
        self.manifest=manifest
        self.binary=binary
        self.runtime=runtime
        if running is None:
            from ingress_meter import running
            from ingress_seats import APPROVED, ROSTER
            # A fresh standalone install can precede traffic accounting.
            # Never silently skip an existing installation with a lost ledger.
            if requires_manifest(APPROVED, ROSTER):
                self.manifest=APPROVED
            alternate=Path('/run/dkbox-xray-routing/server.json')
            if alternate.is_file():
                pid=subprocess.check_output(['systemctl','show','-p','MainPID','--value',
                                             'dkbox-xray.service'],text=True,timeout=3).strip()
                if not pid.isdigit() or int(pid)<2:
                    raise ValueError('Xray unavailable')
                args=(Path('/proc')/pid/'cmdline').read_bytes().split(b'\0')
                if bytes(alternate) in args:
                    self.runtime=alternate
        self.running=running

    def api(self,op,*args):
        r=subprocess.run([self.binary,'api',op,'--server=127.0.0.1:10095','-timeout=3',*args],
                         capture_output=True,timeout=5)
        if r.returncode:
            raise ValueError('Не удалось подтвердить замену ключа через локальный Xray')
        if op=='inbounduser':
            return json.loads(r.stdout).get('users',[])

    def roster(self,tag):
        users=self.api('inbounduser','-tag='+tag)
        result={}
        for user in users:
            account=user['account']
            name=user.get('email','').lower()
            if name in result or account.get('_TypedMessage_')!='xray.proxy.vless.Account':
                raise ValueError('Ambiguous runtime roster')
            result[name]=(account['id'],account.get('flow',''),user.get('level',0))
        return result

    def put(self,tag,client):
        # The CLI consumes a JSON file. Never put credentials on argv.
        cfg=dict(inbounds=[dict(tag=tag,protocol='vless',listen='127.0.0.1',port=1,
                                settings=dict(decryption='none',clients=[client]))])
        with tempfile.TemporaryDirectory(dir=self.runtime.parent) as tmp:
            path=Path(tmp)/'client.json'
            tx.atomic(path,json.dumps(cfg).encode())
            self.api('adu',str(path))

    def sync(self,before,after,*,prepare=False):
        delta=changes(before,after)
        epoch,runtime=self.running()
        raw=self.runtime.read_bytes()
        api=runtime.get('api',{})
        if (self.runtime.is_symlink() or json.loads(raw)!=runtime or
                api.get('listen')!='127.0.0.1:10095' or 'HandlerService' not in api.get('services',())):
            raise ValueError('Нужен локальный HandlerService. Автоперезапуск Xray запрещён.')
        desired=copy.deepcopy(runtime)
        pending=[]
        rosters={}
        for tag,old,new in delta:
            inbound,=[i for i in desired['inbounds'] if i['tag']==tag and i['protocol']=='vless']
            name=old['email']
            client,=[c for c in inbound['settings']['clients'] if c.get('email')==name]
            if client not in (old,new) or (prepare and client!=old):
                raise ValueError('Runtime differs from planned client')
            if tag not in rosters:
                rosters[tag]=self.roster(tag)
            roster=rosters[tag]
            value=roster.get(name)
            previous=(old['id'],old.get('flow',''),old.get('level',0))
            target=(new['id'],*previous[1:])
            if (prepare and value!=previous) or value not in (previous,target,None):
                raise ValueError('Live key differs from planned key')
            if any(k!=name and v[0] in (old['id'],new['id']) for k,v in roster.items()):
                raise ValueError('Credential belongs to another account')
            if value!=target:
                pending.append((tag,name,new,value))
            client['id']=new['id']
            roster[name]=target
        if self.manifest is not None:
            if self.manifest.is_symlink():raise ValueError('Unexpected meter manifest')
            manifest=self.manifest.read_bytes()
            updated=meter_plan(json.loads(manifest),runtime,desired,delta)
        if prepare:
            return
        if self.running()[0]!=epoch:
            raise ValueError('Xray changed before replacement')
        for tag,name,client,value in pending:
            if self.roster(tag).get(name)!=value:
                raise ValueError('Registration changed during replacement')
            if value is not None:
                self.api('rmu','-tag='+tag,name)
            self.put(tag,client)
        for tag,expected in rosters.items():
            if self.roster(tag)!=expected:
                raise ValueError('Runtime replacement not confirmed')
        if self.running()[0]!=epoch or self.runtime.read_bytes()!=raw:
            raise ValueError('Xray changed during replacement')
        if desired!=runtime:
            tx.atomic(self.runtime,json.dumps(desired,separators=(',',':')).encode(),self.runtime.stat())
        if self.manifest is not None:
            if self.manifest.read_bytes()!=manifest:raise ValueError('Meter changed')
            tx.atomic(self.manifest,json.dumps(updated).encode(),self.manifest.stat())
