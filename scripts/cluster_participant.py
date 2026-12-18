"""Local participant; called under the exclusive cluster write lock.

No arbitrary command or filesystem path is accepted from a remote request.
Native conflicts fail closed. Transport callbacks perform pinned SSH checks.
"""
import json
from pathlib import Path
import sqlite3
import subprocess
from contextlib import closing
import cluster_native as native
import management_snapshot as snapshot


class Participant:
    TIMERS=('dkbox2-management-jobs','dkbox2-chain-recovery','dkbox2-relay-recovery','dkbox2-dns-enrollment-recovery','dkbox2-cluster-sync')
    def __init__(self,c,sender,channels,adapter,root=Path('/')):
        self.c=c;self.sender=sender;self.root=Path(root);self.channels=channels;self.adapter=adapter
    def go(self,command,payload=None):
        p=subprocess.run([self.c['binary'],'-db',self.c['database'],'-node',self.c['node'],'-sender',self.sender,command],input=json.dumps(payload) if payload is not None else None,text=True,encoding='utf-8',capture_output=True,timeout=45)
        if p.returncode:raise ValueError('Cluster operation not confirmed')
        return json.loads(p.stdout) if p.stdout.strip() else None
    def pending(self):
        total=0
        for path in (self.root/'var/lib/dkbox2/user-entry-transactions').glob('*/state.json'):
            if json.loads(path.read_text())['state'] not in ('committed','rolled_back'):total+=1
        for name,table in snapshot.DATABASES.items():
            p=self.root/name
            if p.exists():
                with closing(sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True)) as db:
                    total+=sum(s not in snapshot.TERMINAL for s, in db.execute('select state from '+table))
        return total
    def status(self):
        s=self.go('status');s['node']=self.c['node'];s['pending_operations']=self.pending();s['adapter_ready']=self.adapter(self.c,s)
        marker=Path(self.c['database']).parent/'native-handover.pending'
        s['native_pending']=marker.read_text() if marker.exists() else None
        return s
    def preflight(self,previous,target):
        if self.sender!=previous['primary']:raise ValueError('Only previous coordinator may transfer')
        s=self.status()
        if s['state']!=previous or not s['adapter_ready'] or s['pending_operations']:raise ValueError('Participant preflight failed')
        role=json.loads((self.root/'etc/dkbox2/management.json').read_text())
        if role['node']!=self.c['node'] or role['primary']!=previous['primary']:raise ValueError('Native role mismatch')
        if not (self.root/'etc/dkbox2/cluster-handover-enabled').is_file():raise ValueError('Handover not enabled on this prepared node')
        if self.root==Path('/'):
            for name in self.TIMERS:
                for suffix in ('.service','.timer'):
                    if not (self.root/'etc/systemd/system'/(name+suffix)).is_file():raise ValueError('Coordinator service not prepared: '+name)
        self.channels(previous,target)
        # Target must have its bounded management channels prepared separately;
        # no operator key is copied or replaced during transfer.
        return True
    def freeze(self,ident,previous):
        from cluster_election import enabled
        if enabled(self.c):raise ValueError('Для плановой смены сначала завершите режим аварийных выборов')
        folder=native.directory(self.root,ident);plan=folder/'previous.json';raw=json.dumps(previous,sort_keys=True).encode()
        if plan.exists() and plan.read_bytes()!=raw:raise ValueError('Transfer ID conflict')
        native.atomic(plan,raw)
        marker=Path(self.c['database']).parent/'native-handover.pending'
        if marker.exists() and marker.read_text()!=ident:raise ValueError('Another native transfer is pending')
        native.atomic(marker,ident.encode());self.go('freeze',previous)
    def export_native(self,ident):
        folder=native.directory(self.root,ident);p=folder/'source.tar'
        if not self.go('status')['frozen']:raise ValueError('Source must be frozen')
        if not p.exists():snapshot.export(self.root,p)
        snapshot.inspect(p);return p.read_bytes()
    def stage_native(self,ident,archive,checksum):
        if native.sha(archive)!=checksum or len(archive)>snapshot.LIMIT+8*1024*1024:raise ValueError('Invalid native archive')
        if not self.go('status')['frozen']:raise ValueError('Target must be frozen')
        folder=native.directory(self.root,ident);p=folder/'incoming.tar'
        if p.exists() and p.read_bytes()!=archive:raise ValueError('Archive replay differs')
        native.atomic(p,archive);native.prepare(self.root,ident,p,self.c['node']);return checksum
    def decide(self,certificate):
        if self.c['node']!=certificate['previous']['primary'] or self.sender!=self.c['node']:raise ValueError('Not decision authority')
        folder=native.directory(self.root,certificate['id']);p=folder/'proposed-certificate.json';raw=json.dumps(certificate,sort_keys=True).encode()
        if p.exists() and p.read_bytes()!=raw:raise ValueError('Conflicting decision proposal')
        native.atomic(p,raw)
        result=self.go('decide',{'id':certificate['id'],'previous':certificate['previous'],'target':certificate['next']['primary'],'proofs':certificate['proofs']})
        if result!=certificate['next']:raise ValueError('Different committed decision')
        return certificate
    def decision(self,ident):
        p=native.directory(self.root,ident)/'proposed-certificate.json'
        return self.decide(json.loads(p.read_text())) if p.exists() else None
    def adopt(self,certificate):self.go('adopt',{'certificate':certificate})
    def apply_native(self,certificate,import_archive):
        s=self.go('status')
        if not s['frozen'] or s['state']!=certificate['next']:raise ValueError('Durable decision and fence required')
        if import_archive!=(self.c['node']==certificate['next']['primary']):raise ValueError('Only new primary imports management data')
        native.apply(self.root,certificate['id'],certificate,self.c['node'],import_archive)
    def ready(self,certificate):
        return native.ready(self.root,certificate['id'],certificate,self.c['node'],self.c['node']==certificate['next']['primary']) and self.adapter(self.c,self.go('status'))
    def activate(self,certificate,ready):
        if not self.ready(certificate):raise ValueError('Native state not ready')
        self.go('activate',{'certificate':certificate,'ready':ready})
    def finish(self,certificate):
        s=self.go('status')
        if s['frozen'] or s['state']['epoch']!=certificate['next']['epoch'] or s['state']['primary']!=certificate['next']['primary']:raise ValueError('Activation not confirmed')
        marker=Path(self.c['database']).parent/'native-handover.pending'
        if marker.exists():
            if marker.read_text()!=certificate['id']:raise ValueError('Different pending handover')
            if self.root==Path('/'):
                action='enable' if self.c['node']==certificate['next']['primary'] else 'disable'
                for name in self.TIMERS:subprocess.run(['systemctl',action,'--now',name+'.timer'],check=True,capture_output=True,timeout=30)
            marker.unlink()
    def cancel(self,ident,previous):
        marker=Path(self.c['database']).parent/'native-handover.pending'
        if marker.exists() and marker.read_text()!=ident:raise ValueError('Different transfer')
        self.go('cancel-freeze',previous)
        if marker.exists():
            marker.unlink()
