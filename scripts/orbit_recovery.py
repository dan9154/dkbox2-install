"""Emergency distributor of *already published* snapshots, not a native writer.

All witness replies arrive on separate forced SSH channels. A distributor
can never change the epoch, primary, users, routing, or the source database.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import json
import os
import subprocess as sp
import sys
import time
import uuid

import cluster_menu as cm
import orbit_authority as orbit
from subscription_quorum import Ballot, digest, now, LEASE, WINDOW

ROOT = Path('/var/lib/dkbox2/orbit-recovery')
HELPER = Path('/opt/dkbox2/bin/dkbox-quorum')
COMMAND = 'handover-orbit-recovery'


def choice(z, h, state, at):
    nodes = [e['node'] for e in z['endpoints']]
    if (len(nodes) != len(set(nodes)) or set(nodes) != set(state['members'])
            or not 0 <= at - h['at'] <= z['interval'] * 2 + 5
            or h['conflict'] or h['floor'][0] != state['epoch']
            or h['floor'][1] < state['revision']
            or (h['floor'][1] == state['revision'] and h['floor'][2] != state['snapshot'])
            or h.get('checkpoint') != [*h['floor'], sorted(nodes)]):
        raise ValueError('Unconfirmed group or snapshot')
    def usable(node, fresh=False):
        return any(key.startswith(node+'/') and status == 'ok'
                   and h['streaks'].get(key,0) >= 3
                   and (not fresh or key not in h['cached'])
                   for key,status in h['reasons'].items())
    if usable(state['primary'], True):
        return None
    return next((n for n in nodes if n != state['primary'] and usable(n)), None)


def context(c):
    s = cm.local(c,'status')
    if s['frozen'] or (Path(c['database']).parent/'native-handover.pending').exists():
        raise ValueError('Transfer pending')
    state = s['state']
    h = orbit.read(orbit.STATE/'health.json')
    z = orbit.read(orbit.PUBLIC)
    leader = choice(z,h,state,time.time())
    wanted = dict(state,revision=h['floor'][1],snapshot=h['floor'][2])
    return state,wanted,leader,h


class Witness(Ballot):
    def __init__(self,state,root=ROOT,clock=now,boot=None):
        self.clock=clock
        self.boot=boot or Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.group=digest(['recovery-v1',state])
        root.mkdir(parents=True,exist_ok=True,mode=0o700)
        self.path=root/'votes.db'

    def confirm(self,leader,nonce,grant=False):
        idea=digest([self.group,leader,nonce])
        with closing(self.db()) as db:
            row=db.execute('SELECT boot,idea,holder,expires FROM vote WHERE id=1').fetchone()
            t=self.clock()
            if t<LEASE:return False
            if row and row[0]==self.boot and row[3]>t:
                return row[1:3]==(idea,leader)
            if not grant:return False
            db.execute('INSERT OR REPLACE INTO vote VALUES(1,?,?,?,?,?)',
                       (self.boot,idea,t,leader,t+LEASE))
            db.commit()
            return True


def rpc(c,node,req,timeout=9):
    args=cm.remote_args(c,node,'handover')
    args[-1]=COMMAND
    r=sp.run(args,input=json.dumps(req),text=True,capture_output=True,timeout=timeout,check=True)
    return json.loads(r.stdout)=={'node':node,'ok':True}


def collect(c,leader,state,nonce,grant):
    def vote(node):
        try:
            if node==c['node']:
                return grant and Witness(state).confirm(leader,nonce,True)
            return rpc(c,node,dict(action='grant' if grant else 'check',nonce=nonce,
                                    leader=leader,group=digest(state)))
        except Exception:
            return False
    with ThreadPoolExecutor(max_workers=7) as pool:
        return [n for n,ok in zip(state['members'],pool.map(vote,state['members'])) if ok]


def receive(c,sender,req):
    if req.get('action') in ('standby','commit-standby'):
        from cluster_standby import store,commit
        current=cm.local(c,'status')
        live=current['state']
        if current['frozen'] or sender!=live['primary'] or sender==c['node']:return False
        if req['action']=='standby':store(req['packet'],c['node'],live,sender)
        else:commit(c['node'],live,sender,req['ident'])
        return True
    state,wanted,leader,h=context(c)
    nonce=req['nonce']
    if (not leader or req['leader']!=leader or req['group']!=digest(wanted)
            or sender not in state['members'] or sender==c['node']
            or not isinstance(nonce,str) or uuid.UUID(hex=nonce).hex!=nonce):
        return False
    action=req['action']
    if action in ('grant','check'):
        if state!=wanted or (action=='grant' and leader!=sender):return False
        return Witness(state).confirm(leader,nonce,action=='grant')
    if (action!='repair' or sender!=leader or c['node']==state['primary']
            or state['revision']>=wanted['revision'] or req['snapshot']['state']!=wanted):
        return False
    start=now()
    votes=collect(c,leader,wanted,nonce,False)
    if leader not in votes or len(votes)<=len(state['members'])//2:return False
    from cluster_fence import access
    with access():
        if context(c)[:3]!=(state,wanted,leader) or now()-start>=WINDOW:return False
        payload=dict(id=nonce,snapshot=req['snapshot'],votes=votes)
        # No shell or caller-controlled path/argv. The helper is installed locally.
        env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}
        sp.run([str(HELPER if HELPER.exists() else c['binary']),'-node',c['node'],'-db',c['database'],'-sender',leader,'recover-replica'],
               input=json.dumps(payload),text=True,capture_output=True,timeout=20,check=True,env=env)
        return cm.local(c,'status')['state']==wanted


def serve(c,sender):
    if sys.stdin.isatty() or sys.stdout.isatty():raise ValueError('Denied')
    line=sys.stdin.buffer.read((65<<20)+1)
    if len(line)>65<<20:raise ValueError('Oversize')
    print(json.dumps(dict(node=c['node'],ok=receive(c,sender,json.loads(line)))))


def tick(c):
    state,wanted,leader,h=context(c)
    if not leader:
        if c['node']==state['primary'] and state==wanted:
            from cluster_standby import replicate
            return dict(mode='normal',standby=replicate(c,state,rpc))
        return dict(mode='normal')
    if c['node']!=leader or state!=wanted:return dict(mode='standby')
    start=now()
    nonce=uuid.uuid4().hex
    voters=collect(c,leader,state,nonce,True)
    if leader not in voters or len(voters)<=len(state['members'])//2 or now()-start>=WINDOW:
        return dict(mode='no-grant')
    targets=[n for n in state['members'] if n not in (leader,state['primary'])
             and any(k.startswith(n+'/') and v=='behind' for k,v in h['reasons'].items())]
    repaired=[]
    if targets:
        snapshot=cm.local(c,'export')
        if snapshot['state']!=wanted:raise ValueError('Version changed')
        req=dict(action='repair',nonce=nonce,leader=leader,group=digest(wanted),snapshot=snapshot)
        def send(n):
            try:return now()-start<WINDOW and rpc(c,n,req,35)
            except Exception:return False
        with ThreadPoolExecutor(max_workers=6) as pool:
            repaired=[n for n,ok in zip(targets,pool.map(send,targets)) if ok]
    return dict(mode='distribution',node=leader,revision=state['revision'],
                votes=len(voters),requested=targets,repaired=repaired)


def report(c):
    from cluster_standby import STORE
    z=orbit.read(orbit.PUBLIC)
    h=orbit.read(orbit.STATE/'health.json')
    s=cm.local(c,'status')
    state=s['state']
    age=int(time.time()-h['at'])
    lines=[z['zone']+' · '+c['node'].upper(),
           'Изменения пользователей — '+state['primary'].upper()+(' · приостановлены' if s['frozen'] else ''),
           'Версия на ноде — '+str(state['revision'])]
    if not 0<=age<=2*z['interval']+5:
        return '\n'.join(lines+['⚠ Сводка устарела. Текущий маршрут неизвестен.'])
    lines.append('Проверено '+str(age)+' с назад · версия '+str(h['floor'][1]))
    for family,label in [('A','IPv4'),('AAAA','IPv6')]:
        target=h['targets'].get(family)
        label+=' — '+(target.upper() if target else 'нет подтверждённого адреса')
        if target and target+'/'+family in h.get('cached',[]):label+=' · сохранённая копия'
        lines.append(label)
    lines.append('Версию подтвердили '+str(len(h.get('witnesses',[])))+' из '+str(len(z['endpoints'])))
    if h.get('cached'):lines.append('⚠ Копии старше часа. Новые отзывы доступа могли ещё не дойти.')
    try:
        candidate=choice(z,h,state,time.time())
        if candidate:lines.append('Кандидат на восстановление копий — '+candidate.upper())
        else:lines.append('Основной источник доступен' if any(
            t.startswith(state['primary']+'/') and v=='ok' and t not in h['cached']
            for t,v in h['reasons'].items()) else 'Подходящего резерва пока нет')
    except ValueError:lines.append('Согласованность версий пока не подтверждена')
    if (STORE/'current').exists():
        backup=orbit.read(STORE/'current')['archive']['header']['state']
        lines.append('Архив управления · версия '+str(backup['revision'])+
                     (' · совпадает' if backup==state else ' · другая версия'))
    else:lines.append('Локальной части архива ещё нет')
    from orbit_parent import LIVE,header,roster
    if (orbit.CONF/'manual-delegation').exists():
        lines.append('Делегирование DNS · вручную, без API провайдера')
    elif LIVE.is_file():
        sealed=header(orbit.read(LIVE))
        lines.append('Делегирование DNS · '+('местная часть готова' if sealed==roster(z) else 'ожидается обновление состава'))
        lines.append('Для изменения состава нужны '+str(len(sealed['members'])//2+1)+' из '+str(len(sealed['members']))+' частей')
    else:lines.append('Делегирование DNS · местная часть пока не получена')
    return '\n'.join(lines)


def arm():
    c=cm.settings()
    binary=HELPER if HELPER.exists() else Path(c['binary'])
    caps=sp.check_output([str(binary),'capabilities'],timeout=8)
    if json.loads(caps).get('quorum_repair')!=1:
        raise ValueError('Требуется версия с поддержкой восстановления реплик')

    directory=Path('/etc/systemd/system')
    name='dkbox2-orbit-recovery'
    orbit.write(directory/(name+'.service'),"""[Unit]
Description=DKBOX emergency subscription replica repair
After=dkbox2-orbit.service
[Service]
Type=oneshot
TimeoutStartSec=90
UMask=0077
NoNewPrivileges=yes
ExecStart=/usr/bin/python3 /opt/dkbox2/scripts/orbit_recovery.py
""",0o644)
    orbit.write(directory/(name+'.timer'),"""[Unit]
Description=Check subscription distribution quorum
[Timer]
OnBootSec=2min
OnUnitInactiveSec=110s
RandomizedDelaySec=8
[Install]
WantedBy=timers.target
""",0o644)
    orbit.ctl('daemon-reload')
    orbit.ctl('enable','--now',name+'.timer')


if __name__=='__main__':
    if os.geteuid()!=0 or os.getenv('SSH_ORIGINAL_COMMAND'):raise SystemExit('Local only')
    try:
        if sys.argv[1:]==['arm']:arm()
        elif len(sys.argv)==1:print(json.dumps(tick(cm.settings())))
        else:raise ValueError('Bad argument')
    except Exception:raise SystemExit('Состояние реплик не подтверждено, восстановление приостановлено')
