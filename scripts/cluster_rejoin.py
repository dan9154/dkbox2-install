"""Re-admit a previously fenced secondary as a subscription replica/voter.

The old VPN and media services stay fenced. Only the original primary may
drive a return through its pinned handover channel. Never elect on timeout.
"""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

import account_sync
import cluster_election as election
import cluster_menu as cluster
import cluster_membership as membership
import node_retirement_target as target

UNIT = 'dkbox2-subscription-replica.service'
DROP = Path('/etc/systemd/system') / (UNIT+'.d') / '99-dkbox-retirement.conf'
MAX_PACKET = 96*1024*1024
COMMAND = 'handover-return-replica'


def journal(db):
    db.execute("""CREATE TABLE IF NOT EXISTS replica_return(
        id TEXT PRIMARY KEY, peer TEXT NOT NULL, epoch INTEGER NOT NULL,
        phase TEXT NOT NULL, fingerprint TEXT NOT NULL, packet BLOB)""")


def record(c):
    with closing(sqlite3.connect(Path(c['database']).resolve().as_uri()+'?mode=ro', uri=True)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='replica_return'").fetchone():
            return None
        return db.execute('SELECT id,peer,epoch,phase FROM replica_return ORDER BY rowid DESC LIMIT 1').fetchone()


def entries(c, state):
    """Subscription-only replicas must never be treated as traffic sources."""
    if len(state['members']) != 2:
        return state['members']
    row = record(c)
    if row and row[3]=='active' and row[2]==state['epoch']:
        return [state['primary']]
    return state['members']


def permitted(c, sender, purpose, original):
    row = record(c)
    return (row and row[3]=='active' and row[1]==c['node'] and
            target.MARKER.read_text()==row[0] and sender==election.probe(c)[0]['primary']
            and (purpose, original) in {
                ('replica','replica'), ('replica','replica-check'),
                ('handover','handover-device-vote'), ('handover','handover-device-limit'),
                ('handover','handover-account-snapshot'), ('handover','handover')})


def encode(c, s, db, op):
    cfg = account_sync.policy()
    if not cfg or cfg['registrar']!='@cluster' or cfg['voters']!=[c['node']]:
        raise ValueError('Ожидалась группа устройств из одной ноды')
    if s['primary']!=c['node'] or s['members']!=[c['node']] or s['epoch']!=op['pair']['term'][0]+1:
        raise ValueError('Состав изменился после вывода ноды')
    if not db.execute("SELECT 1 FROM pair_retirement WHERE id=? AND phase='committed'",(op['id'],)).fetchone():
        raise ValueError('Нет подтверждения вывода этой ноды')
    old = op['held']['pair']['state']
    if sorted(old['members'])!=sorted([s['primary'],op['node']]) or old['primary']!=s['primary']:
        raise ValueError('Не совпадает исходная пара')
    new = dict(s, members=old['members'], epoch=s['epoch']+1, revision=s['revision']+1)
    raw = db.execute('SELECT snapshot FROM cluster_state WHERE id=1').fetchone()[0]
    votes = {key:dict(json.loads(body),Epoch=new['epoch']) for key,body in
             db.execute('SELECT subject,ledger FROM device_ballots')}
    devices = [list(row) for row in db.execute('SELECT subject,device,agent,enrolled FROM enrolled_devices ORDER BY subject,device')]
    return dict(id=op['target']['id'], peer=op['node'], previous=old,
                snapshot=dict(state=new,bundle=json.loads(raw)['bundle']),
                policy=dict(cfg,voters=new['members']), votes=votes, devices=devices)


def check_source(c,s,log,frozen):
    from device_limits import edit_marker
    from cluster_users import pending
    from ingress_seats import ROSTER
    if (frozen or any(log.values()) or election.enabled(c) or pending() or
            os.path.lexists(edit_marker(c)) or
            os.path.lexists(Path(c['database']).parent/'native-handover.pending') or
            ROSTER.is_symlink() or ROSTER.exists() and json.loads(ROSTER.read_bytes())!='cluster'):
        raise ValueError('Сначала завершите изменения пользователей, лимитов и роли')


def candidate(c, op):
    if op['state']!='complete' or not op.get('target_accepted'):
        raise ValueError('Вывод второй ноды ещё не завершён')
    with membership.policy_lock(), election.tx(c) as (db,s,log,frozen,_):
        check_source(c,s,log,frozen)
        return encode(c,s,db,op)


def checked_snapshot(c, packet, sender):
    old = packet['previous']
    s = packet['snapshot']['state']
    cfg = packet['policy']
    if (packet['peer']==sender or old['primary']!=sender or s['primary']!=sender or
            sorted(old['members'])!=sorted([packet['peer'],sender]) or s['members']!=old['members'] or
            s['epoch']!=old['epoch']+2 or s['revision']<=old['revision'] or
            cfg['registrar']!='@cluster' or cfg['voters']!=s['members'] or
            cfg.get('ssh_config')!=account_sync.policy().get('ssh_config') or
            any(v['Epoch']!=s['epoch'] for v in packet['votes'].values())):
        raise ValueError('Состав, политика или поколение не подтверждены')
    with tempfile.TemporaryDirectory(dir=Path(c['database']).parent) as tmp:
        path = str(Path(tmp)/'staged.db')
        cluster.local(dict(c,database=path),'init',packet['snapshot'])
        with closing(sqlite3.connect(path)) as staging:
            return staging.execute('SELECT snapshot FROM cluster_state WHERE id=1').fetchone()[0]


def install(c, packet, raw, receiving):
    new = packet['snapshot']['state']
    op = packet['id']
    digest = election.digest(packet)
    with membership.policy_lock(), election.tx(c) as (db,s,log,frozen,_):
        journal(db)
        row = db.execute('SELECT phase,fingerprint FROM replica_return WHERE id=?',(op,)).fetchone()
        if row and row[1]!=digest:
            raise ValueError('Данные повторного запроса изменились')
        if row and row[0]=='active':
            return
        if receiving:
            if row is None:
                membership.check(c,s,log,frozen)
                if s!=packet['previous']:
                    raise ValueError('Копия выведенной ноды изменилась')
                db.execute("INSERT INTO replica_return VALUES(?,?,?,'receiving',?,NULL)",
                           (op,packet['peer'],new['epoch'],digest))
                db.execute('UPDATE cluster_state SET frozen=1 WHERE id=1')
        elif not row or row[0]!='decided':
            raise ValueError('Нет решения о восстановлении пары')
    with membership.policy_lock(), election.tx(c) as (db,s,log,frozen,_):
        if not frozen or any(log.values()):
            raise ValueError('Запись не остановлена')
        if receiving and s!=packet['previous'] or not receiving and (
                s['members']!=[c['node']] or s['epoch']+1!=new['epoch'] or
                s['revision']+1!=new['revision'] or s['snapshot']!=new['snapshot']):
            raise ValueError('Неверная исходная версия')
        # Initialise the new epoch on both peers, including the peer that
        # never receives a retry. Never reuse an earlier election decision.
        db.execute('INSERT INTO coordinator_journal(epoch,data) VALUES(?,?)',
                   (new['epoch'],election.canonical(dict(holds=[],vote=None,required=None,missing=None))))
        membership.write_policy(election.canonical(packet['policy']))
        if receiving:
            db.execute('DELETE FROM subscription_responses')
            db.executemany('INSERT INTO subscription_responses(path_hash,response) VALUES(?,?)',
                ((hashlib.sha256(k.encode()).hexdigest(), election.canonical(v))
                 for k,v in packet['snapshot']['bundle']['entries'].items()))
            db.execute('DELETE FROM enrolled_devices')
            db.executemany('INSERT INTO enrolled_devices(subject,device,agent,enrolled) VALUES(?,?,?,?)',packet['devices'])
        db.execute('DELETE FROM device_pair_receipts')
        db.execute('DELETE FROM device_ballots')
        db.executemany('INSERT INTO device_ballots(subject,ledger) VALUES(?,?)',
                       ((k,election.canonical(v)) for k,v in packet['votes'].items()))
        db.execute('UPDATE cluster_state SET snapshot=?,published_at=?,frozen=0 WHERE id=1',(raw,int(time.time())))
        db.execute('INSERT INTO operations VALUES(?,?,?,?,?)',
                   (op,digest,'pair-return',new['revision'],time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())))
        db.execute("UPDATE replica_return SET phase='active',packet=NULL WHERE id=?",(op,))


def activate(op):
    # The original marker and all other service restrictions remain in place.
    expected = ('[Unit]\nConditionPathExists=!'+str(target.MARKER)+'\n').encode()
    ready = target.folder(op)/'replica-only'
    replacement = ('[Unit]\nConditionPathExists='+str(ready)+'\n').encode()
    if DROP.is_symlink() or DROP.read_bytes() not in (expected,replacement):
        raise ValueError('Изменились условия запуска адаптера')
    membership.files.atomic(ready,op.encode())
    membership.files.atomic(DROP,replacement,DROP.stat())
    for args in (['daemon-reload'],['start',UNIT],['is-active','--quiet',UNIT]):
        subprocess.run(['systemctl',*args],capture_output=True,check=True,timeout=40)


def receive(c,sender,packet,apply):
    op = packet['id']
    if (target.MARKER.is_symlink() or target.MARKER.read_text()!=op or packet['peer']!=c['node']
            or election.probe(c)[0]['primary']!=sender):
        raise ValueError('Не совпала выведенная нода')
    saved = target.read(op)
    if saved['state']!='accepted' or saved['node']!=c['node'] or UNIT not in saved['units']:
        raise ValueError('Нет подтверждения окончательного вывода')
    raw = checked_snapshot(c,packet,sender)
    row = record(c)
    if not row:
        target.verify(op)
        expected = ('[Unit]\nConditionPathExists=!'+str(target.MARKER)+'\n').encode()
        if DROP.is_symlink() or DROP.read_bytes()!=expected:
            raise ValueError('Не подтверждена остановка адаптера')
        with election.tx(c) as (_,s,log,frozen,_):
            membership.check(c,s,log,frozen)
            if s!=packet['previous']:
                raise ValueError('Не совпала последняя версия до отключения')
    if apply:
        install(c,packet,raw,True)
        activate(op)
        if cluster.local(c,'status')['state']!=packet['snapshot']['state']:
            raise ValueError('Не подтверждена версия копии')
    return dict(id=op,peer=c['node'],applied=apply,digest=election.digest(packet))


def serve(c,sender):
    import fcntl
    if sys.stdin.isatty() or sys.stdout.isatty():
        raise ValueError('Нет пакетного канала')
    data = sys.stdin.buffer.read(MAX_PACKET+1)
    if len(data)>MAX_PACKET:
        raise ValueError('Слишком большая копия')
    request = json.loads(data)
    if set(request)!={'packet','apply'} or type(request['apply']) is not bool:
        raise ValueError('Неизвестный запрос')
    with (target.BASE/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        print(json.dumps(receive(c,sender,**request)))


def send(c,packet,apply):
    args = cluster.remote_args(c,packet['peer'],'handover')
    args[-1] = COMMAND
    data = election.canonical(dict(packet=packet,apply=apply))
    if len(data)>MAX_PACKET:
        raise ValueError('Слишком большая копия')
    r = subprocess.run(args,input=data,capture_output=True,timeout=150,check=True)
    if json.loads(r.stdout)!=dict(id=packet['id'],peer=packet['peer'],applied=apply,digest=election.digest(packet)):
        raise ValueError('Вторая нода не подтвердила приём данных')


def resume(c):
    with election.tx(c) as (db,_,_,frozen,_):
        journal(db)
        row = db.execute("SELECT packet,fingerprint,id,peer FROM replica_return WHERE phase='decided'").fetchone()
        if not row:
            return False
        if not frozen:
            raise ValueError('Состояние восстановления изменилось')
        packet = json.loads(row[0])
        if (election.digest(packet),packet['id'],packet['peer'])!=row[1:]:
            raise ValueError('Повреждён журнал возврата. Отправка остановлена.')
    raw = checked_snapshot(c,packet,c['node'])
    send(c,packet,True)
    install(c,packet,raw,False)
    return True


def recover():
    if not cluster.CONFIG.exists():
        return
    c = cluster.settings()
    row = record(c)
    if row and row[3]=='decided':
        with membership.transition():resume(c)


def restore(c,op):
    packet = candidate(c,op)
    checked_snapshot(c,packet,c['node'])
    send(c,packet,False)
    with membership.policy_lock(), election.tx(c) as (db,s,log,frozen,_):
        check_source(c,s,log,frozen)
        if encode(c,s,db,op)!=packet:
            raise ValueError('Данные менялись во время проверки. Повторите возврат.')
        journal(db)
        db.execute("INSERT INTO replica_return VALUES(?,?,?,'decided',?,?)",
                   (packet['id'],packet['peer'],s['epoch']+1,election.digest(packet),election.canonical(packet)))
        db.execute('UPDATE cluster_state SET frozen=1 WHERE id=1')
    resume(c)


def menu(ui,c):
    import node_retirement_full as full
    if os.environ.get('SSH_ORIGINAL_COMMAND'):
        raise ValueError('Откройте меню непосредственно на оставшейся ноде')
    with full.locked():
        row = record(c)
        if row and row[3]=='decided':
            ui.print('Восстанавливаю пару после прерывания…')
            with membership.transition():resume(c)
        else:
            state = cluster.local(c,'status')['state']
            if state['members']!=[c['node']]:
                ui.print('Возврат доступен на единственной оставшейся ноде.')
                return
            options = [x for x in full.history() if x.get('pair') and x['state']=='complete'
                       and x['pair']['term'][0]==state['epoch']-1]
            if len(options)!=1:
                ui.print('Нет подтверждённого вывода второй ноды этой пары.')
                return
            op = options[0]
            ui.print('Вернуть '+op['node'].upper()+' для копий подписок и учёта устройств?')
            ui.print('Сохранятся текущие подписки и лимиты. Запустится только адаптер. Старые VPN, сайты и внешние DNS останутся отключены.')
            if not ui.confirm_operation('Восстановить пару для подписок'):return
            with membership.transition():restore(c,op)
        ui.print('✅ Пара восстановлена. Подключение входов VPN и проверка внешнего HTTPS выполняются отдельно.')
