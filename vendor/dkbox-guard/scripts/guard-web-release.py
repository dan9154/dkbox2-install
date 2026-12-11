#!/usr/bin/env python3
"""One-owner web release with independent rollback and persistent recovery."""
import argparse
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import re
import time
import uuid


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


X = load('guard-user-exceptions')
W = load('guard-web-leases')
RUNTIME = Path('/etc/nginx/dkbox-web-guard')
DELAY = 120


def root():
    return X.STATE/'web-release-transactions'


def pending():
    return any(not (v.get('committed') or v.get('rolled_back'))
               for v in (json.loads(p.read_text(encoding='utf-8')) for p in root().glob('*.json')))


def snapshot():
    # The helper serializes its three files with the same lock (including F2B).
    import fcntl
    with (RUNTIME/'blocked.lock').open('a') as stream:
        fcntl.flock(stream, fcntl.LOCK_SH)
        if (RUNTIME/'pending.json').exists():
            raise ValueError('Незавершённая операция Nginx; сначала восстановите исполнитель')
        owners = json.loads((RUNTIME/'managed.json').read_text(encoding='utf-8'))
        f2b = json.loads((RUNTIME/'blocked.json').read_text(encoding='utf-8'))
        mapped = {str(ipaddress.ip_address(line.split()[0])) for line in (RUNTIME/'blocked.map').read_text().splitlines() if line.strip()}
        expected = {str(ipaddress.ip_address(r['address'])) for r in owners} | set(f2b)
        if expected != mapped:
            raise ValueError('Карта Nginx не соответствует сохранённым основаниям')
        return owners, f2b


def identity(rows):
    return {(r.get('owner',r.get('rule_id')), r['address'], r['expires_at']) for r in rows if r['expires_at'] > time.time()}


def verify(leases):
    owners, f2b = snapshot()
    if identity(owners) != identity(leases):
        raise RuntimeError('Состав веб-блокировок после операции не подтверждён')
    return owners, f2b


def plan(settings):
    if set(settings) != {'address','rule_id'}:
        raise ValueError('Нужны точный IP и идентификатор правила')
    if pending() or (X.STATE/'web-owned-pending.json').exists():
        raise ValueError('Предыдущая операция ещё не завершена')
    e = X.engine()
    config = e.rule_settings(X.STATE)
    if config.get('web_executor') != 'owned-nginx-v1':
        raise ValueError('Независимые веб-блокировки на ноде не включены')
    previous = e.load_object(X.STATE/'web-owned-state.json')
    owners, f2b = snapshot()
    result = W.release_plan(previous, owners, f2b, now=time.time(), **settings)
    result['plan_id'] = hashlib.sha256((result['plan_id']+json.dumps(config,sort_keys=True)).encode()).hexdigest()[:24]
    result.update(before=previous, can_apply_safely=True, limitation='')
    selected=result['selected']
    result['changes'] = [
        'IP: '+result['address'],
        'Снять только основание: '+selected.get('rule_name',selected['rule_id']),
        'Исходный срок: '+e.iso(e.datetime.fromtimestamp(selected['expires_at'],e.timezone.utc)),
        'Останутся правила: '+(', '.join(result['remaining_rule_ids']) or 'нет'),
        'Бан Fail2ban: '+('останется' if result['fail2ban_remains'] else 'не найден'),
        'Веб после снятия: '+('останется заблокирован' if result['web_remains_blocked'] else 'веб-баны этого исполнителя будут сняты')]
    result['note']='Меняется только выбранное основание. SSH, VPN, подписки и другие правила не изменяются. Откат при сбое — независимо от меню.'
    return result


def audit(path, entry, rolled_back=False):
    history=X.STATE/'decision-history.jsonl'
    identifier=path.stem+('-rollback' if rolled_back else '-release')
    if entry.get('audit_recorded') == identifier:
        return
    e=X.engine()
    if any(r.get('web_decision_id')==identifier for r in (e.read_jsonl(history) if history.exists() else [])):
        entry['audit_recorded']=identifier
        e.atomic_json(path,entry)
        return
    selected=entry['selected']
    e.append_jsonl(history,[{'web_decision_id':identifier,'timestamp':e.iso(),
        'target':str(ipaddress.ip_network(selected['address'])), 'remote_ip':selected['address'],
        'rule_id':selected['rule_id'], 'rule_name':selected.get('rule_name',selected['rule_id']),
        'scope':'web-only','origin':'managed-web-rule',
        'decision':'release-rolled-back' if rolled_back else 'manual-owner-release',
        'reason':'release-failed-restored' if rolled_back else 'operator-owner-release',
        'enforcement':'applied', 'remaining_blocked':entry.get('remaining_blocked')}])
    entry['audit_recorded']=identifier
    e.atomic_json(path,entry)


def restore(path):
    e=X.engine();entry=e.load_object(path)
    if entry.get('committed'):
        audit(path,entry)
        return
    if entry.get('rolled_back'):
        audit(path,entry,True)
        return
    target=X.STATE/'web-owned-state.json'
    current=e.load_object(target)
    if current not in (entry['before'],entry['after']):
        raise ValueError('Состояние изменено извне; автоматическая перезапись остановлена')
    owners,_=snapshot()
    if identity(owners) not in (identity(entry['before']['leases']),identity(entry['after']['leases'])):
        raise ValueError('Обнаружены посторонние веб-основания; откат требует проверки')
    # Never resurrect expired owners. F2B state is merged by the helper itself.
    W.execute(entry['before']['leases'])
    verify(entry['before']['leases'])
    e.atomic_json(target,entry['before'])
    entry['rolled_back']=True
    e.atomic_json(path,entry)
    audit(path,entry,True)


def rollback_command(identifier):
    return ['/usr/bin/python3',str(Path(__file__).resolve()),'rollback',identifier]


def apply(settings,expected):
    with X.mutation_lock():
        e=X.engine();preview=plan(settings)
        if preview['plan_id']!=expected:
            raise ValueError('Блокировка изменилась; откройте новый план')
        root().mkdir(parents=True,exist_ok=True,mode=0o700)
        # Bound completed manifests; never silently discard pending recovery.
        for old in root().glob('*.json'):
            value=e.load_object(old)
            if (value.get('committed') or value.get('rolled_back')) and time.time()-value['created_at']>30*86400:
                old.unlink()
        if len(list(root().glob('*.json')))>=2000:
            raise ValueError('История операций заполнена; нужна диагностика')
        identifier=uuid.uuid4().hex;path=root()/(identifier+'.json')
        unit='dkbox-web-release-'+identifier
        entry={'before':preview['before'],'after':preview['state'],'selected':preview['selected'],
               'created_at':time.time(),'boot_id':X.boot_id(),'committed':False}
        e.atomic_json(path,entry)
        try:
            X.run('systemd-run','--unit='+unit,'--on-active='+str(DELAY)+'s','--timer-property=AccuracySec=1s',*rollback_command(identifier))
            X.run('systemctl','is-active','--quiet',unit+'.timer')
            W.execute(entry['after']['leases'])
            owners,f2b=verify(entry['after']['leases'])
            e.atomic_json(X.STATE/'web-owned-state.json',entry['after'])
            entry['remaining_blocked']=preview['address'] in f2b or any(r['address']==preview['address'] for r in owners)
            entry['committed']=True
            e.atomic_json(path,entry)
        except Exception:
            restore(path)
            raise
        # A durable committed manifest makes a late independent rollback harmless.
        audit(path,entry)
        try:X.run('systemctl','stop',unit+'.timer')
        except Exception:pass
        return {'saved':True,'released':True,'remaining_blocked':entry['remaining_blocked'],
                'rule_id':settings['rule_id'],'address':preview['address'],
                'rollback':'canceled-after-verification'}


def recover(identifier=None):
    with X.mutation_lock():
        if identifier and not re.fullmatch(r'[a-f0-9]{32}',identifier):
            raise ValueError('Неверный идентификатор операции')
        paths=[root()/(identifier+'.json')] if identifier else list(root().glob('*.json'))
        e=X.engine()
        for path in paths:
            entry=e.load_object(path)
            suffix='-release' if entry.get('committed') else '-rollback' if entry.get('rolled_back') else None
            if suffix and entry.get('audit_recorded')==path.stem+suffix:continue
            if identifier or entry.get('committed') or entry.get('rolled_back') or entry.get('boot_id')!=X.boot_id() or time.time()-entry['created_at']>=DELAY:
                restore(path)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['plan','apply','rollback','recover'])
    parser.add_argument('identifier',nargs='?')
    parser.add_argument('--address');parser.add_argument('--rule-id');parser.add_argument('--plan-id')
    args=parser.parse_args()
    if args.action in {'rollback','recover'}:
        recover(args.identifier if args.action=='rollback' else None)
    else:
        settings={'address':args.address,'rule_id':args.rule_id}
        result=plan(settings) if args.action=='plan' else apply(settings,args.plan_id)
        print(json.dumps({k:v for k,v in result.items() if k not in {'state','before'}},ensure_ascii=False))
