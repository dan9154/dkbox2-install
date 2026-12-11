#!/usr/bin/env python3
"""Scoped manual bans with exact duration and independent recovery."""
import argparse
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import time
import uuid

spec=importlib.util.spec_from_file_location('exceptions',Path(__file__).with_name('guard-user-exceptions.py'))
X=importlib.util.module_from_spec(spec);spec.loader.exec_module(X)
ROOT=X.STATE/'manual-ban-transactions'


def plan(settings):
    if set(settings) != {'address','scope','seconds','reason'}:
        raise ValueError('Нужны IP, служба, срок и причина')
    address=str(ipaddress.ip_address(settings['address']))
    if settings['scope'] not in {'ssh','web'} or type(settings['seconds']) is not int or not 60 <= settings['seconds'] <= 2592000:
        raise ValueError('Выберите SSH/веб и срок от минуты до 30 дней')
    if not isinstance(settings['reason'],str) or not 1 <= len(settings['reason']) <= 180 or any(not c.isprintable() for c in settings['reason']):
        raise ValueError('Укажите короткую причину без управляющих символов')
    e=X.engine();policy=e.validate_policy(e.load_object(X.POLICY))
    e.validate_block_target(policy,address)
    for line in X.run('ss','-Htn','state','established').splitlines():
        fields=line.split()
        if len(fields)<4: continue
        local,peer=fields[-2:]
        if local.rsplit(':',1)[-1] in {str(p) for p in e.ssh_ports(policy)}:
            try: active=str(ipaddress.ip_address(peer.rsplit(':',1)[0].strip('[]')))
            except ValueError: continue
            if active==address: raise ValueError('Адрес активного SSH-подключения нельзя блокировать')
    for jail in X.JAILS:
        if any(ipaddress.ip_address(address) in ipaddress.ip_network(c) for c in X.ignored(jail)):
            raise ValueError('Адрес разрешён в Fail2Ban; блокировка запрещена')
    X.check_bans(e,policy,address)
    jail='sshd' if settings['scope']=='ssh' else e.WEB_JAIL
    expected='ssh' if settings['scope']=='ssh' else 'web-only'
    if e.protection_configuration(e.fail2ban_report(),jail,expected)['state'] != 'configured':
        raise ValueError('Область действия блокировки не подтверждена')
    normalized={**settings,'address':address}
    identity={'settings':normalized,'policy':X.file_value(X.POLICY),'ports':e.ssh_ports(policy)}
    digest=hashlib.sha256(json.dumps(identity,sort_keys=True).encode()).hexdigest()[:24]
    return {'plan_id':digest,'can_apply_safely':True,'settings':normalized,'jail':jail,
            'changes':[f"Адрес: {address}", 'Закрыть: '+('только SSH' if expected=='ssh' else 'только веб, без VPN и подписок'),
                       f"Срок: {settings['seconds']//60} минут", 'Причина: '+settings['reason']],
            'note':'Другие службы и существующие баны не изменяются. Действует независимый откат.'}


def rollback(path):
    e=X.engine();value=e.load_object(path)
    if value.get('committed') or value.get('rolled_back'):return
    assigned=value['assigned'];jail=assigned['jail'];address=assigned['address']
    adapter=e.release_rollback_module();adapter.ensure_adapter(jail)
    current=json.loads(adapter.command('set',jail,'action',adapter.ACTION,'snapshot_any',json.dumps({'address':address})))
    if current is not None:
        if current != assigned:
            raise ValueError('Бан адреса изменён извне; автоматический откат не снимает новое решение')
        e.f2b_command('set',jail,'unbanip',address)
    e.verify_fail2ban_release(e.load_object(X.POLICY),address,[jail])
    value['rolled_back']=True;e.atomic_json(path,value)


def apply(settings, expected):
    e=X.engine()
    with X.mutation_lock():
        preview=plan(settings)
        if preview['plan_id'] != expected:raise ValueError('План изменился; откройте новый')
        adapter=e.release_rollback_module();adapter.ensure_adapter(preview['jail'])
        identifier=uuid.uuid4().hex;ROOT.mkdir(parents=True,exist_ok=True,mode=0o700)
        path=ROOT/(identifier+'.json');unit='dkbox-guard-manual-'+identifier
        now=int(time.time());assigned={'address':preview['settings']['address'],'jail':preview['jail'],
            'started_at':now,'bantime':settings['seconds'],'ban_count':1}
        value={'operation':'manual-service-ban','assigned':assigned,'created_at':now,'deadline':now+120,
               'boot_id':X.boot_id(),'committed':False,'reason':settings['reason']}
        e.atomic_json(path,value)
        try:
            X.run('systemd-run','--unit='+unit,'--on-active=120s','/usr/bin/python3',str(Path(__file__).resolve()),'rollback',identifier)
            X.run('systemctl','is-active','--quiet',unit+'.timer')
            result=json.loads(adapter.command('set',assigned['jail'],'action',adapter.ACTION,'assign',json.dumps({'transaction':identifier})))
            if result.get('snapshot') != assigned:raise RuntimeError('Срок бана не подтверждён')
            e.verify_fail2ban_restored(e.load_object(X.POLICY),assigned['address'],[assigned['jail']])
            if settings['scope']=='ssh':
                external=e.fail2ban_report()
                for row in external['jails']:
                    if row['jail']=='sshd':row['banned_addresses']=[assigned['address']]
                if e.ssh_runtime_probe(e.load_object(X.POLICY),external).get('state')!='kernel-rule':
                    raise RuntimeError('Назначенный IP не найден в действующем SSH-правиле firewall')
            with adapter.transaction_lock(path):
                current=e.load_object(path)
                if current.get('rolled_back') or time.time() >= value['deadline']:raise RuntimeError('Время подтверждения истекло')
                value['committed']=True;e.atomic_json(path,value)
            e.append_jsonl(X.STATE/'decision-history.jsonl',[{'timestamp':e.iso(),'decision':'ban',
                'target':assigned['address'],'origin':'operator','reason':settings['reason'],
                'scope':settings['scope'],'expires_at':e.iso(e.datetime.fromtimestamp(now+settings['seconds'],e.timezone.utc))}])
        except Exception:
            with adapter.transaction_lock(path):rollback(path)
            raise
        X.run('systemctl','stop',unit+'.timer')
        return {'saved':True,'target':assigned['address'],'scope':settings['scope'],'seconds':settings['seconds']}


def recover(identifier=None):
    e=X.engine()
    if identifier and (len(identifier)!=32 or any(c not in '0123456789abcdef' for c in identifier)):raise ValueError('Неверный номер операции')
    for path in ([ROOT/(identifier+'.json')] if identifier else ROOT.glob('*.json')):
        with e.release_rollback_module().transaction_lock(path):
            value=e.load_object(path)
            if identifier or value['boot_id'] != X.boot_id() or time.time() >= value['deadline']:rollback(path)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['recover','rollback']);p.add_argument('identifier',nargs='?');a=p.parse_args()
    recover(a.identifier if a.action=='rollback' else None)
