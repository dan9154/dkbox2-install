"""Create a NEW common hostname only after every replica passes HTTPS.

No adoption/overwrite of existing DNS. SQLite intent permits resuming a lost
POST reply or partial A/AAAA creation. Failure never redirects existing users.
"""
import copy
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode
from subscription_failover import database, validate, probe


def prepare(config,client,health=probe):
    if config.get('records')!={}:raise ValueError('Для первичной подготовки нужны пустые records')
    c=copy.deepcopy(config)
    families=set(c['endpoints'][0]['addresses'])
    c['records']={kind:'0'*32 for kind in families}
    validate(c)
    versions=[health(c,e) for e in c['endpoints']]
    if len(set(versions))!=1:raise ValueError('Все HTTPS-реплики должны иметь одну принятую версию')
    target=c['endpoints'][0]
    desired={kind:{'type':kind,'name':c['hostname'],'content':target['addresses'][kind],
                  'ttl':120,'proxied':False,'comment':'DKBOX subscription failover '+c['hostname']}
             for kind in sorted(families)}
    path='/zones/'+c['zone']+'/dns_records'
    query=path+'?'+urlencode({'name':c['hostname'],'per_page':100})
    intent=json.dumps({'zone':c['zone'],'desired':desired},sort_keys=True)
    with database(c['database']) as db:
        db.execute('create table if not exists bootstrap(id integer primary key check(id=1), intent text not null)')
        db.execute('begin immediate')
        prior=db.execute('select intent from bootstrap where id=1').fetchone()
        rows=client.call('GET',query)
        if len(rows)>=100:raise ValueError('Неполный список DNS')
        routing=[r for r in rows if r['type'] in ('A','AAAA','CNAME','NS')]
        if prior is None:
            if routing:raise ValueError('Имя уже используется; сначала нужна отдельная миграция')
            db.execute('insert into bootstrap values(1,?)',(intent,));db.commit()
        else:
            if prior[0]!=intent:raise ValueError('Незавершённая подготовка имеет другой план')
            db.commit()
        # Serialize retries through the same observer database. The committed
        # intent above survives a process exit after a successful remote POST.
        db.execute('begin immediate')
        def inventory():
            rows=client.call('GET',query)
            if len(rows)>=100:raise ValueError('Неполный список DNS')
            result={}
            for row in rows:
                if row['type'] not in ('A','AAAA','CNAME','NS'):continue
                kind=row['type'];expected=desired.get(kind)
                if expected is None or kind in result or any(row.get(k)!=expected[k] for k in ('type','name','content','proxied','comment')):
                    raise ValueError('DNS изменён извне; запись сохранена без перезаписи')
                if not re.fullmatch('[a-f0-9]{32}',row.get('id','')):raise ValueError('Некорректный ID DNS')
                result[kind]=row['id']
            return result
        found=inventory()
        for kind,payload in desired.items():
            if kind not in found:
                client.call('POST',path,payload)
                found=inventory()
                if kind not in found:raise ValueError('Создание DNS не подтверждено')
        c['records']=found
        validate(c)
        db.execute('insert into audit(at,event,node) values(strftime(\'%s\',\'now\'),?,?)',
                   ('bootstrap-confirmed',target['node']))
        db.commit()
        return c


def load_plan(plan):
    if plan.is_symlink() or not plan.is_file() or plan.stat().st_mode&0o077:
        raise ValueError('Нужен приватный план с правами 600')
    config=json.loads(plan.read_text())
    if config.get('quorum') and config.get('records'):
        return validate(config)
    candidate=copy.deepcopy(config)
    candidate['records']={k:'0'*32 for k in candidate['endpoints'][0]['addresses']}
    validate(candidate)
    if config.get('records')!={}:raise ValueError('Это только первичная подготовка нового адреса')
    return config


def observer_plan(plan,node):
    c=load_plan(plan)
    if c['observer']!=node['node'] or not c['automatic'] or not c.get('failback'):
        raise ValueError('Нужен план этой ноды с переключением и возвратом')
    if c.get('quorum') and c['hostname']!=node.get('subscription_address'):
        raise ValueError('Участнику голосования нужен общий HTTPS')
    if not any(c['hostname'].endswith('.'+z) for z in node['own_zones']):
        raise ValueError('Общий адрес вне собственных зон')
    return c


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan',type=Path,required=True)
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--enable-observer',action='store_true')
    parser.add_argument('--enable-acme-relay',action='store_true')
    args=parser.parse_args()
    if args.enable_acme_relay and not args.enable_observer:parser.error('ACME relay requires observer')
    config=load_plan(args.plan)
    if not args.apply:
        print(json.dumps({'hostname':config['hostname'],'replicas':[e['node'] for e in config['endpoints']],
                          'creates_only_new_records':True,'https_checks_required':True}));return
    if os.geteuid()!=0:raise ValueError('Нужны права администратора')
    from cluster_native import atomic,safe
    from cloudflare_dns import Client
    from subscription_failover import CONFIG,private_text,tick
    output=safe(Path('/'),str(CONFIG).lstrip('/'))
    if output.exists():raise ValueError('Наблюдатель уже настроен; используйте штатное переключение')
    if args.enable_observer and not config['automatic']:raise ValueError('Автоматическое наблюдение не выбрано в плане')
    units={}
    services=['dkbox2-subscription-failover']
    if args.enable_acme_relay:services.append('dkbox2-subscription-acme')
    for name in [service+suffix for service in services for suffix in ('.service','.timer')]:
        content=(Path(__file__).resolve().parents[1]/'templates'/name).read_bytes()
        path=safe(Path('/'),'etc/systemd/system/'+name)
        if path.exists() and path.read_bytes()!=content:raise ValueError('Существующая служба отличается')
        units[path]=content
    client=Client(private_text(config['token_file']))
    if config.get('quorum'):
        from cluster_menu import settings,local
        from subscription_quorum import roster
        cfg=settings()
        if cfg['node']!=config['observer'] or set(local(cfg,'status')['state']['members'])!=set(roster(config)):
            raise ValueError('Состав группы не совпадает с кластером')
    if config.get('quorum') and config['records']:
        from subscription_failover import records
        records(config,client)
        if len({probe(config,e) for e in config['endpoints']})!=1:raise ValueError('Несогласованные реплики')
        configured=config
    else:
        configured=prepare(config,client)
    if output.exists():raise ValueError('Конфигурация появилась извне; DNS сохранён для проверки')
    atomic(output,json.dumps(configured).encode())
    tick(configured,client,apply=False)
    for path,content in units.items():
        if not path.exists():atomic(path,content);path.chmod(0o644)
    if args.enable_observer:
        subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True,timeout=30)
        subprocess.run(['systemctl','enable','--now',*[service+'.timer' for service in services]],check=True,capture_output=True,timeout=30)
    print(json.dumps({'state':'dns_confirmed','observer_enabled':args.enable_observer,'existing_names_modified':False}))


if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Подготовка общего DNS остановлена; проверьте журнал и существующие записи.') from None
