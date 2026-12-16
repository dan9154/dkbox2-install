"""Read registered node snapshots through existing restricted SSH only."""
import concurrent.futures
import json
import re
import subprocess
from pathlib import Path
from link_monitor import snapshot, DB

PEERS = Path('/etc/dkbox2/peers/ssh_config')


def peers(path=PEERS):
    if not path.exists():return []
    names=[]
    for line in path.read_text().splitlines():
        parts=line.split('#',1)[0].split()
        if parts and parts[0].lower()=='host':
            names.extend(p[7:] for p in parts[1:] if re.fullmatch(r'dkbox2-[a-z][a-z0-9-]{0,20}',p))
    return list(dict.fromkeys(names))


def remote(node):
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,20}',node):raise ValueError('Invalid node')
    try:
        p=subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=5',
                          '-F',str(PEERS),'dkbox2-'+node,'control'],
                         input=json.dumps({'action':'link-monitor-json','params':{}}),
                         text=True,capture_output=True,timeout=9)
        if p.returncode:raise ValueError('SSH failed')
        result=json.loads(p.stdout)
        if not result.get('ok'):raise ValueError('RPC failed')
        data=json.loads(result['output'])
        if not isinstance(data.get('targets'),list):raise ValueError('Bad snapshot')
        return {'node':node,'reachable':True,'data':data}
    except (ValueError,KeyError,TypeError,OSError,subprocess.TimeoutExpired):
        return {'node':node,'reachable':False,'error':'Нет связи с монитором ноды; состояние путей неизвестно'}


def collect():
    role=json.loads(Path('/etc/dkbox2/management.json').read_text())
    rows=[{'node':role['node'],'reachable':True,'data':snapshot(DB)}]
    if role['role']=='primary':
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            rows.extend(pool.map(remote,[n for n in peers() if n!=role['node']]))
    return {'nodes':rows}


def checked(inventory, source):
    import ipaddress
    from link_monitor import inventory_targets
    if set(inventory) != {'nodes'}:
        raise ValueError('Некорректный состав нод')
    seen=set()
    for item in inventory['nodes']:
        if set(item)!={'node','ipv4','ipv6','site'} or not item['ipv4']:
            raise ValueError('Не хватает адресов ноды')
        for address in (item['ipv4'],item['ipv6']):
            if address is None:continue
            ip=ipaddress.ip_address(address)
            if not isinstance(address,str) or not ip.is_global or ip.is_multicast or ip in seen or '%' in address:
                raise ValueError('Требуется уникальный публичный адрес')
            seen.add(ip)
    return inventory_targets(inventory,source)


def project(inventory, source, current):
    from link_monitor import targets
    desired=checked(inventory,source)
    active={t['id']:t for t in desired['targets']}
    for row in targets(current):
        if row['id'] not in active:
            raise ValueError('Список неполный. Проверьте регистрацию, адреса и вывод нод')
    return desired


def update(inventory):
    import time
    import native_transaction as tx
    from link_monitor import CONFIG
    from node_config import load_node
    local=load_node(required=True)
    name=local['node']
    before=CONFIG.read_bytes()
    result=project(inventory,name,json.loads(before))
    if not any(n['node']==name and n['ipv4']==local['ipv4'] and n['site']==local['site'] for n in inventory['nodes']):
        raise ValueError('Неверная локальная нода')
    saved=CONFIG.with_name('link-inventory.json')
    prev=saved.read_bytes() if saved.exists() else None
    if json.loads(before)!=result or not prev or json.loads(prev)!=inventory:
        folder=Path('/var/backups/dkbox2')/('link-monitor-'+str(time.time_ns()))
        folder.mkdir(parents=True,mode=0o700)
        tx.atomic(folder/CONFIG.name,before)
        if prev is not None:tx.atomic(folder/saved.name,prev)
        if CONFIG.read_bytes()!=before or (saved.read_bytes() if saved.exists() else None)!=prev:raise ValueError('Настройки изменились')
        encoded=(json.dumps(result,indent=2)+'\n').encode()
        new=json.dumps(inventory,indent=2).encode()
        tx.atomic(saved,new,saved.stat() if prev else None)
        try:
            tx.atomic(CONFIG,encoded,CONFIG.stat())
            if CONFIG.read_bytes()!=encoded:
                raise RuntimeError('Проверка записи не пройдена')
        except BaseException:
            if saved.read_bytes()==new:
                if prev is not None:tx.atomic(saved,prev,saved.stat())
                else:saved.replace(folder/'failed-inventory.json')
            raise
    return {'node':name,'targets':len(result['targets'])}


def rpc(name,request):
    if name is None:
        from management_control import execute
        return execute(request)
    if name not in peers():raise ValueError('Нода не зарегистрирована')
    p=subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=5','-F',str(PEERS),
                      'dkbox2-'+name,'control'],input=json.dumps(request),text=True,
                     capture_output=True,timeout=18,check=True)
    return json.loads(p.stdout)


def sync():
    role=json.loads(Path('/etc/dkbox2/management.json').read_text())
    if role['role']!='primary':raise ValueError('Запустите на главной ноде')
    here=role['node']
    names=sorted(set(peers())|{here})
    if len(names)<2:raise ValueError('Нет зарегистрированных соседей')
    def send(name,req):return rpc(None if name==here else name,req)
    def identity(name):
        result=send(name,{'action':'node-identity','params':{}})
        row=json.loads(result['output'])
        if row['node']!=name or row['primary']!=here or len(row['ipv6'])>1:
            raise ValueError('Проверьте роль и адреса '+name)
        return {k:row[k] for k in ('node','site','ipv4')}|{'ipv6':next(iter(row['ipv6']),None)}
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        inventory={'nodes':list(pool.map(identity,names))}
    req={'action':'link-monitor-sync','params':{'inventory':inventory}}
    tokens={}
    for name in names:
        checked(inventory,name)
        tokens[name]=send(name,req|{'phase':'preview'})['token']
    failed=[]
    total=0
    for name in names:
        try:
            resp=send(name,req|{'phase':'apply','token':tokens[name]})
            if not resp['ok']:raise ValueError('Ошибка применения')
            total+=json.loads(resp['output'])['targets']
        except Exception:
            failed.append(name.upper())
    if failed:raise RuntimeError('Повторите сверку. Нет подтверждения от '+', '.join(failed))
    return total


def sync_menu(ui):
    try:
        count=sync()
        ui.print(f'Обновлено направлений для наблюдения — {count}. Дождитесь следующего замера.')
    except Exception as exc:
        ui.print(str(exc) if isinstance(exc,RuntimeError) else 'Не удалось сверить весь состав. Проверьте каналы, версии и адреса нод.')
    ui.prompt('Enter — продолжить: ')


if __name__=='__main__':
    import sys
    if len(sys.argv)==3 and sys.argv[1]=='--apply':
        print(json.dumps(update(json.loads(sys.argv[2]))))
    else:print(json.dumps(collect(),ensure_ascii=False))
