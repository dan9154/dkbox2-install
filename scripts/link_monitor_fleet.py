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


if __name__=='__main__':print(json.dumps(collect(),ensure_ascii=False))
