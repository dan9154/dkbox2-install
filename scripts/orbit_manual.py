"""Token-free installation of delegated subscription DNS. Read-only diagnostics."""
import ipaddress
import os
import subprocess as sp
from concurrent.futures import ThreadPoolExecutor
from orbit_authority import ROOT, CONF, PUBLIC, ns_name, read
from subscription_zone import fqdn

MANUAL = CONF/'manual-delegation'


def records(z):
    zone=z['zone']
    fqdn(zone)
    rows=[]
    for e in z['endpoints']:
        host=ns_name(zone,e['node'])
        for kind,addr in e['addresses'].items():
            if kind not in ('A','AAAA') or ipaddress.ip_address(addr).version != {'A':4,'AAAA':6}[kind]:
                raise ValueError('Invalid DNS address')
            rows.append((host,kind,str(ipaddress.ip_address(addr))))
        rows.append((zone,'NS',host))
    if {t for _,k,t in rows if k=='NS'}!=set(z['ns']):
        raise ValueError('NS inventory mismatch')
    return rows


def query(name,kind,server=None):
    fqdn(name)
    args=['dig','+time=2','+tries=1','+noall','+comments','+answer','+authority']
    if server:
        addr=ipaddress.ip_address(server)
        if not addr.is_global or addr.is_multicast:raise ValueError('Invalid parent server')
        args+=['@'+str(addr),'+norecurse']
    args+=[name+'.',kind]
    env=dict(os.environ,PATH=str(ROOT/'runtime/usr/bin')+':/usr/bin:/bin',
             LD_LIBRARY_PATH=str(ROOT/'runtime/usr/lib'/os.uname().machine)+'-linux-gnu')
    try:
        result=sp.check_output(args,timeout=4,env=env,text=True,stderr=sp.DEVNULL)
    except (sp.CalledProcessError,sp.TimeoutExpired):
        result=sp.check_output(args+['+tcp'],timeout=4,env=env,text=True,stderr=sp.DEVNULL)
    import re
    status=re.search(r'status: ([A-Z]+),',result)
    if not status or status.group(1) not in ('NOERROR','NXDOMAIN'):
        raise ValueError('DNS query failed')
    values=set()
    for line in result.splitlines():
        fields=line.split()
        if len(fields)!=5 or fields[0].lower()!=name.lower()+'.' or fields[2:4]!=['IN',kind]:continue
        value=fields[-1].lower().rstrip('.')
        values.add(value if kind=='NS' else str(ipaddress.ip_address(value)))
    return values


def expected_records(z):
    expected={(z['zone'],'NS'):set(z['ns'])}
    for name,kind,value in records(z):
        if kind!='NS':
            expected.setdefault((name,'A'),set())
            expected.setdefault((name,'AAAA'),set())
            expected[name,kind].add(value)
    return expected


def inspect_parent(z,lookup):
    zone=z['zone']
    expected=expected_records(z)
    def check(host):
        for family in ('A','AAAA'):
            try:ips=lookup(host,family)
            except (ValueError,sp.SubprocessError,OSError):continue
            for addr in sorted(ips)[:2]:
                try:
                    return {key:lookup(*key,addr) for key in expected}
                except (ValueError,sp.SubprocessError,OSError):continue
        return None
    servers=lookup(zone.split('.',1)[1],'NS')
    if not servers or len(servers)>16:return None
    with ThreadPoolExecutor(max_workers=8) as pool:
        replies=list(pool.map(check,servers))
    if any(r is None or r!=replies[0] for r in replies):return None
    return replies[0]


def verify(z,lookup=query):
    return (inspect_parent(z,lookup)==expected_records(z)
            and lookup(z['zone'],'NS')==set(z['ns']))


def report(z,check=True,lookup=query):
    rows=records(z)
    zone=z['zone']
    if not check:
        return '\n'.join(f'{n}  {k}  {v}' for n,k,v in sorted(rows,key=lambda r:r[1]=='NS'))
    try:
        actual=inspect_parent(z,lookup)
        if actual is None:return '⚠ Ответы серверов провайдера расходятся или неполны. Повторите проверку позже, записи пока не меняйте.'
        if actual==expected_records(z):
            if lookup(zone,'NS')!=set(z['ns']):
                return 'У провайдера всё верно. Ответ локального DNS ещё отличается. Повторите проверку позже.'
            return f'✅ Делегирование подтверждено · серверов {len(z["ns"])}. Менять записи не нужно.'
    except (ValueError,sp.SubprocessError,OSError):
        return '⚠ Не удалось проверить DNS провайдера. Записи пока не меняйте.'
    lines=['Зона '+zone.split('.',1)[1]]
    if not MANUAL.is_file():
        lines.append('Автоматический режим. Проверьте синхронизацию состава. Вручную ничего не меняйте.')
    else:
        lines.append('Ручной режим. Сначала адреса без проксирования, затем NS.')
    for n,k,v in sorted(rows,key=lambda r:r[1]=='NS'):
        if v not in actual[n,k]:
            lines.append(f'+ Не хватает  {n}  {k}  {v}')
    for (n,k),values in actual.items():
        for v in sorted(values-expected_records(z)[n,k]):
            lines.append(f'? Сверьте принадлежность  {n}  {k}  {v}')
    return '\n'.join(lines)


def membership_note(node,leaving=False):
    if not PUBLIC.is_file():return ''
    z=read(PUBLIC)
    members={e['node'] for e in z['endpoints']}
    if not leaving and node not in members:
        return 'Общий адрес подписок · SSH зарегистрирован. Нода ещё не в составе DNS. Подключите её к схеме подписок и проверьте пункт 7.'
    if node not in members:return ''
    if leaving and len(members)<3:
        return '⚠ После вывода останется один DNS-сервер. До вывода подготовьте второй или перенесите делегирование.'
    if not MANUAL.is_file():
        return 'Общий адрес подписок · синхронизация DNS по составу нод. Проверьте результат в пункте 7.'
    if not leaving:return report(z)
    host=ns_name(z['zone'],node)
    lines=['План для общего адреса после подтверждённого вывода '+node.upper()+'. Сейчас записи не удаляйте.',
           '1. Уберите только эту делегацию',z['zone']+'  NS  '+host,
           '2. После истечения TTL и проверки оставшихся серверов уберите выделенные адреса, если они больше не используются']
    lines.extend(f'{n}  {k}  {v}' for n,k,v in records(z) if n==host)
    return '\n'.join(lines)


if __name__=='__main__':
    if not PUBLIC.is_file():raise SystemExit('Ожидается подтверждение состава и адресов нод.')
    print(report(read(PUBLIC)))
