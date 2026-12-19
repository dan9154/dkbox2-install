"""Read existing Xray access events. Never switch on logging or return raw entries."""
from collections import defaultdict
from datetime import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from route_services import normalize

CONFIG=Path('/etc/dkbox-xray/server.json')
LIMIT=2000
WINDOW=20
ACCESS=re.compile(r'(?:^|\s)accepted\s+(tcp|udp):(\[[a-fA-F0-9:]+\]|[A-Za-z0-9.:-]{1,253}):([0-9]{1,5})(?:\s|$)')
EMAIL=re.compile(r'\bemail:\s*([^\s]{1,200})\s*$')
STAMP=re.compile(r'^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)')


def parse(text,ts):
    m=ACCESS.search(text)
    if not m or not 1<=int(m[3])<=65535:
        return
    host=m[2].strip('[]').lower().rstrip('.')
    try:
        try:
            ip=ipaddress.ip_address(host)
        except ValueError:
            if ':' in host or normalize(host)!=host:
                return
        else:
            if not ip.is_global or ip.is_multicast:
                return
            host=str(ip)
    except ValueError:
        return
    email=EMAIL.search(text)
    # This digest stays in the process and is used only for correlation.
    group=hashlib.sha256(email[1].encode()).digest() if email else None
    return ts,host,m[1].upper()+'/'+m[3],group


def sources(minutes,query='',*,config=None,unit='dkbox-xray',parser=parse,pid=None):
    if config is None:
        config=json.loads(CONFIG.read_bytes())
    access=config.get('log',{}).get('access','')
    now=int(time.time())
    cutoff=now-minutes*60
    rows=[]
    if access=='none':
        return [],'Журнал доступов Xray выключен. Настройки не изменены.',False
    if access and unit!='dkbox-xray':
        return [],'Отдельный файл тестового ядра не читается.',False
    if access:
        path=Path(access)
        if (not path.is_absolute() or path.suffix!='.log'
                or not path.resolve().is_relative_to('/var/log')
                or not path.name.startswith(('access','dkbox','xray'))):
            return [],'Путь журнала не входит в разрешённый каталог /var/log.',False
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError('Ожидался файл')
            start=max(0,f.seek(0,2)-2097152)
            f.seek(start)
            lines=f.read(2097152).splitlines()
            if start:
                lines=lines[1:]
        if query and ':' not in query:
            needle=query.rstrip('.').lower().encode('ascii')
            lines=[raw for raw in lines if needle in raw.lower()]
        for raw in lines[-LIMIT:]:
            text=raw.decode(errors='replace')
            stamp=STAMP.match(text)
            if not stamp:
                continue
            try:
                ts=int(datetime.strptime(stamp[1],'%Y/%m/%d %H:%M:%S').timestamp())
            except ValueError:
                continue
            if cutoff<=ts<=now:
                rows.append(parser(text,ts))
        return rows,'Файл Xray',bool(start or len(lines)>=LIMIT)
    # journalctl JSON has the system clock timestamp even if the message has none.
    args=['journalctl','--no-pager','-q','-u',unit,'--since=@'+str(cutoff),
          '-n',str(LIMIT),'-o','json','--output-fields=MESSAGE']
    # Select matching records before the tail limit on busy nodes. Keep the
    # final boundary check in matches(), including subdomain and IP semantics.
    if query and ':' not in query:
        args+=['--grep=(?i)accepted (tcp|udp):[^ ]*'+re.escape(query.rstrip('.'))]
    if pid is not None:
        args.append('_PID='+str(pid))
    result=subprocess.run(args,timeout=7,capture_output=True)
    if result.returncode and not (query and result.returncode==1 and not result.stderr.strip()):
        raise OSError('Journal unavailable')
    lines=result.stdout.splitlines()
    for raw in lines:
        try:
            line=json.loads(raw)
            ts=int(line['__REALTIME_TIMESTAMP'])//1000000
            if isinstance(line['MESSAGE'],str) and cutoff<=ts<=now:
                rows.append(parser(line['MESSAGE'],ts))
        except (ValueError,KeyError,TypeError):
            continue
    return rows,'Системный журнал Xray',len(lines)>=LIMIT


def summarize(rows,query,related):
    from bisect import bisect_left
    q=query.casefold().strip().rstrip('.')
    try:
        q=str(ipaddress.ip_address(q))
        exact=True
    except ValueError:
        exact=False
    events=sorted((r for r in rows if r),key=lambda r:r[0])
    anchors=defaultdict(list)
    def matches(host):
        if not q:
            return True
        if exact:
            return host==q
        if '.' in q or ':' in q:
            return host==q or host.endswith('.'+q)
        return q in host
    if related:
        for ts,host,_,group in events:
            if matches(host) and group is not None:
                anchors[group].append(ts)
    results={}
    for ts,host,transport,group in events:
        if related:
            if matches(host) or group not in anchors:
                continue
            times=anchors[group]
            i=bisect_left(times,ts-WINDOW)
            if i>=len(times) or times[i]>ts+WINDOW:
                continue
        elif not matches(host):
            continue
        item=results.setdefault(host,dict(host=host,hits=0,ports=[],last=''))
        item['hits']+=1
        item['last']=datetime.fromtimestamp(ts).strftime('%H:%M:%S')
        if transport not in item['ports'] and len(item['ports'])<5:
            item['ports'].append(transport)
    items=sorted(results.values(),key=lambda x:-x['hits'])
    return dict(items=items,total=len(events),can_correlate=bool(anchors))


def command(params):
    if (set(params)!={'query','minutes','related'} or type(params['minutes'])!=int
            or params['minutes'] not in (5,15,60) or type(params['related'])!=bool
            or not isinstance(params['query'],str)
            or not re.fullmatch(r'[A-Za-z0-9.:-]{0,253}',params['query'])
            or params['related'] and not params['query'].strip('.')):
        raise ValueError('Введите домен, часть имени или IP без пути')
    return ['python3',str(Path(__file__).resolve()),json.dumps(params)],False


def lookup(params):
    command(params)
    try:
        rows,source,limited=sources(params['minutes'],'' if params['related'] else params['query'])
    except (OSError,ValueError,subprocess.SubprocessError,AttributeError):
        return {'error':'Не удалось прочитать журнал Xray. Новые события не собирались.'}
    return dict(summarize(rows,params['query'],params['related']),source=source,limited=limited)


if __name__=='__main__':
    print(json.dumps(lookup(json.loads(sys.argv[1]))))
