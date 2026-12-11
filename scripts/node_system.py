"""Bounded, read-only Linux system observations for local and peer consoles."""
import datetime
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import time

SECTIONS=('resources','disks','network','certificates','nginx')


def command(args,timeout=10):
    result=subprocess.run(args,capture_output=True,text=True,timeout=timeout,env=dict(os.environ,LC_ALL='C'))
    if result.returncode:raise RuntimeError('Проверка завершилась с ошибкой')
    return result.stdout


def cpu_sample():
    fields=Path('/proc/stat').read_text().splitlines()[0].split()
    values=[int(v) for v in fields[1:9]]  # guest time is already included in user/nice
    return sum(values),values[3]+values[4]


def utilization(before,after):
    total=after[0]-before[0];idle=after[1]-before[1]
    return round(100*(total-idle)/total,1) if total>0 and 0<=idle<=total else None


def resources():
    before=cpu_sample();start=time.monotonic();time.sleep(1);after=cpu_sample()
    elapsed=time.monotonic()-start
    mem={row.split(':')[0]:int(row.split()[1])*1024 for row in Path('/proc/meminfo').read_text().splitlines() if len(row.split())>=2}
    total=mem['MemTotal'];available=mem.get('MemAvailable')
    return {'cpu_percent':utilization(before,after),'sample_seconds':round(elapsed,3),
            'cpu_count':os.cpu_count(),'load':list(os.getloadavg()),'kernel':platform.release(),
            'uptime_seconds':float(Path('/proc/uptime').read_text().split()[0]),
            'memory_total':total,'memory_available':available,
            'memory_used':None if available is None else total-available,
            'swap_total':mem.get('SwapTotal'),'swap_free':mem.get('SwapFree')}


def disks():
    rows=[];seen=set()
    for line in command(['df','-B1','--local','--output=source,fstype,size,used,avail,pcent,target']).splitlines()[1:]:
        parts=line.split(maxsplit=6)
        if len(parts)!=7:continue
        device,kind,total,used,available,percent,mount=parts
        if kind in ('tmpfs','devtmpfs','squashfs') or (device,mount) in seen:continue
        seen.add((device,mount))
        rows.append({'device':device,'filesystem':kind,'mount':mount,'total':int(total),'used':int(used),'available':int(available)})
    return {'disks':rows}


def network_sample():
    rows=json.loads(command(['ip','-j','-s','address','show']))
    if not isinstance(rows,list):raise ValueError('Некорректный ответ ip')
    return rows


def counter(row,direction):
    stats=row.get('stats64') or row.get('stats') or {}
    value=stats.get(direction,{}).get('bytes')
    return value if type(value) is int and value>=0 else None


def network_rates(before,after,elapsed):
    old={r['ifindex']:r for r in before};rows=[]
    for row in after:
        previous=old.get(row['ifindex'],{});current={'name':row['ifname'],'state':row.get('operstate','UNKNOWN'),'mtu':row.get('mtu'),
            'addresses':[str(a['local'])+'/'+str(a['prefixlen']) for a in row.get('addr_info',[]) if 'local' in a and 'prefixlen' in a]}
        for direction in ('rx','tx'):
            first=counter(previous,direction);last=counter(row,direction)
            current[direction+'_bytes']=last
            current[direction+'_bytes_per_second']=round((last-first)/elapsed,1) if elapsed>0 and first is not None and last is not None and last>=first and previous.get('ifname')==row['ifname'] else None
        rows.append(current)
    return {'sample_seconds':round(elapsed,3),'interfaces':rows}


def network():
    before=network_sample();start=time.monotonic();time.sleep(1);after=network_sample()
    return network_rates(before,after,time.monotonic()-start)


def certificates():
    rows=[]
    for cert in sorted(Path('/etc/letsencrypt/live').glob('*/cert.pem'))[:100]:
        try:
            output=command(['openssl','x509','-in',str(cert),'-noout','-enddate','-ext','subjectAltName'])
            expiry=re.search(r'^notAfter=(.+)$',output,re.M)
            if not expiry:raise ValueError('Срок сертификата не прочитан')
            end=datetime.datetime.strptime(expiry[1],'%b %d %H:%M:%S %Y %Z').replace(tzinfo=datetime.timezone.utc)
            rows.append({'name':cert.parent.name,'domains':re.findall(r'DNS:([^,\s]+)',output),'expires_at':end.isoformat(),
                         'days_left':(end-datetime.datetime.now(datetime.timezone.utc)).days,'available':True})
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:
            rows.append({'name':cert.parent.name,'available':False,'error':type(error).__name__})
    return {'certificates':rows,'scope':'Сертификаты Let’s Encrypt на диске; продление и внешний TLS проверяются отдельно.'}


def nginx():
    command(['nginx','-t']);return {'valid':True,'reloaded':False}


def report(section):
    if section not in SECTIONS:raise ValueError('Неизвестный раздел диагностики')
    sources={'resources':'/proc/stat, /proc/meminfo, /proc/uptime, loadavg',
             'disks':'df: локальные смонтированные файловые системы',
             'network':'ip -j -s address: два снимка счётчиков интерфейсов',
             'certificates':'openssl x509: только открытые сертификаты',
             'nginx':'nginx -t: проверка без перечитывания'}
    result={'section':section,'source':sources[section],'configuration_modified':False,'services_restarted':False}
    try:result.update(available=True,data=globals()[section]())
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError) as error:
        result.update(available=False,error=type(error).__name__)
    result['checked_at']=datetime.datetime.now(datetime.timezone.utc).isoformat()
    return result


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('section',choices=SECTIONS)
    print(json.dumps(report(parser.parse_args().section),ensure_ascii=False))
