"""Explicit service-name search. Only the fixed Wikidata endpoint receives a request."""
from concurrent.futures import ThreadPoolExecutor
import json
import re
import subprocess
import sys
from urllib.parse import urlencode,urlsplit

from route_services import normalize


def get(**params):
    url='https://www.wikidata.org/w/api.php?'+urlencode(dict(params,format='json'))
    raw=subprocess.run(['curl','-q','-fsS','--noproxy','*','--max-time','7','--max-filesize',
                        '1048576','-A','DKBOX-Directory/1.0 (manual service lookup)',url],
                       check=True,timeout=9,capture_output=True).stdout
    return json.loads(raw)


def query_name(name):
    if not isinstance(name,str) or not re.fullmatch(r'[\w -]{2,64}',name):
        raise ValueError('Укажите обычное название сервиса, без адресов и ссылок')
    return name


def candidate(item):
    entity=item.get('id','')
    if not re.fullmatch('Q[0-9]{1,12}',entity):
        return []
    claims=get(action='wbgetclaims',entity=entity,property='P856').get('claims',{}).get('P856',[])
    rows=[]
    for c in claims[:5]:
        if c.get('rank')=='deprecated':
            continue
        value=c.get('mainsnak',{}).get('datavalue',{}).get('value','')
        if not isinstance(value,str):
            continue
        try:
            url=urlsplit(value)
            if url.scheme not in ('http','https') or not url.hostname or url.username or url.password:
                continue
            host=normalize(url.hostname.encode('idna').decode())
            if '/' in host or ':' in host or host.endswith(('.internal','.local','.localhost')):
                continue
        except ValueError:
            continue
        label=''.join(c for c in str(item.get('label','')) if c.isprintable())[:80]
        rows.append(dict(host=host,label=label,entity=entity))
    return rows


def lookup(name):
    try:
        result=get(action='wbsearchentities',language='ru',type='item',limit=4,search=query_name(name))
        items=result['search'][:4]
    except (ValueError,OSError,TypeError,KeyError,subprocess.SubprocessError):
        return {'error':'Поиск Wikidata недоступен. Можно указать домен вручную.'}
    found={}
    partial=False
    with ThreadPoolExecutor(3) as pool:
        jobs=[pool.submit(candidate,x) for x in items]
        for job in jobs:
            try:
                for item in job.result():
                    found.setdefault(item['host'],item)
            except (ValueError,OSError,TypeError,AttributeError,subprocess.SubprocessError):
                partial=True
    return {'items':list(found.values()),'partial':partial}


if __name__=='__main__':
    print(json.dumps(lookup(sys.argv[1])))
