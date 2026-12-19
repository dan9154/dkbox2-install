"""Read the installed Xray catalog. Remote callers can never supply a filename."""
import hashlib
import ipaddress
import json
import mmap
from pathlib import Path
import re
import runpy

ROOT = Path('/var/lib/dkbox2/geo/current')
WIRE = runpy.run_path(str(Path(__file__).with_name('merge-geodata.py')))
varint = WIRE['varint']
CODE = r'[a-z0-9][a-z0-9._-]{0,95}'
REF = re.compile(r'(geosite|geoip):('+CODE+r')')
ALIASES = {
    'youtube': 'ютуб ютюб ютубчик ютьюб ютюбе ютубе youtub yt',
    'google': 'гугл гуглс', 'telegram': 'телеграм телеграмм телега tg тг',
    'instagram': 'инстаграм инста', 'discord': 'дискорд', 'tiktok': 'тикток',
    'netflix': 'нетфликс', 'whatsapp': 'ватсап вотсап', 'github': 'гитхаб',
    'openai': 'чатгпт chatgpt', 'facebook': 'фейсбук', 'spotify': 'спотифай',
    'category-ads-all': 'реклама', 'category-ru': 'рунет',
    'ru': 'россия рф', 'de': 'германия', 'fi': 'финляндия', 'pl': 'польша',
}
LOOKUP = {word:code for code, words in ALIASES.items() for word in words.split()}
YOUTUBE = {
    'youtube.com':'Сайт, Shorts и Music', 'googlevideo.com':'Видео и звук',
    'youtubei.googleapis.com':'API приложения', 'ytimg.com':'Обложки',
    'youtu.be':'Короткие ссылки', 'ggpht.com':'Изображения, общий домен',
    'yt3.googleusercontent.com':'Аватары', 'youtube-nocookie.com':'Встроенный плеер',
}
TYPES = ('keyword','regexp','domain','full')
PAGE = 240


def term(text):
    raw=text.strip().casefold()
    compact=re.sub(r'[\s-]+','',raw)
    return LOOKUP.get(compact,compact if compact in ALIASES else raw)


def matches(row,query):
    raw=query.casefold()
    label=term(query)
    if label=='youtube':
        names=('youtube','youtu.be','googlevideo.com','ytimg.com','ggpht.com')
    else:
        names=(label,)
    data=json.dumps(row,ensure_ascii=False).casefold()
    return raw in data or any(name in data for name in names)


def spans(blob,start,end):
    """Stream length-delimited records, including very large ad lists."""
    while start<end:
        tag,start=varint(blob,start)
        if tag>>3==0:
            raise ValueError('Некорректное поле геобазы')
        if tag&7==0:
            val,start=varint(blob,start)
            if start>end:
                raise ValueError('Повреждён флаг геобазы')
            yield tag,val,None
        elif tag&7==2:
            size,start=varint(blob,start)
            if start+size>end:
                raise ValueError('Повреждена запись геобазы')
            yield tag,start,start+size
            start+=size
        else:
            raise ValueError('Неизвестный формат геобазы')


def index(blob):
    for tag,start,end in spans(blob,0,len(blob)):
        if tag!=10:
            raise ValueError('Неизвестная структура геобазы')
        # Xray writes the code first. Accept other field orders as well.
        for key,a,b in spans(blob,start,end):
            if key==10:
                code=blob[a:b].decode('ascii').lower()
                if re.fullmatch(CODE,code):
                    yield code,start,end
                break
        else:
            raise ValueError('Категория без имени')


def record(kind,data):
    fields=WIRE['fields'](data)
    if kind=='geosite':
        value=next((v.decode() for n,w,v,_ in fields if (n,w)==(2,2)),'')
        mode=next((varint(v,0)[0] for n,w,v,_ in fields if (n,w)==(1,0)),0)
        if mode>=len(TYPES) or not value.isprintable() or not value or len(value)>2048:
            raise ValueError('Неверный шаблон GeoSite')
        return TYPES[mode]+':'+value
    ip=next((v for n,w,v,_ in fields if (n,w)==(1,2)),b'')
    prefix=next((varint(v,0)[0] for n,w,v,_ in fields if (n,w)==(2,0)),0)
    return str(ipaddress.ip_network((ip,prefix),strict=False))


def selector(value):
    match=REF.fullmatch(value) if isinstance(value,str) else None
    if not match:
        raise ValueError('Неизвестное имя категории')
    return match.groups()


def category(ref,offset=0):
    kind,name=selector(ref)
    path=ROOT/(kind+'.dat')
    with path.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as data:
        for code,start,end in index(data):
            if code!=name:
                continue
            with memoryview(data)[start:end] as buf:
                revision=hashlib.sha256(buf).hexdigest()
            count=0
            items=[]
            shared={}
            for tag,a,b in spans(data,start,end):
                if tag==24 and a:
                    raise ValueError('Обратная категория GeoIP не поддерживается')
                if tag!=18:
                    continue
                if offset<=count<offset+PAGE or name=='youtube':
                    item=record(kind,data[a:b])
                    if offset<=count<offset+PAGE:
                        items.append(item)
                    if name=='youtube' and item.partition(':')[2] in YOUTUBE:
                        shared[item.partition(':')[2]]=item
                count+=1
            if count==0:
                raise ValueError('Пустая категория')
            return dict(ref=ref,revision=revision,count=count,items=items,offset=offset,
                        highlights=[shared[h] for h in YOUTUBE if h in shared])
    raise ValueError('Категория отсутствует в установленной базе')


def preview(values):
    if not values or not values[0].startswith(('geosite:','geoip:')):
        return None
    value=values[0]
    ref,_,revision=value.rpartition(':')
    if not re.fullmatch('[a-f0-9]{64}',revision):
        raise ValueError('Сначала откройте состав категории')
    try:
        result=category(ref)
    except (OSError,IndexError) as exc:
        raise ValueError('Недоступна база выбранной категории') from exc
    if result['revision']!=revision:
        raise ValueError('Состав категории изменился. Откройте её заново')
    result['items']=result['items'][:4]
    return result


def checked(value):
    ref=preview([value])['ref']
    return {'domain' if ref.startswith('geosite:') else 'ip':[ref]}


def lookup(query):
    q=term(query)
    try:
        addr=ipaddress.ip_address(q)
    except ValueError:
        addr=None
    domain=not addr and '.' in q and ':' not in q and '/' not in q
    if domain:
        # Match complete Domain and Full records, not substrings of unrelated hostnames.
        labels=q.rstrip('.').split('.')
        patterns=[b'\x08\x02'+WIRE['length_field'](2,'.'.join(labels[i:]).encode())
                  for i in range(len(labels))]
        patterns.append(b'\x08\x03'+WIRE['length_field'](2,q.rstrip('.').encode()))
    if addr:
        patterns=[WIRE['length_field'](1,ipaddress.ip_network((addr,n),strict=False).network_address.packed)
                  +b'\x10'+WIRE['encode_varint'](n) for n in range(1,addr.max_prefixlen+1)]
    if domain or addr:
        finder=re.compile(b'|'.join(map(re.escape,patterns)))
    results=[]
    missing=[]
    for kind in ('geosite','geoip'):
        if (addr and kind!='geoip') or (domain and kind!='geosite'):
            continue
        try:
            with (ROOT/(kind+'.dat')).open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as data:
                for code,start,end in index(data):
                    ref=kind+':'+code
                    if addr or domain:
                        match=finder.search(data,start,end)
                        if not match:
                            continue
                        # Confirm the hit belongs to an actual entry, never an attribute.
                        hit=None
                        for tag,a,b in spans(data,start,end):
                            if tag==24 and a:
                                hit=None
                                break
                            if tag==18 and match and a==match.start() and match.end()<=b:
                                hit=record(kind,data[a:b])
                                if domain:
                                    break
                            if match and b is not None and b>match.start():
                                match=finder.search(data,b,end)
                        if hit:
                            results.append(dict(ref=ref,match=hit))
                    elif q in (code,ref) or (q not in ALIASES and q in ref):
                        results.append(dict(ref=ref))
        except OSError:
            missing.append(kind)
    results.sort(key=lambda r:(r['ref'].split(':')[1]!=q,len(r['ref']),r['ref']))
    return dict(results=results,missing=missing,reverse=bool(addr or domain))


def command(params):
    if set(params)=={'query'}:
        text=params['query']
        if not isinstance(text,str) or len(text)>253 or not text.isprintable() or not text.strip():
            raise ValueError('Проверьте поисковый запрос')
    elif set(params)=={'ref','offset'}:
        selector(params['ref'])
        if type(params['offset'])!=int or not 0<=params['offset']<=20000000:
            raise ValueError('Проверьте номер страницы')
    else:
        raise ValueError('Неверные параметры поиска')
    return ['python3',str(Path(__file__).resolve()),json.dumps(params)],False





class Contents:
    """One bounded lookup context per preview. Never run external regexes."""
    def __init__(self):
        self.cache={}
        self.remaining=250000

    def entries(self,ref):
        if ref not in self.cache:
            kind,name=selector(ref)
            try:
                self.cache[ref]=self._read(kind,name)
            except (OSError,ValueError,IndexError,UnicodeError) as exc:
                raise ValueError('Не удалось проверить состав категории. Обновите геобазы') from exc
        return self.cache[ref]

    def _read(self,kind,name):
        with (ROOT/(kind+'.dat')).open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as data:
            for code,start,end in index(data):
                if code!=name:continue
                items=[]
                for tag,a,b in spans(data,start,end):
                    if tag==24 and a:
                        raise ValueError('Обратная категория')
                    if tag!=18:continue
                    self.remaining-=1
                    if self.remaining<0:
                        raise ValueError('Слишком много записей')
                    items.append(record(kind,data[a:b]).lower())
                if items:return items
        raise ValueError('Нет категории')

    def expand(self,items):
        for v in items:
            if v.startswith(('geosite:','geoip:')):
                yield from self.entries(v)
            else:
                yield v.lower()


def domain_relation(left,right):
    """Intersection and coverage of suffix trees and individual names."""
    def group(items):
        exact,trees,words=set(),set(),set()
        unknown=False
        for item in items:
            kind,_,value=item.partition(':')
            if kind=='domain':trees.add(value)
            elif kind=='full':exact.add(value)
            elif kind=='keyword':words.add(value)
            else:unknown=True
        return exact,trees,words,unknown
    a,b,w,u=group(left)
    c,d,z,v=group(right)
    def inside(name,trees):
        while name:
            if name in trees:return True
            name=name.partition('.')[2]
        return False
    def covered(name,trees,words):
        return inside(name,trees) or any(t in name for t in words)
    # Large keyword lists and regexes are indeterminate, never guessed.
    if len(w)*(len(c)+len(d))+len(z)*(len(a)+len(b))>200000:
        u=True
        w=z=set()
    yes=any(x in a or covered(x,b,w) for x in c) or any(covered(x,b,w) for x in d)
    if not yes:
        yes=any(covered(x,d,z) for x in a) or any(covered(x,d,z) for x in b)
    covers=not v and not z and bool(c or d) and all(x in a or covered(x,b,w) for x in c) and all(covered(x,b,w) for x in d)
    return yes,covers,u or v or bool((w and (d or z)) or (z and b))


def ip_relation(left,right):
    def ranges(items):
        result=[]
        for start,end in sorted((int(n.network_address)+(n.version<<128),int(n.broadcast_address)+(n.version<<128))
                                for n in (ipaddress.ip_network(x,strict=False) for x in items)):
            if result and start<=result[-1][1]+1:
                result[-1]=(result[-1][0],max(result[-1][1],end))
            else:result.append((start,end))
        return result
    a,b=ranges(left),ranges(right)
    yes,full,i=False,bool(b),0
    for start,end in b:
        while i<len(a) and a[i][1]<start:i+=1
        if i==len(a):return yes,False,False
        yes |= a[i][0]<=end
        full &= a[i][0]<=start and end<=a[i][1]
    return yes,full,False


if __name__=='__main__':
    import sys
    params=json.loads(sys.argv[1])
    command(params)
    try:
        print(json.dumps(lookup(**params) if 'query' in params else category(**params)))
    except (ValueError,OSError,IndexError):
        print(json.dumps({'error':'Не удалось прочитать категорию. Проверьте геобазы ноды.'}))
