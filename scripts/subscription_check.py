"""Read-only subscription acceptance at the owning HTTPS endpoint.

Credential-bearing URLs, bodies and exception messages are never returned.
This checks delivery/metadata, not a tunnel from a subscriber's device.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from urllib.request import build_opener, HTTPRedirectHandler, Request, ProxyHandler
from urllib.error import HTTPError
from urllib.parse import urlsplit

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None

def inspect(body, headers, expected_ids, packages):
    headers={k.lower():v for k,v in headers.items()}
    if not headers.get('routing','').startswith('incy://routing/onadd/'):
        raise ValueError('В ответе нет правил Incy')
    try:
        routing=json.loads(base64.b64decode(headers['routing'].split('/onadd/',1)[1],validate=True))
    except (ValueError,TypeError):raise ValueError('Правила Incy повреждены') from None
    if not isinstance(routing,dict) or not routing:raise ValueError('Правила Incy пусты')
    if (set(filter(None,headers.get('per-app-proxy-list','').split(',')))!=set(packages)
            or headers.get('per-app-proxy-mode')!='bypass'
            or headers.get('per-app-proxy-enable')!=('1' if packages else '0')):
        raise ValueError('Обход приложений не совпадает с текущим списком')
    if headers.get('profile-update-interval')!='1':raise ValueError('Нет часового интервала обновления')
    try:
        profiles=json.loads(body)
        if not isinstance(profiles,list):raise ValueError()
        ids=[]
        for profile in profiles:
            proxies=[o for o in profile['outbounds'] if o.get('protocol')=='vless']
            if len(proxies)!=1 or not profile.get('routing',{}).get('rules'):raise ValueError()
            ids.append(proxies[0]['settings']['vnext'][0]['users'][0]['id'])
    except (ValueError,TypeError,KeyError,IndexError):
        raise ValueError('Ожидался полный профиль с маршрутами') from None
    if sorted(ids)!=sorted(expected_ids):raise ValueError('Состав подключений не совпадает с назначениями')
    return {'profiles':len(profiles),'applications':len(packages),'routing':True,'interval_hours':1}

def check_one(row, host, packages, fetch=None):
    result={'id':row['id'],'name':row['name'],'assigned':len(row['ids'])}
    if not row['enabled']:return {**result,'status':'disabled'}
    if not row['ids']:return {**result,'status':'no-connections'}
    try:
        url='https://'+host+row['path']+'?format=json'
        request=Request(url,headers={'User-Agent':'Incy/4.0 DKBOX-check','Accept':'application/json'})
        opener=fetch or build_opener(ProxyHandler({}),NoRedirect()).open
        with opener(request,timeout=12) as response:
            body=response.read(8*1024*1024+1)
            if len(body)>8*1024*1024:raise ValueError('Ответ превышает допустимый размер')
            checked=inspect(body,response.headers,row['ids'],packages)
        return {**result,**checked,'status':'ok'}
    except HTTPError as error:
        return {**result,'status':'error','error':'HTTP '+str(error.code)}
    except ValueError as error:
        # Only errors generated above are safe; JSON/network errors can contain
        # credential-bearing input. Keep a fixed allowlist of public messages.
        safe={'В ответе нет правил Incy','Правила Incy повреждены','Правила Incy пусты',
              'Обход приложений не совпадает с текущим списком','Нет часового интервала обновления',
              'Ожидался полный профиль с маршрутами','Состав подключений не совпадает с назначениями',
              'Ответ превышает допустимый размер'}
        return {**result,'status':'error','error':str(error) if str(error) in safe else 'Некорректный ответ подписки'}
    except Exception:
        return {**result,'status':'error','error':'HTTPS-ответ не получен; проверьте DNS, TLS и доступность'}

def run(creds, registry, node, catalog, packages):
    host=node.get('subscription_address',node['address'])
    parsed=urlsplit('https://'+host)
    if parsed.hostname!=host or parsed.path or parsed.port or parsed.username:
        raise ValueError('Invalid configured subscription host')
    rows=[{'id':node['owner'],'name':node['owner']+' • владелец','enabled':True,
           'path':json.loads((creds/'subscription.json').read_text())['path'],
           'ids':[p['uuid'] for p in catalog.values()]}]
    rows.extend({'id':u['id'],'name':u['name'],'enabled':u['enabled'],'path':u['path'],
                 'ids':list(u['assignments'].values())} for u in registry['users'])
    with ThreadPoolExecutor(max_workers=4) as pool:
        from app_bypass import effective
        results=list(pool.map(lambda row:check_one(row,host,effective(packages,row['path'])),rows))
    return {'users':len(rows),'checked':sum(r['status'] in ('ok','error') for r in results),
            'errors':sum(r['status']=='error' for r in results),'results':results,
            'checked_at':datetime.now(timezone.utc).isoformat(),
            'scope':'HTTPS response from this node; device import and tunnel traffic are separate checks'}
