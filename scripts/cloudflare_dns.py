"""Optional fresh-install DNS creation. Never replaces existing DNS records.

API contract: developers.cloudflare.com/api/resources/dns/subresources/records/
Token needs Zone Read and DNS Write for the chosen zones only.
"""
import json
from urllib.parse import urlencode
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise RuntimeError('Unexpected Cloudflare API redirect')


class Client:
    def __init__(self,token):
        if not isinstance(token,str) or not token.strip() or any(ord(c)<33 for c in token):raise ValueError('Invalid token')
        self.token=token;self.opener=urllib.request.build_opener(NoRedirect())
    def call(self,method,path,data=None):
        request=urllib.request.Request('https://api.cloudflare.com/client/v4'+path,
            data=json.dumps(data).encode() if data is not None else None,method=method,
            headers={'Authorization':'Bearer '+self.token,'Content-Type':'application/json'})
        with self.opener.open(request,timeout=30) as response:result=json.load(response)
        if not result.get('success'):raise RuntimeError('Cloudflare rejected request; check zone permissions')
        return result['result']


def plan(client,node):
    result=[]
    names={node['site'],node['address']}
    if node.get('dns_host'):
        from node_config import validate_node
        validate_node(node);names.add(node['dns_host'])
    if node.get('torrserver_site'):
        from node_config import validate_node
        validate_node(node);names.add(node['torrserver_site'])
    if node.get('telegram_site'):
        from node_config import validate_node
        validate_node(node)
        names.update((node['telegram_site'],node['telegram_address']))
    for name in sorted(names):
        zones=[z for z in node['own_zones'] if name==z or name.endswith('.'+z)]
        if not zones:raise ValueError('Domain outside selected zones')
        zone=max(zones,key=len)
        matches=client.call('GET','/zones?'+urlencode({'name':zone,'status':'active'}))
        if len(matches)!=1:raise ValueError('Zone unavailable or ambiguous: '+zone)
        zid=matches[0]['id']
        records=client.call('GET','/zones/'+zid+'/dns_records?'+urlencode({'name':name,'per_page':100}))
        if len(records)>=100:raise ValueError('Too many records; review zone manually: '+name)
        routing=[r for r in records if r['type'] in ('A','AAAA','CNAME')]
        if routing and not (len(routing)==1 and routing[0]['type']=='A' and routing[0]['content']==node['ipv4'] and routing[0].get('proxied') is False):
            raise ValueError('Existing address differs; refusing overwrite: '+name)
        result.append({'zone':zid,'name':name,'ip':node['ipv4'],'action':'keep' if routing else 'create'})
    return result


def apply(client,node,expected):
    if plan(client,node)!=expected:raise ValueError('DNS changed after preview')
    created=[]
    try:
        for item in expected:
            if item['action']=='keep':continue
            data={'type':'A','name':item['name'],'content':item['ip'],'ttl':120,'proxied':False,'comment':'DKBOX native node '+node['node']}
            result=client.call('POST','/zones/'+item['zone']+'/dns_records',data)
            created.append({**item,'id':result['id']})
            actual=client.call('GET','/zones/'+item['zone']+'/dns_records/'+result['id'])
            if actual.get('type')!='A' or actual.get('name')!=item['name'] or actual.get('content')!=item['ip'] or actual.get('proxied') is not False:raise RuntimeError('DNS verification failed')
    except BaseException:
        conflicts=[]
        for item in reversed(created):
            path='/zones/'+item['zone']+'/dns_records/'+item['id']
            try:
                actual=client.call('GET',path)
                if actual['name']!=item['name'] or actual['content']!=item['ip'] or actual['type']!='A' or actual.get('proxied') is not False:
                    conflicts.append(item['name']);continue
                client.call('DELETE',path)
            except Exception:conflicts.append(item['name'])
        if conflicts:raise RuntimeError('DNS rollback needs review: '+', '.join(conflicts))
        raise
    return {'created':len(created),'kept':sum(i['action']=='keep' for i in expected),'records':created}
