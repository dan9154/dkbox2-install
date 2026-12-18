"""DNS-01 relay for a dedicated hostname. No DNS credentials on replicas."""
import re
from subscription_failover import CONFIG, PinnedHTTPS, private_text, validate
from cloudflare_dns import Client
import json


def read_value(host, address):
    conn=PinnedHTTPS(host,address)
    try:
        conn.request('GET','/.well-known/dkbox-acme')
        response=conn.getresponse()
        data=response.read(1024)
        if response.status==404:
            return None
        if response.status!=200 or not re.fullmatch(rb'[A-Za-z0-9_-]{43}',data):
            raise ValueError('Invalid ACME challenge response')
        return data.decode('ascii')
    finally:
        conn.close()


def sync(c,api,read=read_value):
    host=c['hostname']
    path='/zones/'+c['zone']+'/dns_records'
    name='_acme-challenge.'+host
    # Delete only records explicitly owned by this relay. An unreachable
    # endpoint never grants permission to delete its last challenge.
    desired=set()
    complete=True
    for e in c['endpoints']:
        for addr in e['addresses'].values():
            try:
                value=read(host,addr)
            except Exception:
                continue
            if value:
                if not re.fullmatch(r'[A-Za-z0-9_-]{43}',value):
                    raise ValueError('Unexpected DNS-01 value')
                desired.add(value)
            break
        else:
            complete=False
    marker='DKBOX DNS01 '+host
    rows=api.call('GET',path+'?name='+name+'&per_page=100')
    if len(rows)>=100 or any(r['name']!=name or r['type']!='TXT' for r in rows):
        raise ValueError('Ambiguous DNS-01 record set')
    for value in desired-{r['content'] for r in rows}:
        api.call('POST',path,{'name':name,'type':'TXT','ttl':120,'content':value,'comment':marker})
    if complete:
        for r in rows:
            if (r.get('comment')==marker and r['content'] not in desired
                    and re.fullmatch('[a-f0-9]{32}',r['id'])):
                api.call('DELETE',path+'/'+r['id'])
    return complete


if __name__=='__main__':
    c=validate(json.loads(CONFIG.read_text()))
    if not sync(c,Client(private_text(c['token_file']))):
        raise SystemExit('Not all ACME responders reachable')
