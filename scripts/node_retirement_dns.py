"""Cloudflare retirement with exact ownership and durable deletion receipts.

No substring match, zone-wide wipe, token persistence, or blind overwrite.
Only records created by the installer receipt can be deleted automatically.
Legacy records require an explicit ownership inventory before this operation.
"""
import copy
import re
from urllib.parse import urlencode

FIELDS=('type','name','content','ttl','proxied','comment','tags','settings','priority')


def record_path(item):
    if any(not isinstance(item.get(k),str) or not re.fullmatch('[a-f0-9]{32}',item[k]) for k in ('zone','id')):
        raise ValueError('Некорректный идентификатор DNS-записи')
    return '/zones/'+item['zone']+'/dns_records/'+item['id']


def payload(record):return {k:copy.deepcopy(record[k]) for k in FIELDS if k in record}


def prepare(client, receipt, node):
    rows=[];seen=set()
    for item in receipt['records']:
        path=record_path(item)
        if path in seen:raise ValueError('Повтор DNS-записи')
        seen.add(path);actual=client.call('GET',path)
        if actual.get('name')!=item['name'] or actual.get('content')!=item['ip'] or actual.get('type')!='A' or actual.get('proxied') is not False:
            raise ValueError('DNS-запись изменилась или не принадлежит исходной установке')
        if actual.get('comment')!='DKBOX native node '+node:
            raise ValueError('Нет отметки принадлежности DNS-записи ноде')
        rows.append({'zone':item['zone'],'id':item['id'],'before':payload(actual),'state':'prepared'})
    if receipt.get('kept',0):raise ValueError('Есть ранее существовавшие DNS-записи; сначала подтвердите их владельца в инвентаризации')
    return rows


def inventory(client, identity, zones):
    """Legacy installs: exact IP ownership, then CNAME dependency closure.

    Only explicitly configured owner zones are queried. No name substring
    heuristic or ownership inference from a country label.
    """
    import ipaddress
    addresses={str(ipaddress.ip_address(a)) for a in [identity['ipv4'],*identity.get('ipv6',[])]}
    records=[]
    for zone in sorted(set(zones)):
        if not re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}',zone):raise ValueError('Некорректная DNS-зона')
        found=client.call('GET','/zones?'+urlencode({'name':zone,'status':'active'}))
        if len(found)!=1:raise ValueError('DNS-зона недоступна или неоднозначна')
        zid=found[0]['id']
        for page in range(1,101):
            part=client.call('GET','/zones/'+zid+'/dns_records?'+urlencode({'per_page':100,'page':page}))
            records.extend({'zone':zid,'id':r['id'],'before':payload(r),'state':'prepared'} for r in part)
            if len(part)<100:break
        else:raise ValueError('Слишком много DNS-записей; полный список не подтверждён')
    # Delegations created by hand have no provider-side ownership comment.
    nameservers={row['before']['content'].lower().rstrip('.') for row in records
                 if row['before']['type']=='NS'}
    owned=[]
    for row in records:
        record_path(row);r=row['before']
        # Shared NS addresses are removed with the matching NS by the
        # delegation reconciler only after all surviving authorities agree.
        if (r.get('comment') or '').startswith('DKBOX delegated '):continue
        if r['name'].lower().rstrip('.') in nameservers:continue
        if r['type'] in ('A','AAAA') and str(ipaddress.ip_address(r['content'])) in addresses:owned.append(row)
    while True:
        names={r['before']['name'].rstrip('.').lower() for r in owned}
        more=[r for r in records if r not in owned and r['before']['name'].lower().rstrip('.') not in nameservers and r['before']['type']=='CNAME' and r['before']['content'].rstrip('.').lower() in names]
        if not more:break
        owned+=more
    for name in {identity[k].lower() for k in ('site','address','dns_host') if identity.get(k)}:
        candidates=[r for r in records if r['before']['name'].lower()==name and r['before']['type'] in ('A','AAAA','CNAME')]
        if any(r not in owned for r in candidates):raise ValueError('Имя уходящей ноды используется другим адресом; требуется разделение домена')
    return owned


def find(client,item):
    # Query exact name: 404 from an ID must not be confused with API downtime.
    rows=client.call('GET','/zones/'+item['zone']+'/dns_records?'+urlencode({'name':item['before']['name'],'per_page':100}))
    if len(rows)>=100:raise ValueError('Неполный ответ DNS API')
    return rows


def apply(client, rows, save):
    for item in rows:
        if item['state']=='deleted':continue
        current=next((r for r in find(client,item) if r['id']==item['id']),None)
        if current is None:
            if item['state']!='deleting':raise ValueError('DNS-запись пропала до применения')
        else:
            if payload(current)!=item['before']:raise ValueError('DNS изменился после предпросмотра')
            item['state']='deleting';save(rows)
            client.call('DELETE',record_path(item))
        if any(r['id']==item['id'] for r in find(client,item)):raise ValueError('Удаление DNS не подтверждено')
        item['state']='deleted';save(rows)
    return rows


def rollback(client, rows, save):
    for item in reversed(rows):
        if item['state'] not in ('deleting','deleted','restoring'):continue
        records=find(client,item)
        identical=[r for r in records if payload(r)==item['before']]
        if identical:
            item['restored_id']=identical[0]['id']
        else:
            if any(r['type'] in ('A','AAAA','CNAME') for r in records):raise ValueError('Новый адрес DNS; автоматический откат не перезаписывает его')
            item['state']='restoring';save(rows)
            created=client.call('POST','/zones/'+item['zone']+'/dns_records',item['before'])
            item['restored_id']=created['id'];save(rows)
            if not any(payload(r)==item['before'] for r in find(client,item)):raise ValueError('Восстановление DNS не подтверждено')
        item['state']='restored';save(rows)
    return rows
