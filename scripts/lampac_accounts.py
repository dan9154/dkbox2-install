"""Manage individual Lampac codes without exposing them in RPC/audit records."""
import copy
from datetime import datetime,timezone
import hashlib
import json
import secrets
import urllib.parse
import urllib.request
import lampac_transaction as transaction


def identifier(code):return hashlib.sha256(str(code).casefold().encode()).hexdigest()[:24]


def expiration(value):
    if not isinstance(value,str) or len(value)>40:raise ValueError('Invalid expiration date')
    parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
    if parsed.tzinfo is None:parsed=parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def expiration_matches(actual,requested):
    # Lampac represents unlimited access as DateTime.MaxValue in its local
    # timezone, including seven fractional digits. Compare that sentinel as
    # unlimited, while preserving exact instant checks for finite dates.
    want=expiration(requested);got=expiration(actual)
    if str(requested).startswith('9999-12-31T23:59:59'):
        local=datetime.fromisoformat(actual.replace('Z','+00:00'))
        return (local.year,local.month,local.day,local.hour,local.minute,local.second)==(9999,12,31,23,59,59)
    return got==want


def checked_change(action,selected=None,expires=None):
    before=transaction.snapshot()
    try:return change(action,selected,expires),True
    except Exception as error:
        restored=False
        try:
            restored=transaction.snapshot()==before
            if restored:transaction.health()
        except Exception:restored=False
        return {'ok':False,'restored':restored,'error_type':type(error).__name__},False


def accounts(config,external):
    inline=config.get('accsdb',{}).get('users') or []
    if not isinstance(inline,list) or not isinstance(external,list):raise ValueError('Lampac users must be arrays')
    rows=inline+external
    ids=set()
    for row in rows:
        if not isinstance(row,dict) or not isinstance(row.get('id'),(str,int)) or not str(row['id']):raise ValueError('Invalid Lampac code record')
        code=identifier(row['id'])
        if code in ids:raise ValueError('Duplicate Lampac code')
        ids.add(code);expiration(row['expires'])
    return rows


def candidate(config,external,action,selected=None,expires=None,code=None):
    c=copy.deepcopy(config);e=copy.deepcopy(external)
    rows=accounts(c,e)
    if action=='create':
        if not isinstance(code,str) or len(code)<24 or any(ch not in '0123456789abcdef' for ch in code):raise ValueError('A cryptographically generated code is required')
        if any(identifier(r['id'])==identifier(code) for r in rows):raise ValueError('Code collision')
        new={'id':code,'expires':expiration(expires).isoformat()}
        if e and not c.get('accsdb',{}).get('users'):e.append(new)
        else:c.setdefault('accsdb',{}).setdefault('users',[]).append(new)
        selected=identifier(code)
    else:
        row=next((r for r in rows if identifier(r['id'])==selected),None)
        if row is None:raise ValueError('Unknown Lampac code')
        if action=='delete':
            if row in e:e.remove(row)
            else:c['accsdb']['users'].remove(row)
        elif action=='expires':row['expires']=expiration(expires).isoformat()
        else:raise ValueError('Unsupported Lampac account action')
    if c.get('accsdb',{}).get('enable') and not any(not r.get('ban',False) and expiration(r['expires'])>datetime.now(timezone.utc) for r in accounts(c,e)):
        raise ValueError('Cannot remove or expire the last working code of a closed Lampac')
    # Lampac merges both sources at runtime. Mutate the row in its own source;
    # ambiguous duplicate IDs are refused, never silently copied or shadowed.
    accounts(c,e)
    return c,e,selected


def load():
    c=json.loads(transaction.CONFIG.read_text())
    e=json.loads(transaction.USERS.read_text()) if transaction.USERS.exists() else []
    accounts(c,e);return c,e


def status():
    c,e=load();now=datetime.now(timezone.utc)
    return {'closed':bool(c.get('accsdb',{}).get('enable')),'lampac_accounts':[
        {'id':identifier(row['id']),'label':'Код '+str(index+1),'expires':row['expires'],'active':not row.get('ban',False) and expiration(row['expires'])>now}
        for index,row in enumerate(accounts(c,e))]}


def probe(code,expected):
    opener=transaction.opener()
    query=urllib.parse.urlencode({'account_email':str(code)})
    with opener.open('http://127.0.0.1:9118/reqinfo?'+query,timeout=5) as response:
        raw=response.read(1024*1024+1)
        if len(raw)>1024*1024:raise RuntimeError('Lampac response too large')
        payload=json.loads(raw)
    actual=str(payload.get('user_uid'))==str(code) and bool(payload.get('user'))
    if actual!=expected:raise RuntimeError('Lampac did not confirm the requested code state')
    return payload


def change(action,selected=None,expires=None):
    before=transaction.snapshot();c,e=load();old=accounts(c,e)
    previous=next((r['id'] for r in old if identifier(r['id'])==selected),None)
    new_code=secrets.token_hex(16) if action=='create' else None
    updated,users,selected=candidate(c,e,action,selected,expires,new_code)
    def encoded(value):return (json.dumps(value,ensure_ascii=False,indent=2)+'\n').encode()
    changes={}
    if updated!=c:changes[transaction.CONFIG]=encoded(updated)
    if users!=e:changes[transaction.USERS]=encoded(users)
    if not changes:return {'changed':False,'id':selected}
    def verify():
        # reqinfo identifies a registered account even after expiration. It is
        # used for membership only; runtime expiry enforcement belongs to Lampac.
        loaded=probe(new_code if action=='create' else previous,action!='delete')
        if action in ('create','expires') and not expiration_matches(loaded['user']['expires'],expires):
            raise RuntimeError('Lampac did not load the requested expiration date')
        if updated.get('accsdb',{}).get('enable'):
            probe('dkbox-invalid-'+secrets.token_hex(16),False)
    result=transaction.apply(changes,before,verify)
    return {**result,'id':selected,'action':action}
