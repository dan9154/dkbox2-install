"""Render a private, immutable subscription bundle; never copy server keys."""
import base64
import json
import os
import re
from pathlib import Path
from user_registry import resolve, validate


def replica_geo_host(node, front=Path('/etc/nginx/conf.d/29-dkbox2-subscription.conf')):
    """Use only the dedicated local replica site, never a request Host."""
    if not front.exists():
        return None
    site=front.read_text()
    hosts=set(re.findall(r'(?m)^\s*server_name\s+([^;]+);',site))
    if len(hosts)!=1:
        raise ValueError('Ambiguous subscription site')
    host=hosts.pop()
    if not re.fullmatch(r'[a-z0-9.-]+',host) or '..' in host or not any(
            host==z or host.endswith('.'+z) for z in node['own_zones']):
        raise ValueError('Invalid replica domain')
    if not all('location = /geo/'+name+'.dat {' in site for name in ('geoip','geosite')):
        return None
    return host


def registration_snapshot(db, path, policy):
    """Render only registrations belonging to this link. Never expose HWIDs."""
    import hashlib
    from datetime import datetime, timezone
    key=hashlib.sha256(path.encode()).hexdigest()
    rule=policy['links'].get(key)
    if not rule or rule['mode']=='observe':
        return '<p class="slots-note">Количество устройств не ограничено.</p>'
    # A timed count would become stale in a static bundle. Keep the
    # marker for the adapter to resolve on page load.
    if rule['mode'] not in ('strict','transition','mixed'):
        return ''
    limit=rule['limit']
    if type(limit) is not int or not 1<=limit<=128:
        return ''
    rows=db.execute("""SELECT agent, enrolled FROM enrolled_devices
                       WHERE subject=? ORDER BY enrolled DESC, device LIMIT 129""",
                    (rule['subject'],)).fetchall()
    if len(rows)>128:
        return ''
    apps={'incy':'Incy','happ':'Happ','rawline':'Rawline','v2rayng':'v2rayNG','nextgateway':'Роутер'}
    counters=''.join(f'<div><dt>{label}</dt><dd>{value}</dd></div>' for label,value in (
        ('Всего мест',limit),('Занято',len(rows)),('Свободно',max(0,limit-len(rows)))))
    history=''
    if rows:
        recent=''.join('<p>'+apps.get(agent,'Другое приложение')+' · '+
                       datetime.fromtimestamp(stamp,timezone.utc).strftime('%d.%m.%Y')+'</p>'
                       for agent,stamp in rows[:3])
        history='<details><summary>Последние регистрации · UTC</summary>'+recent+'</details>'
    return ('<section class="slots"><h2>Устройства</h2><dl>'+counters+'</dl>'
            +history+'</section>')


def active_lease_ids(db,rule,now):
    uid=rule['subject']
    ledger=json.loads(db.execute('SELECT ledger FROM device_ballots WHERE subject=?',(uid,)).fetchone()[0])
    slots=ledger['Slots']
    seen=ledger.get('Seen',[])
    if (type(ledger.get('Serial')) is not int or ledger['Serial']<=0
            or type(rule['idle_days']) is not int or not 1<=rule['idle_days']<=365
            or len(slots)!=len(seen) or any(type(t) is not int or t<s['At'] or t>now+5
                                          for s,t in zip(slots,seen))):
        raise ValueError('Invalid registration lease')
    return {s['ID'] for s,t in zip(slots,seen) if t>now-rule['idle_days']*86400}


def confirmed_cluster_snapshot(db, policy, node):
    """Only materialize registrations confirmed in this coordinator's term.

    A vote without the matching committed cache may represent an interrupted
    write. A cache without this term's vote may predate a role transition.
    Neither is suitable for reporting available places.
    """
    from account_sync import authority
    if db.execute('SELECT frozen FROM cluster_state WHERE id=1').fetchone() != (0,):
        return False
    if hasattr(db, 'blobopen'):
        with db.blobopen('cluster_state','snapshot',1,readonly=True) as blob:
            raw=blob.read(4096)
    else:
        raw=db.execute('SELECT substr(snapshot,1,4096) FROM cluster_state WHERE id=1').fetchone()[0]
    if not raw.startswith(b'{"state":'):
        return False
    state=json.JSONDecoder().raw_decode(raw[9:].decode('utf8','ignore').lstrip())[0]
    if authority(policy,state)!=node:
        return False
    for link,rule in policy['links'].items():
        if rule['mode']=='observe':
            continue
        if not db.execute('SELECT 1 FROM subscription_responses WHERE path_hash=?',(link,)).fetchone():
            return False
        uid=rule['subject']
        row=db.execute('SELECT ledger FROM device_ballots WHERE subject=?',(uid,)).fetchone()
        if not row:
            return False
        ledger=json.loads(row[0])
        slots=ledger['Slots']
        base=policy['baseline'][uid]
        if rule['mode']=='lease':
            import time
            if base:return False
            active_lease_ids(db,rule,int(time.time()))
        if (ledger['Epoch']!=state['epoch'] or slots[:len(base)]!=base
                or len(slots)>rule['limit']):
            return False
        committed={d for d, in db.execute('SELECT device FROM enrolled_devices WHERE subject=?',(uid,))}
        if len(committed)!=len(slots) or committed!={d['ID'] for d in slots}:
            return False
    return True


def device_pages(paths, config=Path('/etc/dkbox2/device-group.json'), get_settings=None):
    """Only the registrar has a complete ledger. Failure must not stop imports."""
    import sqlite3
    from contextlib import closing
    try:
        if not config.is_file():
            return {}
        if get_settings is None:
            from cluster_menu import settings as get_settings
        policy=json.loads(config.read_bytes())
        cfg=get_settings()
        # A newly elected coordinator may be missing an accepted ballot in
        # its positive cache. Let the live adapter resolve the page marker.
        if policy['registrar'] not in ('@cluster',cfg['node']):
            return {}
        uri=Path(cfg['database']).resolve().as_uri()+'?mode=ro'
        with closing(sqlite3.connect(uri,uri=True,timeout=0.1)) as db:
            db.execute('BEGIN')
            if policy['registrar']=='@cluster' and not confirmed_cluster_snapshot(db,policy,cfg['node']):
                return {}
            return {path:registration_snapshot(db,path,policy) for path in paths}
    except (OSError,ValueError,TypeError,KeyError,OverflowError,sqlite3.Error):
        return {}


def build(renderer, catalog, registry, owner, packages, geo_host=None, *, policy=None, only=None, usage_before=None):
    validate(registry)
    records=[(owner['path'], 'owner', renderer.TITLE, list(catalog.values()))]
    for user in registry['users']:
        personal=resolve(registry,user['path'],catalog)
        if personal is not None:
            records.append((user['path'],personal['id'],personal['title'],personal['clients']))
    from app_bypass import read_policy, effective, USERS
    from route_policy import render
    if policy is None:policy=read_policy(USERS)
    if only is not None:
        records=[item for item in records if item[0]==only]
        if len(records)!=1 or records[0][1]=='owner':raise ValueError('Missing personal subscription')
    entries={}
    # The replacement is not registered yet. Resolve its places on page load.
    slots={} if only is not None else device_pages(row[0] for row in records)
    for path,user,title,clients in records:
        if path in entries:raise ValueError('Duplicate subscription address')
        key=renderer.dns_key_for(user);override=renderer.client_dns_policy_for(user,key)
        ids=list(catalog) if path==owner['path'] else list(next(u['assignments'] for u in registry['users'] if u['path']==path))
        selected_packages=effective(packages,path,policy)
        variants={}
        page=renderer.import_page(title,path,len(clients)).decode()
        from usage_view import section
        assignments=None if path==owner['path'] else next(u['assignments'] for u in registry['users'] if u['path']==path)
        if usage_before is not None:
            # At prepare time only the old UUIDs can prove ownership of the meter.
            if not only or usage_before['id']!=user or user=='owner':
                raise ValueError('Usage belongs to another subscription')
            assignments=usage_before['assignments']
        usage=section(user,assignments)
        if usage:
            page=page.replace('<!--dkbox-device-overview-->','<!--dkbox-device-overview-->'+usage,1)
        if slots.get(path):
            page=page.replace('<!--dkbox-device-overview-->',slots[path],1)
        variants['page']={'body':page,'headers':{'Content-Type':'text/html; charset=utf-8',
            'Referrer-Policy':'no-referrer','X-Frame-Options':'DENY',
            'Content-Security-Policy':"default-src 'none'; script-src 'sha256-"+renderer.COPY_SCRIPT_HASH+"'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"}}
        if user!='owner' and geo_host:
            import reissue_pin
            if reissue_pin.ready() and reissue_pin.enrolled(user,path):
                from reissue_page import attach
                variants['page']=attach(variants['page'])
        for client in ('','incy','happ','rawline'):
            for fmt in ('text','base64','json'):
                full=fmt=='json'
                managed=(bool(key) or override is not None) and (client=='incy' or full) and fmt!='base64'
                if managed:full=True
                body=json.dumps([render(renderer.client_dns_render(renderer.full_config(c),key if managed else None,override if managed else None),policy,path,pid,renderer.NODE.get('own_zones',())) for pid,c in zip(ids,clients,strict=True)],ensure_ascii=False) if full else '\n'.join(renderer.vless(c) for c in clients)+'\n'
                if fmt=='base64':body=base64.b64encode(body.encode()).decode()
                headers=renderer.headers(selected_packages,full,client=='incy',bool(client),title=title,geo_host=geo_host)
                headers['Content-Type']='application/json; charset=utf-8' if full else 'text/plain; charset=utf-8'
                variants[(client+'-' if client else '')+fmt]={'body':body,'headers':headers}
        entries[path]={'variants':variants}
    return {'version':1,'entries':entries}


def main(destination):
    # Local administrator export only. A forced SSH key cannot invoke this writer.
    if os.geteuid()!=0 or os.environ.get('SSH_ORIGINAL_COMMAND','') not in ('','console'):raise PermissionError('Administrator required')
    import fcntl
    from native_core_update import config_lock, ensure_idle
    users=Path('/var/lib/dkbox2/users')
    with (users/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        with config_lock():
            ensure_idle()
            role=json.loads(Path('/etc/dkbox2/management.json').read_text())
            if role['role']!='primary':raise ValueError('Export on coordinator only')
            import subscription as renderer
            from app_bypass import load
            creds=Path('/etc/dkbox-xray')
            from cluster_users import owner_state
            bundle=build(renderer,renderer.load_catalog(creds),json.loads((users/'registry.json').read_text()),owner_state(creds),load(renderer.ROOT),replica_geo_host(renderer.NODE))
            fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f:json.dump(bundle,f,ensure_ascii=False);f.flush();os.fsync(f.fileno())


if __name__=='__main__':
    import sys
    from native_core_update import RuntimeUpdatePending
    try:main(sys.argv[1])
    except RuntimeUpdatePending:raise SystemExit(75) from None
    except Exception:raise SystemExit('Экспорт не выполнен. Данные подписок не выводятся в журнал.') from None
