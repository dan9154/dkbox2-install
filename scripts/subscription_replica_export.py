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


def build(renderer, catalog, registry, owner, packages, geo_host=None):
    validate(registry)
    records=[(owner['path'], 'owner', renderer.TITLE, list(catalog.values()))]
    for user in registry['users']:
        personal=resolve(registry,user['path'],catalog)
        if personal is not None:
            records.append((user['path'],personal['id'],personal['title'],personal['clients']))
    from app_bypass import read_policy, effective, USERS
    from route_policy import render
    policy=read_policy(USERS)
    entries={}
    for path,user,title,clients in records:
        if path in entries:raise ValueError('Duplicate subscription address')
        key=renderer.dns_key_for(user);override=renderer.client_dns_policy_for(user,key)
        ids=list(catalog) if path==owner['path'] else list(next(u['assignments'] for u in registry['users'] if u['path']==path))
        selected_packages=effective(packages,path,policy)
        variants={}
        page=renderer.import_page(title,path,len(clients)).decode()
        variants['page']={'body':page,'headers':{'Content-Type':'text/html; charset=utf-8',
            'Referrer-Policy':'no-referrer','X-Frame-Options':'DENY',
            'Content-Security-Policy':"default-src 'none'; script-src 'sha256-"+renderer.COPY_SCRIPT_HASH+"'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"}}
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
    try:main(sys.argv[1])
    except Exception:raise SystemExit('Экспорт не выполнен. Данные подписок не выводятся в журнал.') from None
