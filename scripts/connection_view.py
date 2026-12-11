"""User-facing native connections, separate from the raw Xray topology."""
import datetime
import os
import socket
import subprocess
from assignment_menu import metadata


def display_catalog(path):
    import subscription
    from connection_policy import load_catalog
    # Primary publishes a multi-profile catalog. Secondary subscriptions still
    # use a legacy handler; their six local transport files remain manageable.
    loader=getattr(subscription,'load_catalog',None)
    return loader(path) if callable(loader) else load_catalog(path)


def inventory(config,catalog,node,users):
    from connection_codec import profile_title
    rows=[]
    for key,profile in catalog.items():
        if profile.get('address')!=node['address']:continue
        matches=[i for i in config.get('inbounds',[]) if i.get('protocol')=='vless' and profile.get('uuid') and any(c.get('id')==profile['uuid'] for c in i.get('settings',{}).get('clients',[]))]
        match=matches[0] if len(matches)==1 else None
        if match and (type(match.get('port')) is not int or not 1<=match['port']<=65535):match=None
        assigned=[{'id':u['id'],'name':u['name'],'enabled':u['enabled']} for u in users if key in u['assignments']]
        info=metadata(profile)
        rows.append({'id':key,'title':profile_title(profile),'menu':info,
            'kind':'cascade' if profile.get('cascade') or profile.get('managed_route',{}).get('kind')=='cascade' else 'direct',
            'address':profile['address'],'port':profile.get('port',443),
            'security':'REALITY' if profile.get('transport','raw') in ('raw','xhttp-reality') else 'TLS',
            'configured':match is not None,'assigned_users':assigned,
            'listener':{'tag':match['tag'],'address':match.get('listen','0.0.0.0'),'port':match['port']} if match else None})
    return rows


def check(row):
    checks=[{'label':'Учётная запись найдена в конфигурации','ok':row['configured']}]
    commands=[('Служба Xray запущена',['systemctl','is-active','--quiet','dkbox-xray']),
        ('Конфигурация принята ядром',['/usr/local/lib/dkbox-xray/xray','run','-test','-c','/etc/dkbox-xray/server.json'])]
    for label,args in commands:
        try:
            success=subprocess.run(args,capture_output=True,timeout=25,
                env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current')).returncode==0
        except (OSError,subprocess.TimeoutExpired):success=False
        checks.append({'label':label,'ok':success})
    listener=row['listener'];success=False
    if listener:
        address={'0.0.0.0':'127.0.0.1','::':'::1'}.get(listener['address'],listener['address'])
        try:
            with socket.create_connection((address,listener['port']),timeout=3):success=True
        except OSError:pass
    checks.append({'label':'Локальный порт подключения отвечает','ok':success})
    return {'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'checks':checks,
        'ok':all(c['ok'] for c in checks),'title':row['title'],
        'scope':'local configuration and listener only; external VPN traffic and cascade exit not tested'}
