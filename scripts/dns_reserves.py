"""Upgrade an existing OxiDNS policy without changing listeners or credentials."""
import copy

def upgrade(document):
    result=copy.deepcopy(document)
    plugins=result['plugins']
    if any(p['tag']=='transport_reserve' for p in plugins):return result
    main=next(p for p in plugins if p['tag']=='main')
    doh=copy.deepcopy(main);doh['tag']='doh_path'
    doh['args']=[r for r in doh['args'] if r.get('exec') not in ('$cache','accept')]
    doh['args'] += [{'matches':'rcode SERVFAIL,REFUSED','exec':'drop_resp'},{'exec':'accept'}]
    extra=[doh]
    for tag,protocol in [('dot_reserve','tls'),('plain_reserve','udp')]:
        endpoints=[('cloudflare','one.one.one.one','1.1.1.1'),('google','dns.google','8.8.8.8'),('quad9','dns10.quad9.net','9.9.9.10')]
        upstreams=[]
        for name,host,ip in endpoints:
            upstreams.append({'tag':tag+'_'+name,'addr':protocol+'://'+(host+':853' if protocol=='tls' else ip+':53'),
                              'dial_addr':ip,'timeout':'2s'})
        extra += [{'tag':tag,'type':'forward','args':{'concurrent':3,'response_selection':'balanced','upstreams':upstreams}},
                  {'tag':tag+'_path','type':'sequence','args':[{'exec':'$'+tag},
                   {'matches':'rcode SERVFAIL,REFUSED','exec':'drop_resp'},{'exec':'accept'}]}]
    extra += [
        {'tag':'encrypted_reserve','type':'fallback','args':{'primary':'doh_path','secondary':'dot_reserve_path','threshold':1800,'always_standby':False}},
        {'tag':'transport_reserve','type':'fallback','args':{'primary':'encrypted_reserve','secondary':'plain_reserve_path','threshold':4500,'always_standby':False}},
    ]
    i=plugins.index(main);plugins[i:i]=extra
    main['args']=[{'exec':'$cache'},{'matches':'!has_resp','exec':'$transport_reserve'},{'exec':'accept'}]
    return result
