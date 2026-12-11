"""Stage RU source selection and ads matching using the existing geo file."""
import copy

RULES='/var/lib/dkbox2-dns/rules'

def candidate(document):
    result=copy.deepcopy(document)
    plugins=result['plugins']
    main=next(p for p in plugins if p['tag']=='main')
    if any(p['tag']=='geo_allow' for p in plugins):
        main['args']=[r for r in main['args'] if r.get('matches')!='qname $geo_allow']
        main['args'][0]['matches']=['qname $geo_ads','!qname $geo_allow']
        return result
    if any(p['tag']=='geo_ru' for p in plugins):
        plugins.insert(0,{'tag':'geo_allow','type':'domain_set','args':{'files':[RULES+'/allowlist.txt']}})
        main['args'][0]['matches']=['qname $geo_ads','!qname $geo_allow']
        return result
    plugins[:0]=[
        {'tag':'geo_ru','type':'domain_set','args':{'files':[RULES+'/category-ru.txt']}},
        {'tag':'geo_ads','type':'domain_set','args':{'files':[RULES+'/category-ads-all.txt']}},
        {'tag':'geo_allow','type':'domain_set','args':{'files':[RULES+'/allowlist.txt']}},
        {'tag':'ru_source','type':'forward','args':{'upstreams':[{'tag':'ru_yandex','addr':'https://77.88.8.8/dns-query','dial_addr':'77.88.8.8','timeout':'3s'}]}},
        {'tag':'ru_source_path','type':'sequence','args':[{'exec':'$ru_source'},{'matches':'rcode SERVFAIL,REFUSED','exec':'drop_resp'},{'matches':'!has_resp','exec':'$transport_reserve'},{'exec':'accept'}]},
    ]
    main['args']=[{'matches':['qname $geo_ads','!qname $geo_allow'],'exec':'reject NXDOMAIN'},
                  {'exec':'$cache'},
                  {'matches':'!has_resp','exec':'$geo_dispatch'},
                  {'exec':'accept'}]
    plugins.insert(5,{'tag':'geo_dispatch','type':'sequence','args':[
        {'matches':'qname $geo_ru','exec':'$ru_source_path'},
        {'matches':'!has_resp','exec':'$transport_reserve'},
        {'exec':'accept'}]})
    return result
