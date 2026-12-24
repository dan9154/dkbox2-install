"""Public node parameters, validated before use in configs or commands."""
import ipaddress
import json
import os
from pathlib import Path
import re

def load_node(required=False):
    path=Path(os.environ.get('DKBOX_NODE_CONFIG','/opt/dkbox2/config/node.json'))
    if not path.exists():
        # No deployment identity may be inferred from this source repository.
        # Keep the argument for existing callers, but always fail closed.
        raise ValueError('Missing node.json; run setup with your own node configuration')
    else:
        node=json.loads(path.read_text())
    return validate_node(node)


def validate_node(node):
    if not isinstance(node,dict) or not all(k in node for k in ('node','ipv4','site','address','owner','own_zones','xray_version')):
        raise ValueError('Missing public node fields')
    if not isinstance(node['own_zones'],list) or not 1<=len(node['own_zones'])<=16:
        raise ValueError('One or more own domain zones required')
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}',node['node']):
        raise ValueError('Invalid node name')
    ipaddress.IPv4Address(node['ipv4'])
    if node.get('routing_region','ru' if node['node']=='ru' else 'foreign') not in ('ru','foreign'):
        raise ValueError('routing_region must be ru or foreign')
    if node.get('cascade_pairs','base') not in ('base','same','mixed','all','pick'):
        raise ValueError('Invalid cascade transport policy')
    if node.get('cascade_ip','available') not in ('available','v4','v6','auto'):
        raise ValueError('Invalid cascade IP policy')
    if node.get('warp_pairs','pick') not in ('pick','base','all'):
        raise ValueError('Invalid WARP transport policy')
    if node.get('server_routing','standard') not in ('standard','ondemand'):
        raise ValueError('Invalid server routing mode')
    if 'country_code' in node:
        from node_identity import valid
        if node['country_code']!='ZZ' and not valid(node['country_code']):raise ValueError('Invalid country_code')
    dns_host = node.get('dns_host')
    if dns_host is not None and (not isinstance(dns_host, str) or not dns_host or dns_host in (node['site'], node['address'])):
        raise ValueError('Dedicated DNS hostname required')
    for name in [node['site'],node['address'],*([dns_host] if dns_host else []),*node['own_zones']]:
        if not isinstance(name,str) or len(name)>253 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',name) or any(not part or len(part)>63 or part.startswith('-') or part.endswith('-') for part in name.split('.')):
            raise ValueError('Invalid hostname')
    for name in [node['site'],node['address'],*([dns_host] if dns_host else [])]:
        if not any(name==z or name.endswith('.'+z) for z in node['own_zones']):
            raise ValueError('Host outside own zones')
    telegram = [node.get('telegram_site'), node.get('telegram_address')]
    subscription_host=node.get('subscription_address')
    if node.get('cover_website') is not None:
        from cover_website import validate
        validate(node['cover_website'])
        if node['site']==node['address']:raise ValueError('Separate website and Lampac need different hostnames')
    if node.get('subscription_website') is not None:
        from cover_website import validate
        validate(node['subscription_website'])
        if not subscription_host:raise ValueError('Ordinary subscription site requires a dedicated hostname')
    if subscription_host is not None:
        from mtproto_model import hostname
        hostname(subscription_host)
        if subscription_host in (node['address'],node['site'],dns_host,node.get('torrserver_site'),*telegram) or not any(subscription_host==z or subscription_host.endswith('.'+z) for z in node['own_zones']):
            raise ValueError('Dedicated subscription hostname inside an own zone required')
    if dns_host and dns_host in (node.get('torrserver_site'), *telegram):
        raise ValueError('Dedicated DNS hostname conflicts with another service')
    if node.get('torrserver_site') is not None:
        from mtproto_model import hostname
        from torrserver_native import identifier
        name=node['torrserver_site'];hostname(name);identifier(node['owner'])
        if name in (node['site'],node['address'],*telegram) or not any(name==z or name.endswith('.'+z) for z in node['own_zones']):
            raise ValueError('Dedicated TorrServer hostname inside an own zone required')
    if any(v is not None for v in telegram):
        from mtproto_model import hostname, user_id
        if any(v is None for v in telegram):raise ValueError('Both Telegram site and dial names are required')
        for name in telegram:
            hostname(name)
            if name in (node['site'],node['address']) or not any(name==z or name.endswith('.'+z) for z in node['own_zones']):
                raise ValueError('Dedicated Telegram name inside an own zone required')
        user_id(node['owner'])
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',node['xray_version']):
        raise ValueError('Invalid version')
    if not isinstance(node['owner'],str) or any(ord(c)<32 for c in node['owner']):
        raise ValueError('Invalid owner')
    return node


def explicit_profile_address(profile, node):
    """Materialize the source node's implicit dial address before migration."""
    if profile.get('dial_ipv4') or not profile.get('address'):return profile
    if profile['address'] != node.get('address'):
        raise ValueError('Remote profile requires explicit dial_ipv4')
    import ipaddress
    return {**profile, 'dial_ipv4': str(ipaddress.IPv4Address(node['ipv4']))}
