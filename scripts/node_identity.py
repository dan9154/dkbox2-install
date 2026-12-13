"""Display identity is independent from routing policy and service IDs."""
import ipaddress
import json
import os
from pathlib import Path
import re
import urllib.request

REGISTERED=Path('/etc/dkbox2/peers/registered')
LEGACY={'ru':'RU','fi':'FI','de':'DE','nl':'NL','pl':'PL'}

def valid(value):return isinstance(value,str) and bool(re.fullmatch('[A-Z]{2}',value)) and value!='ZZ'

def flag(code, emoji=True):
    if not valid(code):return '🌐' if emoji else '[??]'
    return ''.join(chr(127397+ord(c)) for c in code) if emoji else '['+code+']'

def country(node, mapping=None):
    if mapping and node in mapping:return mapping[node] if valid(mapping[node]) else ''
    try:
        data=json.loads(Path(os.environ.get('DKBOX_NODE_CONFIG','/opt/dkbox2/config/node.json')).read_text())
        if data.get('node')==node and 'country_code' in data:return data['country_code'] if valid(data['country_code']) else ''
        if valid(data.get('node_countries',{}).get(node)):return data['node_countries'][node]
    except (OSError,ValueError,TypeError):pass
    if re.fullmatch('[a-z][a-z0-9-]{0,20}',node):
        try:
            data=json.loads((REGISTERED/node/'identity.json').read_text())
            if data.get('node')==node and 'country_code' in data:return data['country_code'] if valid(data['country_code']) else ''
        except (OSError,ValueError,TypeError):pass
    return LEGACY.get(node.lower(),'')

def label(node,mapping=None):return flag(country(node,mapping),os.environ.get('DKBOX_NO_EMOJI')!='1')+' '+node.upper()

def lookup(address,opener=urllib.request.urlopen):
    ip=ipaddress.ip_address(address)
    if not ip.is_global:return ''
    try:
        with opener('https://api.country.is/'+str(ip),timeout=4) as r:
            raw=r.read(4097)
        if len(raw)>4096:return ''
        value=json.loads(raw)
        if ipaddress.ip_address(value.get('ip',''))!=ip or not valid(value.get('country')):return ''
        return value['country']
    except (OSError,ValueError,TypeError):return ''


def known_countries(node):
    """Snapshot verified display metadata into a newly composed profile."""
    result=dict(node.get('node_countries',{}))
    if node.get('country_code'):result[node['node']]=node['country_code']
    try:
        for path in list(REGISTERED.glob('*/identity.json'))[:1000]:
            value=json.loads(path.read_text());name=value.get('node')
            if name==path.parent.name and re.fullmatch('[a-z][a-z0-9-]{0,20}',name) and (valid(value.get('country_code')) or value.get('country_code')=='ZZ'):
                result[name]=value['country_code']
    except (OSError,ValueError,TypeError):pass
    return result
