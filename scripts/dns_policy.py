"""Per-user DoH policy. Key file is private runtime state, never source control."""
import ipaddress, json, os, re
from pathlib import Path
# Kept only for old private migration-script imports. No built-in deployment.
NODES={}
HOSTS_FILE=Path(os.environ.get('DKBOX_DNS_HOSTS','/etc/dkbox2/dns-hosts.json'))
FLEET_FILE=Path('/etc/dkbox2/dns-fleet.json')


def ordered(inventory):
    default=[n for n in ('de','nl','fi','ru') if n in inventory]
    default+=sorted(set(inventory)-set(default))
    if not FLEET_FILE.exists():return default
    stored=json.loads(FLEET_FILE.read_text()).get('order',[])
    if not isinstance(stored,list) or len(set(stored))!=len(stored):raise ValueError('Invalid DNS order')
    return [n for n in stored if n in inventory]+[n for n in default if n not in stored]


def subscription_order(inventory):
    order=ordered(inventory)
    if os.environ.get('CREDENTIALS_DIRECTORY'):return order
    from coordinator_dns import DIRECTORY
    path=DIRECTORY/'preference.json'
    if not path.is_file():return order
    preferred=json.loads(path.read_text())['order']
    if not isinstance(preferred,list) or len(set(preferred))!=len(preferred):
        raise ValueError('Invalid coordinator priority')
    return [n for n in preferred if n in inventory]+[n for n in order if n not in preferred]


def authorize_fleet_key(key,confirmed_nodes):
    """New personal keys join auto-DNS only after all published nodes confirm."""
    if not FLEET_FILE.exists():return
    import native_transaction as tx
    from dns_enrollment_policy import key as validate_key
    validate_key(key)
    if not set(nodes())<=set(confirmed_nodes):return
    state=json.loads(FLEET_FILE.read_text());fingerprint=tx.digest(key.encode())
    if fingerprint not in state['keys']:
        state['keys'].append(fingerprint);tx.atomic(FLEET_FILE,json.dumps(state).encode(),FLEET_FILE.stat())


def forget_fleet_key(key):
    if not FLEET_FILE.exists():return
    import native_transaction as tx
    state=json.loads(FLEET_FILE.read_text());fingerprint=tx.digest(key.encode())
    if fingerprint in state.get('keys',[]):
        state['keys'].remove(fingerprint);tx.atomic(FLEET_FILE,json.dumps(state).encode(),FLEET_FILE.stat())


def nodes():
    if not HOSTS_FILE.exists():
        return {}
    value=json.loads(HOSTS_FILE.read_text())
    # An explicitly empty inventory is authoritative after the last DNS node
    # is retired. Never resurrect legacy nodes because the mapping is empty.
    if not isinstance(value,dict) or len(value)>64:raise ValueError('Invalid DNS host inventory')
    for name,item in value.items():
        if not re.fullmatch('[a-z][a-z0-9-]{0,20}',name):raise ValueError('Invalid DNS node ID')
        if not isinstance(item,dict) or set(item)!={'host','ipv4'} or not isinstance(item['host'],str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]*',item['host']):raise ValueError('Invalid DNS host inventory')
        ipaddress.IPv4Address(item['ipv4'])
    if len({item['host'] for item in value.values()})!=len(value):raise ValueError('Duplicate DNS host')
    return value

def key_for(user):
    p=Path(os.environ.get('DKBOX_DNS_KEYS','/var/lib/dkbox2/users/dns-keys.json'))
    if 'DKBOX_DNS_KEYS' not in os.environ:
        from coordinator_dns import path
        p=path(p)
    if not p.exists():return None
    key=json.loads(p.read_text()).get(user)
    if key is not None and not re.fullmatch('[0-9a-f]{64}',key):raise ValueError('Invalid DNS key')
    return key

def apply(config,key):
    if not key:return config
    assert re.fullmatch('[0-9a-f]{64}',key)
    inventory=nodes()
    config['dns']['hosts'].update({item['host']:item['ipv4'] for item in inventory.values()})
    # Domestic/Direct policy is kept independent of remote resolution.
    domestic=config['dns']['servers'][0]
    own_domestic=[]
    if 'ru' in inventory:
        own_domestic=[dict(domestic,address='https://'+inventory['ru']['host']+'/resolve/'+key,timeoutMs=2000)]
        config['routing']['rules'].insert(0,{'type':'field','inboundTag':['client-dns'],
            'domain':['full:'+inventory['ru']['host']],'outboundTag':'direct'})
    order=subscription_order(inventory)
    config['dns']['servers']=own_domestic+[domestic]+[
        {'address':'https://'+inventory[n]['host']+'/resolve/'+key,'timeoutMs':2000}
        for n in order]+[
        {'address':'https://1.1.1.1/dns-query','timeoutMs':2000},
        {'address':'https://8.8.8.8/dns-query','timeoutMs':2000}]
    return config
