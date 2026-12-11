"""Pure initial publisher policy; never reuse production node names or keys."""
import copy
import re
import os
import stat
from client_dns_settings import document,validate


def build(node,mode,providers,owner_key=None):
    if mode not in ('keep','public','own'):raise ValueError('Invalid initial client DNS choice')
    default=validate({'mode':'public','providers':list(providers),'nodes':[],'timeout_ms':2000})
    policy={'version':1,'users':{}};keys={}
    if mode!='keep':policy['default']=copy.deepcopy(default)
    if mode=='own':
        if not isinstance(owner_key,str) or not re.fullmatch('[a-f0-9]{64}',owner_key):raise ValueError('Fresh local DoH owner key required')
        policy['users']['owner']=dict(default,mode='own',nodes=[{'id':node['node'],'host':node['address'],'ipv4':node['ipv4']}])
        keys['owner']=owner_key
    return document(policy),keys


def unit_dropin():
    return '[Service]\nSupplementaryGroups=dkbox2-subscription-data\n'


def require_empty_registry(path):
    """Earlier installer stages may acquire the shared users lock, never user data."""
    if path.is_symlink():raise ValueError('Unsafe registry directory')
    if not path.exists():return
    if not path.is_dir() or path.stat().st_uid!=os.geteuid():raise ValueError('Unsafe registry directory')
    for item in path.iterdir():
        st=item.lstat()
        if item.name!='.lock' or not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_size or st.st_mode&0o077:
            raise ValueError('Existing subscription management state; initialization refused')
