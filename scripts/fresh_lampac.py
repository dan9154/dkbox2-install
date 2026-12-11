"""Pure fresh-install policy; existing accounts can never be replaced here."""
import copy

MODULES={'metadata','online','adult','torrserver','catalog','dlna','jacred','sync','timecode','tracks','transcoding','weblog'}


def validate_selection(access,modules):
    if access not in ('open','closed') or set(modules)-MODULES:raise ValueError('Unknown access mode or module')
    if access=='open' and set(modules)-{'metadata'}:raise ValueError('Public cover must remain minimal')


def candidate(original,access,modules,code,password):
    validate_selection(access,modules)
    if original.get('accsdb',{}).get('users') or original.get('accsdb',{}).get('enable'):
        raise ValueError('Existing Lampac accounts/access cannot be replaced by a fresh installer')
    c=copy.deepcopy(original)
    c.setdefault('accsdb',{})['enable']=access=='closed'
    if access=='closed':
        if not code or len(code)<16:raise ValueError('Fresh owner code required')
        c['accsdb']['users']=[{'id':code,'expires':'2099-12-31T23:59:59+00:00'}]
    if 'torrserver' in modules:
        if not password or len(password)<24:raise ValueError('Fresh TorrServer password required')
        c.setdefault('TorrServer',{}).update(tsport=9085,checkfile=True,defaultPasswd=password)
    return c
