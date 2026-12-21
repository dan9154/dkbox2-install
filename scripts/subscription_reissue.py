"""Rotate one personal subscription. Reuse the fenced users journal.

The old link stays limited until every peer has replaced its snapshot.
Only digests are exchanged in the device-policy RPC. Never serve a new
link without staging its own policy on every member first.
"""
from contextlib import closing
import copy
import json
from pathlib import Path
import secrets
import sqlite3
import subprocess
import time

import account_sync as sync
import app_bypass as apps
import user_registry as registry
import route_policy


def client_policy(policy,old,new):
    result=copy.deepcopy(policy)
    if new in result:raise ValueError('New link already has personal applications')
    if old in result:result[new]=result.pop(old)
    for row in result.get(route_policy.KEY,{}).get('rows',[]):
        if row['owner']==new:raise ValueError('New link already has personal rules')
        if row['owner']==old:row['owner']=new
    return result


def phase_configs(config,q):
    if sync.fingerprint(config)!=q['prior']:
        raise ValueError('Registration policy changed')
    if q['old'] not in config['links']:
        if q['new'] in config['links']:raise ValueError('New link already claimed')
        return dict.fromkeys(('prior','stage','final'),config)
    stage,final=registry.reissue_digests(config,q['old'],q['new'],q['subject'])
    for item in (stage,final):
        rule=item['links'][q['new']]
        if rule.setdefault('meter',q['meter'])!=q['meter']:
            raise ValueError('Different meter')
    return {'prior':config,'stage':stage,'final':final}


def prepare(before,after,config,policy,members):
    if not isinstance(config,dict) or not config.get('voters'):
        raise ValueError('Cluster policy required')
    if (not before['enabled'] or not before['assignments'] or before['id']=='owner'
            or dict(before,path=after['path'],assignments=after['assignments'])!=after
            or before['assignments'].keys()!=after['assignments'].keys()
            or set(before['assignments'].values()) & set(after['assignments'].values())
            or config['registrar']!='@cluster' or sorted(config['voters'])!=sorted(members)):
        raise ValueError('Expected one complete reissue')
    q=dict(old=apps.key(before['path']),new=apps.key(after['path']),meter=apps.key(before['id']),
           subject=secrets.token_hex(32),prior=sync.fingerprint(config))
    configs=phase_configs(config,q)
    q.update(stage=sync.fingerprint(configs['stage']),final=sync.fingerprint(configs['final']))
    return dict(request=q,members=sorted(members),prior=policy,final=client_policy(policy,q['old'],q['new']),
                previous=before['path'],replacement=after['path'])


def peer(c,ident,q,phase):
    import fcntl
    from device_limits import replace
    from cluster_users import token
    folder=sync.POLICY.parent
    saved=folder/('rekey-'+token(ident)+'.json')
    if (phase not in ('check','stage','prior','final') or
        set(q)!={'old','new','subject','meter','prior','stage','final'} or
        not all(isinstance(s,str) and sync.HEX.fullmatch(s) for s in q.values())):
        raise ValueError('Bad rotation request')
    with open(folder/'device-policy.lock','a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        config=sync.policy()
        version=sync.fingerprint(config)
        if saved.is_symlink():raise ValueError('Unsafe rotation receipt')
        if saved.exists():
            receipt=json.loads(saved.read_bytes())
            if receipt['request']!=q:raise ValueError('Different rotation')
            initial=receipt['config']
        else:
            if phase=='prior' and version==q['prior']:return phase
            if phase not in ('stage','check') and not q['prior']==q['stage']==q['final']:
                raise ValueError('No rotation receipt')
            initial=config
        states=phase_configs(initial,q)
        if any(sync.fingerprint(s)!=q[name] for name,s in states.items()):
            raise ValueError('Different policy generation')
        with closing(sqlite3.connect(Path(c['database']).as_uri()+'?mode=ro',uri=True)) as db:
            rows={row[0] for row in db.execute('SELECT path_hash FROM subscription_responses WHERE path_hash IN (?,?)',
                                                (q['old'],q['new']))}
        if rows!={q['new'] if phase=='final' else q['old']}:
            raise ValueError('Replica has not acknowledged the expected subscription')
        if phase=='check':
            if version!=q['prior']:raise ValueError('Not the expected policy')
            return phase
        if version==q[phase]:return phase
        if version!=q['prior' if phase=='stage' else 'stage']:
            raise ValueError('Conflicting rotation')
        if phase=='stage':replace(saved,dict(config=initial,request=q))
        replace(sync.POLICY,states[phase])
        if sync.fingerprint(sync.policy())!=q[phase]:raise ValueError('Policy verification failed')
        return phase


def render(rotation,document,*,previous=None):
    import subscription
    import cluster_users
    from subscription_replica_export import build,replica_geo_host
    creds=Path('/etc/dkbox-xray')
    new=rotation['replacement']
    if previous is not None:
        current,=[u for u in document['users'] if u['path']==new]
        if (previous['path']!=rotation['previous'] or
                apps.key(previous['id'])!=rotation['request']['meter'] or
                dict(previous,path=new,assignments=current['assignments'])!=current or
                previous['assignments'].keys()!=current['assignments'].keys()):
            raise ValueError('Different account for usage preview')
    bundle=build(subscription,subscription.load_catalog(creds),document,cluster_users.owner_state(creds),
                 apps.load(subscription.ROOT),replica_geo_host(subscription.NODE),policy=rotation['final'],only=new,
                 usage_before=previous)
    variants=bundle['entries'][new]['variants']
    expected={'page'} | {prefix+fmt for prefix in ('','incy-','happ-','rawline-') for fmt in ('text','base64','json')}
    if set(variants)!=expected or any(not v['body'] for v in variants.values()):
        raise ValueError('Incomplete variants')
    return bundle['entries'][new]


def publish_snapshot(c,ident,plan):
    import cluster_menu as menu
    r=plan['rotation']
    old,new=r['previous'],r['replacement']
    current=menu.local(c,'export')
    state=current['state']
    if (state['epoch']!=plan['epoch'] or state['primary']!=c['node']
            or sorted(state['members'])!=r['members']):
        raise ValueError('Cluster changed')
    bundle=copy.deepcopy(current['bundle'])
    entries=bundle['entries']
    if old in entries and new not in entries:
        del entries[old]
        entries[new]=r['entry']
        menu.local(c,'publish',dict(id=ident,expected=state,bundle=bundle))
    elif old in entries or entries.get(new)!=r['entry']:
        raise ValueError('Published version differs')
    results=dict(menu.sync_snapshot(c))
    if set(results)!=set(r['members'])-{c['node']} or not all(results.values()):
        raise ValueError('New link not confirmed on every replica')


def advance(ident,plan,phase):
    import cluster_users as users
    from cluster_menu import settings
    r=plan['rotation']
    c=settings()
    peers=users.peers_for(c,r['members'])
    if phase=='final':
        current=apps.read_policy(apps.USERS)
        if current not in (r['prior'],r['final']):raise ValueError('Personal rules changed')
        if current!=r['final']:apps.save(apps.USERS,r['final'])
        publish_snapshot(c,ident,plan)
    for p in peers.values():
        # A replica may be refreshing its snapshot or the SSH reply may be
        # lost. Replay only this idempotent policy step, never key generation.
        from cluster_transfer_rpc import Remote
        for attempt in range(3):
            try:
                reply=p.user_rekey_policy(ident,plan['epoch'],r['request'],phase)
                break
            except (ValueError, OSError):
                if not isinstance(p,Remote) or attempt==2:
                    raise
                time.sleep(0.35*(attempt+1))
        if reply!=phase:raise ValueError('Unconfirmed subscription rotation')


def run(user,expected):
    """Admin-only action. Resolve the caller's selection under the registry lock."""
    import fcntl
    import subscription
    import cluster_users as users
    from subscription_identity import data_group
    if not users.enabled() or user.get('role')=='owner':
        raise ValueError('Only personal cluster subscriptions')
    with (users.REGISTRY.parent/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        old=users.read_registry()
        selected,=[u for u in old['users'] if u['id']==user['id'] and u['name']==user['name']]
        if apps.key(selected['path'])!=expected:
            raise ValueError('Selection changed before confirmation')
        catalog=subscription.load_catalog(Path('/etc/dkbox-xray'))
        new=registry.reissue(old,selected['id'],catalog,owner=subscription.NODE['owner'])
        return users.publish(old,new,catalog,data_group())


def menu(ui,user,host):
    import cluster_users as users
    from device_limits import selected
    if not host or user.get('role')=='owner' or not user.get('enabled'):return
    try:
        fingerprint=selected(user)
        if users.pending():
            ui.print('Есть незавершённое изменение. Проверьте восстановление операций пользователей.')
            return
        ui.title('🔐 Заменить ссылку и все VPN-ключи · '+user['name'])
        ui.print('Прежняя ссылка и все копии профилей перестанут принимать новые подключения.')
        ui.print('Открытые соединения могут работать до закрытия.')
        ui.print('Регистрации начнутся заново. Расход, лимиты и правила сохранятся.')
        ui.print('На всех устройствах понадобится новая ссылка. Она появится после замены.')
        if ui.prompt('1 — заменить ключи · Enter или 0 — назад ').strip()!='1':return
        result=run(user,fingerprint)
        if result['state']!='committed':raise ValueError('Unconfirmed change')
    except (ValueError,OSError,KeyError,TypeError,sqlite3.Error,RuntimeError,subprocess.SubprocessError):
        if users.pending():
            ui.print('Изменение не завершено. Продолжите восстановление пользователей в управлении схемой. Не повторяйте замену.')
        else:
            ui.print('Замена не подтверждена. Проверьте доступность всех нод, локальный HandlerService и учёт входов.')
        return
    ui.print('Ссылка и ключи заменены. Скопируйте новую ссылку.')
    ui.show_shared_subscription(user['id'],host)
