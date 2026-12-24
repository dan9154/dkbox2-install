"""Publish existing local direct credentials to the owner's cluster subscription.

No Xray writes, user assignments or credential rotation. A bounded peer read
exports only configured local direct templates; foreign/cascade files are excluded.
"""
import json
from pathlib import Path
import time
import uuid
import connection_policy as policy
import native_transaction as tx

BASE=Path('/var/lib/dkbox2/direct-enrollment')


def export_local():
    import native_connections as native
    from node_config import load_node,explicit_profile_address
    node=load_node(required=True)
    catalog=policy.load_catalog(native.CONFIG)
    config=json.loads((native.CONFIG/'server.json').read_text())
    profiles={s['id']:explicit_profile_address(catalog[s['id']],node)
              for s in policy.sources(config,catalog,node)}
    return {'ok':True,'node':node['node'],'profiles':profiles}


def key(node,profile):
    policy.identifier(node)
    transport=profile.get('transport','raw')
    if transport not in ('raw','xhttp','xhttp-reality','ws','grpc'):raise ValueError('Неизвестный прямой транспорт')
    if transport=='xhttp' and profile.get('encryption','none')!='none':transport='mlkem'
    return 'direct-'+node+'-'+transport+'-client'


def plan(node,export,catalog):
    policy.identifier(node)
    if set(export)!={'ok','node','profiles'} or export['ok'] is not True or export['node']!=node:
        raise ValueError('Нода не подтвердила свои профили')
    if not isinstance(export['profiles'],dict) or not 1<=len(export['profiles'])<=32:
        raise ValueError('Нет прямых подключений или превышен лимит')
    additions={};present=[]
    for profile in export['profiles'].values():
        if not isinstance(profile,dict) or profile.get('cascade') or profile.get('managed_route'):
            raise ValueError('Экспорт содержит непрямое подключение')
        import ipaddress
        ipaddress.IPv4Address(profile['dial_ipv4']);uuid.UUID(profile['uuid'])
        name=key(node,profile)
        matches=[]
        for old_id,old in catalog.items():
            if old.get('address')!=profile['address'] or old.get('uuid')!=profile['uuid']:continue
            materialized={**old,'dial_ipv4':old.get('dial_ipv4',profile['dial_ipv4'])}
            if materialized!=profile:raise ValueError('Существующее подключение изменилось; автоматическая замена запрещена')
            matches.append(old_id)
        if matches:present.extend(matches);continue
        if name in catalog or name in additions:raise ValueError('Конфликт имён прямых подключений')
        additions[name]=profile
    return {'node':node,'additions':additions,'present':sorted(set(present))}


def preview(node):
    import chain_management as chains
    from subscription import load_catalog
    nodes=chains.inventory()['nodes']
    if node not in nodes:raise ValueError('Нода не зарегистрирована')
    return plan(node,chains.entry_call(node,{'action':'direct-profiles'}),load_catalog(Path('/etc/dkbox-xray')))


def sync_local(node, names, catalog, backup, root=Path('/'), run=tx.run):
    """Expose just these peer profiles to the original owner's local adapter."""
    import re
    unit='dkbox2-subscription.service'
    system=root/'etc/systemd/system'
    source=root/'etc/dkbox-xray'
    # Never publish a transferred owner's credentials to another local link.
    if (catalog!=root/'var/lib/dkbox2/users/catalog' or
            not (system/unit).is_file() or
            (catalog.parent/'owner-subscription.json').exists()):
        return False
    policy.identifier(node)
    allowed=re.compile(r'direct-'+re.escape(node)+r'-(?:raw|xhttp|xhttp-reality|mlkem|grpc|ws)-client')
    paths=[]
    for name in sorted(set(names)):
        if not allowed.fullmatch(name):continue
        path=catalog/(name+'.json')
        if not path.exists():continue
        if catalog.is_symlink() or path.is_symlink() or not path.is_file():
            raise ValueError('Unsafe direct profile')
        profile=json.loads(path.read_bytes())
        if profile.get('cascade') or profile.get('managed_route') or key(node,profile)!=name:
            raise ValueError('Unexpected direct profile')
        if (source/path.name).exists():continue
        paths.append(path)
    if not paths:return False
    folder=system/(unit+'.d')
    if folder.is_symlink():raise ValueError('Unsafe subscription drop-in directory')
    folder.mkdir(exist_ok=True,mode=0o755)
    target=folder/('dkbox-direct-'+node+'.conf')
    if target.is_symlink():raise ValueError('Unexpected subscription drop-in')
    before=target.read_bytes() if target.exists() else None
    prefix=b'[Service]\n# DKBOX direct enrollment\n'
    data=prefix+''.join('LoadCredential='+p.name+':/'+p.relative_to(root).as_posix()+'\n' for p in paths).encode()
    if data==before:return False
    if before and (not before.startswith(prefix) or
                   not set(before.splitlines())<=set(data.splitlines())):
        raise ValueError('Existing profile declarations require review')
    if before is not None:tx.atomic(backup/'local-direct.before',before)
    def reload():
        run(['systemctl','daemon-reload'])
        run(['systemctl','restart',unit])
        run(['systemctl','is-active','--quiet',unit])
    tx.atomic(target,data)
    try:
        reload()
    except Exception:
        if target.read_bytes()!=data:raise ValueError('Subscription drop-in changed concurrently')
        if before is None:target.unlink()
        else:tx.atomic(target,before)
        reload()
        raise
    return True


def run(node):
    import fcntl
    from cluster_fence import access
    import cluster_users,cluster_menu
    if not cluster_users.enabled() or not cluster_menu.CONFIG.exists():raise ValueError('Сначала настройте общую подписку и реплики')
    BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (BASE/'.lock').open('a') as lock,access(coordinator=True):
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        value=preview(node)
        operation=uuid.uuid4().hex;folder=BASE/operation;folder.mkdir(mode=0o700)
        state={'node':node,'operation':operation,'created':time.time(),'state':'prepared',
               'added':sorted(value['additions']),'present':value['present']}
        def save():tx.atomic(folder/'state.json',json.dumps(state).encode())
        save()
        users=cluster_users.CATALOG.parent;users.mkdir(parents=True,exist_ok=True,mode=0o700)
        written=[]
        try:
            with (users/'.lock').open('a') as user_lock:
                fcntl.flock(user_lock,fcntl.LOCK_EX)
                # Revalidate after taking the same lock as subscription/user export.
                from subscription import load_catalog
                again=plan(node,{'ok':True,'node':node,'profiles':value['additions']},load_catalog(Path('/etc/dkbox-xray'))) if value['additions'] else value
                if again['additions']!=value['additions']:raise ValueError('Каталог изменился; повторите')
                cluster_users.CATALOG.mkdir(parents=True,exist_ok=True,mode=0o700)
                before={p.name:tx.digest(p.read_bytes()) for p in cluster_users.CATALOG.glob('*.json')}
                tx.atomic(folder/'before-catalog.json',json.dumps(before).encode())
                tx.atomic(folder/'profiles.json',json.dumps(value['additions']).encode())
                for name,profile in value['additions'].items():
                    target=cluster_users.CATALOG/(name+'.json')
                    if target.exists():raise ValueError('Профиль появился одновременно; повторите')
                    tx.atomic(target,json.dumps(profile,ensure_ascii=False).encode());written.append(target)
            state['state']='catalog_ready';save()
        except BaseException:
            for path in written:path.unlink()
            state['state']='rolled_back';save();raise
        # A published revision is never undone locally after a lost reply. The
        # menu can repeat this idempotent operation and synchronize all replicas.
        try:
            state['local_refreshed']=sync_local(node,state['added']+state['present'],cluster_users.CATALOG,folder)
            c=cluster_menu.settings();cluster_menu.publish(c);results=cluster_menu.sync(c)
            if not all(ok for _,ok in results):raise ValueError('Не все реплики подтвердили подписку; повторите синхронизацию')
        except BaseException:
            state['state']='needs_sync';save();raise
        state['state']='committed';save()
        for pending in BASE.glob('*/state.json'):
            old=json.loads(pending.read_text())
            if old.get('node')==node and old.get('state') in ('catalog_ready','needs_sync'):
                old.update(state='committed',completed_by=operation);tx.atomic(pending,json.dumps(old).encode())
        return {'state':'committed','node':node,'added':len(value['additions']),'existing':len(value['present']),
                'replicas':len(results),'operation':operation,'xray_restarted':False}


def menu(ui,node=None):
    manual=node is None
    if manual:
        import chain_management as chains
        node=ui.select_items('Прямые подключения какой ноды добавить в подписку владельца?',
                             [{'id':n,'label':ui.console.node_label(n)} for n in chains.inventory()['nodes']])
        if node is None:return
    value=preview(node)
    ui.print('Прямые подключения: новых '+str(len(value['additions']))+', уже опубликовано '+str(len(value['present'])))
    ui.print('Только общая подписка владельца. Действующие доступы и назначения пользователей сохраняются; перезапуска VPN нет.')
    if manual and not ui.confirm_operation('Опубликовать подключения '+node.upper()+' для владельца'):return
    ui.print('При добавлении прямых профилей обновится локальная служба подписок. Действующие VPN-сеансы сохранятся.')
    result=run(node)
    ui.print('Подписка опубликована. Добавлено: '+str(result['added'])+'. Реплики подтвердили: '+str(result['replicas']))
