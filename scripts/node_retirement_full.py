"""One retirement workflow, retaining archives and administrative SSH keys.

Prepare is read-only for serving configurations. Applying explicitly fences
the target, clears survivors, checks subscriptions, deletes owned cloud DNS,
and removes registration last. Persistent receipts support recovery in menu.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import tarfile
import time
import uuid
import native_transaction as tx
import node_retirement as retirement
import cluster_membership as membership
import node_retirement_batch as batch
import node_retirement_dns as dns

BASE=Path('/var/lib/dkbox2/node-retirement-full')
TOKEN=Path('/etc/dkbox2/secrets/retirement-cloudflare-token')


def folder(operation):
    batch.folder(operation) # shared strict UUID validation
    return BASE/operation
def read(operation):return json.loads((folder(operation)/'state.json').read_text())
def save(state):tx.atomic(folder(state['id'])/'state.json',json.dumps(state).encode())
def history():return [json.loads(p.read_text()) for p in sorted(BASE.glob('*/state.json'))]
def target(node,request):return batch.call(node,request,'node-retirement-target')


def download(node, receipt, directory):
    size=receipt['bytes']
    if type(size) is not int or not 1<=size<=2*1024**3:raise ValueError('Размер архива вне допустимого диапазона')
    destination=directory/'node.tar.gz';temporary=directory/'node.partial'
    digest=hashlib.sha256();offset=0
    with temporary.open('xb') as f:
        temporary.chmod(0o600)
        while offset<size:
            part=target(node,{'operation':'chunk','id':receipt['id'],'offset':offset})
            data=base64.b64decode(part['data'],validate=True)
            if part['offset']!=offset or part['total']!=size or not 0<len(data)<=262144 or offset+len(data)>size:raise ValueError('Нарушена последовательность архива')
            f.write(data);digest.update(data);offset+=len(data)
        f.flush();os.fsync(f.fileno())
    if digest.hexdigest()!=receipt['sha256']:raise ValueError('Контрольная сумма архива не совпала')
    seen=set();expanded=0
    with tarfile.open(temporary,'r:gz') as archive:
        for item in archive:
            from pathlib import PurePosixPath
            name=PurePosixPath(item.name)
            expanded+=item.size
            if expanded>8*1024**3 or len(seen)>200000:raise ValueError('Архив превышает лимит безопасной проверки')
            if name.is_absolute() or '..' in name.parts or item.name in seen or item.isdev() or item.isfifo():raise ValueError('Небезопасный архив')
            seen.add(item.name)
            if item.isfile():
                with archive.extractfile(item) as f:
                    while f.read(1024*1024):pass
        if not {'manifest.json','opt/dkbox2/config/node.json'}<=seen:raise ValueError('Архив не содержит обязательных данных')
        config=json.load(archive.extractfile('opt/dkbox2/config/node.json'))
        if config['node']!=node:raise ValueError('Архив принадлежит другой ноде')
    os.replace(temporary,destination)
    return {'path':str(destination),'sha256':digest.hexdigest(),'bytes':size,'verified':True}


def prepare(node,client,*,manual_dns=False):
    if any(s['state'] not in ('complete','rolled_back','preparation_failed','cancelled') for s in history()):
        raise ValueError('Сначала завершите предыдущий полный вывод')
    # This verifies the primary role and caches a checked target identity.
    retirement.plan(node,retiring=True)
    pair=membership.plan(node)
    if not pair:batch.replica_config(node)
    from orbit_authority import retirement_check
    handoff=retirement_check(node)
    identity=json.loads((retirement.ARCHIVE/'identities'/(node+'.json')).read_text())['identity']
    operation=uuid.uuid4().hex;folder(operation).mkdir(parents=True,mode=0o700)
    state={'id':operation,'node':node,'state':'preparing','orbit_handoff':handoff,'identity':identity,'created':time.time(),'pair':pair};save(state)
    try:
        receipt=target(node,{'operation':'prepare'})
        if receipt['node']!=node:raise ValueError('Идентичность архива не совпала')
        state['target']=receipt;save(state)
        state['archive']=download(node,receipt,folder(operation));save(state)
        if not manual_dns and not receipt['zones']:raise ValueError('Не указан проверяемый список собственных DNS-зон')
        from orbit_manual import membership_note
        state['subscription_dns_note']=membership_note(node,leaving=True)
        state['manual_dns']=manual_dns
        state['dns']=[] if manual_dns else dns.inventory(client,identity,receipt['zones']);save(state)
        state['batch']=batch.prepare(node,service_retirement=True)['id']
        state['state']='prepared';save(state)
    except BaseException:
        state['state']='preparation_failed';save(state);raise
    return state


def rollback(operation,client):
    state=read(operation)
    if state['state']=='rolled_back':return state
    if state['state'] in ('committing','complete'):raise ValueError('Решение о выводе уже принято; используйте завершение, а не частичный откат')
    errors=[]
    try:
        if state.get('dns'):dns.rollback(client,state['dns'],lambda rows:save(state))
    except Exception:errors.append('DNS')
    if state.get('pair'):
        try:membership.rollback(state)
        except Exception:errors.append('состав кластера и лимиты')
    try:
        if state.get('batch') and batch.read(state['batch'])['state']!='prepared':batch.rollback(state['batch'])
    except Exception:errors.append('конфигурации сохраняемых нод')
    # Keep target fenced if a survivor could still carry a half-applied state.
    if not errors:
        try:target(state['node'],{'operation':'restore','id':state['target']['id']})
        except Exception:errors.append('службы уходящей ноды')
    state['state']='needs_recovery' if errors else 'rolled_back';state['recovery']=errors;save(state)
    if errors:raise ValueError('Восстановление не завершено: '+', '.join(errors))
    return state


def apply(operation,client):
    state=read(operation)
    if state['state']!='prepared':raise ValueError('Нужен подготовленный план')
    if state.get('pair'):
        if membership.plan(state['node'])!=state['pair']:raise ValueError('Повторите предпросмотр состава группы')
        import cluster_menu as cluster
        if cluster.sync(cluster.settings())!=[(state['node'],True)]:
            raise ValueError('Уходящая нода не подтвердила подписки')
    else:batch.replica_config(state['node'])
    with Path(state['archive']['path']).open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=state['archive']['sha256']:raise ValueError('Архив на главной ноде повреждён')
    state['state']='applying';save(state)
    try:
        target(state['node'],{'operation':'fence','id':state['target']['id']})
        proof=target(state['node'],{'operation':'verify','id':state['target']['id']})
        if proof.get('stopped') is not True or proof.get('node')!=state['node']:raise ValueError('Сервисные доступы ещё работают')
        if state.get('pair'):
            receipt=target(state['node'],{'operation':'hold','id':state['target']['id'],'pair':True})
            state['held']={k:receipt[k] for k in ('node','id','state','pair')}
            save(state)
            batch.apply(state['batch'],services_stopped=True,pair=state)
            membership.stage(state,state['held'])
        else:
            batch.apply(state['batch'],services_stopped=True)
        batch.verify(state['batch'])
        if state.get('manual_dns'):
            if state['dns']:raise ValueError('План ручного DNS содержит удаление записей')
        else:dns.apply(client,state['dns'],lambda rows:save(state))
        # Refresh after DNS changes. The node's original addresses must no
        # longer be needed by any survivor or client subscription.
        batch.verify(state['batch'])
        report=retirement.plan(state['node'],retiring=True)
        if report['blocked']:raise ValueError('Перед завершением найдены зависимости')
        if state.get('pair'):
            membership.prepare_snapshot(state)
            membership.hold_cleanup(state,batch.read(state['batch']))
        else:
            for node,plan in batch.read(state['batch'])['plans'].items():
                batch.call(node,{'operation':'hold','id':plan['operation']})
            target(state['node'],{'operation':'hold','id':state['target']['id']})
        state['state']='committing';save(state)
    except BaseException:
        rollback(operation,client);raise
    return finish(operation)


def finish(operation):
    state=read(operation)
    if state['state']=='complete':return state
    if state['state']!='committing':raise ValueError('Нет решения о завершении')
    # Never reapply, recreate a user, or repeat a destructive DELETE on resume.
    if not state.get('pair') and batch.read(state['batch'])['state']!='accepted':batch.accept(state['batch'])
    if not state.get('target_accepted'):
        target(state['node'],{'operation':'accept','id':state['target']['id']})
        state['target_accepted']=True;save(state)
    if state.get('pair'):
        membership.commit(state)
        if batch.read(state['batch'])['state']!='accepted':batch.accept(state['batch'])
    if state['node'] in retirement.aliases(retirement.peer.SSH_CONFIG.read_bytes()):
        report=retirement.plan(state['node'],retiring=True)
        if report['blocked']:raise ValueError('Завершение остановлено новыми зависимостями')
        state['detach']=retirement.detach(state['node'],report['fingerprint'],external_review=True,backup_sha256=state['archive']['sha256']);save(state)
    if state.get('orbit_handoff'):
        from orbit_provider import activate_handoff
        activate_handoff(state['orbit_handoff'])
    state['state']='complete';state['completed']=time.time();save(state)
    return state


def client_for(state):
    if state.get('manual_dns') and not state.get('dns'):return None
    return configured_client()


def configured_client():
    from cloudflare_dns import Client
    st=TOKEN.stat()
    if TOKEN.is_symlink() or st.st_uid!=0 or st.st_mode & 0o077:raise ValueError('Токен Cloudflare должен принадлежать root и иметь права 0600')
    return Client(TOKEN.read_text().strip())


def install_recovery():
    service='[Unit]\nDescription=Recover DKBOX full node retirement\nAfter=network-online.target\n[Service]\nType=oneshot\nTimeoutStartSec=1800\nExecStart=/usr/bin/python3 '+str(Path(__file__).resolve())+' recover\n'
    timer='[Timer]\nOnBootSec=60s\nOnUnitInactiveSec=30s\n[Install]\nWantedBy=timers.target\n'
    for extension,content in [('service',service),('timer',timer)]:
        path=Path('/etc/systemd/system/dkbox2-full-retirement-recovery.'+extension)
        tx.atomic(path,content.encode());path.chmod(0o644)
    tx.run(['systemctl','daemon-reload']);tx.run(['systemctl','enable','--now','dkbox2-full-retirement-recovery.timer'])


def recover():
    results=[]
    try:
        import cluster_rejoin
        cluster_rejoin.recover()
    except Exception:
        results.append({'id':'replica-return','recovered':False})
    for state in history():
        try:
            if state['state']=='committing':
                with membership.transition():finish(state['id'])
            elif state['state'] in ('applying','needs_recovery'):
                with membership.transition():rollback(state['id'],client_for(state))
            else:continue
            results.append({'id':state['id'],'recovered':True})
        except Exception:
            # Keep durable decision and retry, never write exception URLs/tokens.
            results.append({'id':state['id'],'recovered':False})
    return results


def locked():
    from contextlib import contextmanager
    @contextmanager
    def manager():
        import fcntl
        BASE.mkdir(parents=True,exist_ok=True,mode=0o700)
        with (BASE/'.lock').open('a') as f:
            fcntl.flock(f,fcntl.LOCK_EX);yield
    return manager()


def menu(ui,node=None):
    import getpass
    with locked():
        unfinished=[s for s in history() if s['state'] not in ('complete','rolled_back','preparation_failed','cancelled')]
        if unfinished:
            labels={'preparing':'подготовка прервана','prepared':'план готов','applying':'применение прервано','needs_recovery':'нужно восстановление','committing':'нужно завершить подтверждённый вывод'}
            selected=ui.select_items('Незавершённый полный вывод',[{'id':s['id'],'label':s['node'].upper()+' · '+labels.get(s['state'],'требует проверки')} for s in unfinished])
            if not selected:return
            state=read(selected)
            if state['state']=='committing':
                with membership.transition():finish(selected)
                ui.print('✅ Вывод завершён.');return
            if state['state'] in ('applying','needs_recovery'):
                with membership.transition():rollback(selected,client_for(state))
                ui.print('✅ Выполнено восстановление.');return
            if state['state']=='preparing':
                state['state']='preparation_failed';save(state)
                ui.print('Подготовка была прервана до изменений. Повторите создание плана.');return
            if state['state']=='prepared':
                action=ui.select_items('Подготовленный план',[{'id':'continue','label':'Продолжить вывод'},{'id':'cancel','label':'Отменить план, сохранить архив'}])
                if action=='cancel':state['state']='cancelled';save(state);ui.print('План отменён. Рабочие настройки не менялись.');return
                if action!='continue':return
        else:
            selected=node or ui.select_items('Полностью вывести ноду',[{'id':n,'label':n.upper()} for n in retirement.aliases(retirement.peer.SSH_CONFIG.read_bytes())])
            if not selected:return
            from orbit_manual import membership_note
            note=membership_note(selected,leaving=True)
            if note:ui.print(note)
            mode=ui.select_items('Кто уберёт адреса уходящей ноды из внешней DNS-зоны?',[
                {'id':'provider','label':'☁ DKBOX проверит и удалит записи через Cloudflare'},
                {'id':'manual','label':'👤 Управляю DNS отдельно · не менять внешнюю зону'}])
            if mode not in ('manual','provider'):return
            if mode=='manual':
                ui.print('Внешние записи и делегирование DNS не проверяются и не меняются. До отключения убедитесь, что адреса подписки и сайтов не ведут на эту ноду.')
                if not ui.confirm_operation('Внешний DNS проверен отдельно'):return
            if mode=='provider' and not TOKEN.exists():
                ui.print('Для очистки и восстановления записей сервисов выводимой ноды нужен Cloudflare Zone Read/DNS Write. Токен хранится только на главной ноде, root:0600.')
                token=getpass.getpass('Cloudflare API token (пусто — назад): ').strip()
                if not token:return
                from cloudflare_dns import Client
                Client(token);TOKEN.parent.mkdir(parents=True,exist_ok=True,mode=0o700);tx.atomic(TOKEN,token.encode());TOKEN.chmod(0o600)
            ui.print('Создаю архив, переношу его на главную ноду и проверяю все данные. Рабочие службы пока не меняются.')
            state=prepare(selected,None,manual_dns=True) if mode=='manual' else prepare(selected,configured_client())
        plans=batch.read(state['batch'])['plans']
        if state.get('manual_dns'):ui.print('⚠ Внешние записи DNS остаются под вашим управлением.')
        if state.get('pair'):
            ui.print('После вывода останется одна нода. Она сама выдаёт подписки и учитывает устройства и IP. Занятые места сохранятся. Резервной копии на второй ноде больше не будет.')
        ui.print('Архив проверен: '+str(state['archive']['bytes'])+' байт. DNS-записей удалить: '+str(len(state['dns'])))
        ui.print('На уходящей ноде будут остановлены: '+', '.join(state['target']['units']))
        for peer,plan in plans.items():
            ui.print(peer.upper()+': профилей убрать '+str(len(plan['removed_profiles']))+', сервисных доступов '+str(plan.get('service_links',0))+', заданий '+str(plan.get('queued_jobs',0)))
            ui.print('Перезапуски: '+(', '.join(plan['services']) or 'нет'))
        ui.print('Доступы Lampac/TS/Telegram на этой ноде будут прекращены. Люди, их ссылки и доступы других нод сохраняются. SSH и архивы не удаляются.')
        if not ui.confirm_operation('Полностью вывести '+state['node'].upper()+'; возможны переподключения VPN'):return
        install_recovery()
        with membership.transition():apply(state['id'],client_for(state))
        ui.print('✅ Нода выведена. Архив сохранён, сервисы остановлены, подписки проверены.')
        if state.get('manual_dns'):ui.print('Внешние записи DNS не менялись.')
        if state.get('subscription_dns_note'):
            ui.print(state['subscription_dns_note'].replace('Сейчас записи не удаляйте.', 'Проверьте оставшиеся ноды перед изменением записей.'))


if __name__=='__main__':
    import sys
    if os.geteuid()!=0 or os.environ.get('SSH_ORIGINAL_COMMAND'):raise PermissionError('Local primary administrator required')
    if sys.argv[1:]!=['recover']:raise ValueError('Unknown action')
    with locked():print(json.dumps(recover()))
