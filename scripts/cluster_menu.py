"""Opt-in cluster console. Nothing is enabled without an explicit lab config."""
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import uuid
import tempfile
from cluster_fence import guarded
from operator_console import output as print

CONFIG=Path('/etc/dkbox2/cluster-console.json')


def settings():
    c=json.loads(CONFIG.read_text())
    if set(c)!={'node','binary','database','ssh_config'}:raise ValueError('Некорректная конфигурация управления схемой')
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}',c['node']):raise ValueError('Некорректная нода')
    if any(not Path(c[k]).is_absolute() for k in ('binary','database','ssh_config')):raise ValueError('Нужны абсолютные пути')
    return c


def local(c,command,payload=None):
    p=subprocess.run([c['binary'],'-db',c['database'],'-node',c['node'],command],input=json.dumps(payload) if payload is not None else None,text=True,capture_output=True,timeout=30)
    if p.returncode:raise ValueError('Операция кластера не выполнена; состояние не подтверждено')
    return json.loads(p.stdout) if p.stdout.strip() else None


def remote_args(c,node,purpose):
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}',node) or purpose not in ('console','replica','handover'):raise ValueError('Некорректное назначение')
    return ['ssh',*(['-C'] if purpose=='replica' else []),'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8','-F',c['ssh_config'],*(['-tt'] if purpose=='console' else []),'dkbox2-'+purpose+'-'+node,purpose]


@guarded(coordinator=True)
def sync(c):
    return sync_snapshot(c)


def sync_snapshot(c,*,exported=None):
    status=local(c,'status');state=status['state']
    if status['frozen'] or state['primary']!=c['node']:raise ValueError('Синхронизацию запускает действующий координатор')
    snapshot=local(c,'export') if exported is None else exported
    if snapshot['state']!=state:raise ValueError('Состав или версия изменились во время рассылки')
    peers=[node for node in state['members'] if node!=c['node']]
    if not peers:return []
    request=json.dumps({'id':uuid.uuid4().hex,'snapshot':snapshot},separators=(',',':')).encode()
    def send(node):
        # Reuse the same operation ID when the receiver committed but
        # its acknowledgement was lost. Go rejects conflicting replays.
        args=remote_args(c,node,'replica')
        for _ in range(2):
            try:
                p=subprocess.run(args,input=request,capture_output=True,timeout=90)
                reply=json.loads(p.stdout) if p.returncode==0 else None
                if isinstance(reply,dict) and reply.get('ok') is True:return node,True
            except (OSError,ValueError,subprocess.SubprocessError):pass
        return node,False
    # Keep the writer reservation until every acknowledgement or retry finishes.
    # Bound SSH compression and memory on small hosts. map preserves member order.
    with ThreadPoolExecutor(max_workers=min(4,len(peers))) as pool:
        return list(pool.map(send,peers))


class PublicationDeferred(ValueError):
    """Only the periodic sync may treat this as a normal skipped run."""


def export_bundle(c):
    with tempfile.TemporaryDirectory(prefix='subscription-export-',dir=Path(c['database']).parent) as folder:
        path=Path(folder)/'bundle.json'
        p=subprocess.run(['python3',str(Path(__file__).with_name('subscription_replica_export.py')),str(path)],capture_output=True,timeout=120)
        if p.returncode==75:raise PublicationDeferred('Экспорт отложен до завершения обновления DKBOX')
        if p.returncode:raise ValueError('Не удалось подготовить согласованную подписку')
        return json.loads(path.read_text())


@guarded(coordinator=True)
def publish(c,*,refresh=False):
    status=local(c,'status')
    if status['frozen'] or status['state']['primary']!=c['node']:raise ValueError('Подготовку запустите на координаторе')
    bundle=export_bundle(c)
    from cluster_election import enabled
    automatic=enabled(c)
    if automatic:
        from cluster_election import recent
        if recent(c):
            exported=local(c,'export')
            if exported['bundle']==bundle:
                # Revalidate the revision in sync_snapshot even on a cache hit.
                return sync_snapshot(c,exported=exported) if refresh else None
            del exported
    local(c,'publish',{'id':uuid.uuid4().hex,'expected':status['state'],'bundle':bundle})
    if automatic or refresh:return sync_snapshot(c)


def open_section(section):
    """Only jump into the confirmed coordinator's existing interactive menu."""
    if section not in ('routes','cascades','priority'):raise ValueError('Раздел недоступен')
    c=settings()
    status=local(c,'status')
    state=status['state']
    primary=state['primary']
    if status['frozen'] or not {primary,c['node']}<=set(state['members']):
        raise ValueError('Состав нод меняется. Откройте раздел после завершения переноса.')
    if primary==c['node']:raise ValueError('Управление перешло сюда. Откройте главное меню заново.')
    cmd=remote_args(c,primary,'console')
    cmd[-1]='console-'+section
    if subprocess.run(cmd).returncode:
        raise ValueError('Сеанс с '+primary.upper()+' не завершён штатно. Проверьте раздел «Координатор и копии подписок» и версии меню. Действия не повторялись.')


def open_console(c):
    status=local(c,'status')
    if status['frozen']:raise ValueError('Перенос роли: изменения временно запрещены')
    primary=status['state']['primary']
    if primary==c['node']:
        print('Управление уже здесь. Вернитесь в главное меню клавишей M.')
        return
    p=subprocess.run(remote_args(c,primary,'console'))
    if p.returncode:
        from cluster_election import enabled
        if enabled(c):
            print('Нет связи с консолью '+primary.upper()+'. Проверяю решение участников…',flush=True)
            from cluster_election import tick
            tick(c)
            updated=local(c,'status')
            target=updated['state']['primary']
            if target!=primary and not updated['frozen']:
                if target==c['node']:
                    print('Управление перешло сюда. Нажмите M для обновления меню.')
                    return
                if subprocess.run(remote_args(c,target,'console')).returncode==0:return
            raise ValueError('Новый координатор пока не подтверждён. Откройте «Координатор и версия данных».')
        raise ValueError('Нет доступа к координатору. Автоматические выборы выключены.')


def prepare_transfer(c,target):
    from cluster_fence import access
    from native_core_update import config_lock,ensure_idle
    from management_snapshot import export,inspect
    import fcntl
    with access(coordinator=True,exclusive=True):
        status=local(c,'status');state=status['state']
        if status['frozen'] or target not in state['members'] or target==state['primary']:raise ValueError('Перенос уже начат или выбрана неверная нода')
        with Path('/var/lib/dkbox2/users/.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            with config_lock():
                ensure_idle()
                directory=Path('/var/backups/dkbox2/cluster-handover');directory.mkdir(parents=True,exist_ok=True,mode=0o700)
                archive=directory/(uuid.uuid4().hex+'.tar')
                result=export('/',archive)
                inspect(archive)
    return {**result,'archive':str(archive),'target':target,'epoch':state['epoch'],'activation_available':False}


def view(ui):
    c=settings()
    while True:
        ui.title('🌐 Координатор и копии подписок')
        here=False
        try:
            status=local(c,'status')
            state=status['state']
            here=state['primary']==c['node']
            print('Вы на '+c['node'].upper()+' · координатор '+state['primary'].upper())
            print('Участники · '+' · '.join(n.upper() for n in state['members']))
            if status['frozen']:print('⚠ Перенос роли. Изменения временно приостановлены.')
            elif here:print('Пользователи и каскады доступны в главном меню этой ноды.')
            else:print('Для изменения пользователей и каскадов откройте консоль координатора.')
        except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):
            print('⚠ Не удалось проверить текущего координатора.')
        console_label='Вернуться в главное меню' if here else 'Открыть консоль координатора'
        ui.menu('1. 📊 Координатор и версия данных\n2. 🖥️ '+console_label+'\n3. 📤 Разослать копии подписок\n4. 📋 История передачи копий\n5. 📦 Собрать новые подписки\n6. 💾 Архив для переноса роли\n7. 🌐 Доступность подписок и DNS\n8. 🔀 Перенести роль координатора\n9. 🛠️ Продолжить или отменить перенос\n10. ↩️ Восстановить операции пользователей\n11. 🔗 Вернуть вторую ноду для подписок\n0. Назад · M. Главное меню')
        choice=ui.prompt()
        if choice=='0':return
        if choice=='1':
            from cluster_election import summary
            print(summary(c,local(c,'status')))
        elif choice=='2':
            if here:return
            open_console(c)
        elif choice=='3':
            print('Другие ноды получат последнюю подготовленную версию. Чтобы включить свежие изменения, сначала выберите «Собрать новые подписки».')
            if ui.prompt('Разослать копии? да · 0 — назад: ').lower()=='да':
                for node,ok in sync(c):print(node, '— подтверждено' if ok else '— нет подтверждения; повторите после восстановления связи')
        elif choice=='4':
            events=local(c,'audit')
            if not events:print('История передачи копий пуста.')
            for e in events:print(e['at'],{'replica':'Принята подписка','handover-decided':'Записан перенос роли'}.get(e['kind'],'Операция'), '· версия',e['revision'])
        elif choice=='5':
            if ui.prompt('Подготовить новую версию подписок? Введите да: ').lower()=='да':publish(c);print('Версия подготовлена. Выберите «Разослать копии подписок», чтобы передать её другим нодам.')
        elif choice=='6':
            state=local(c,'status')['state']
            target=ui.select_items('Для какого координатора собрать архив?',[{'id':n,'label':n.upper()} for n in state['members'] if n!=state['primary']])
            if target:
                print('Это подготовка приватного архива. Роли, VPN и доступы не переключаются.')
                if ui.prompt('Подготовить архив? Введите да: ').lower()=='да':
                    result=prepare_transfer(c,target);print('Архив:',result['archive'],'· файлов:',result['files']);print('Для смены координатора выберите «Перенести роль координатора». Сначала будет проверена готовность всех нод.')
        elif choice=='7':
            from orbit_authority import PUBLIC
            if PUBLIC.is_file():
                from orbit_recovery import report
                try:
                    from orbit_manual import report as instructions
                    print(report(c))
                    print('Проверяю DNS у провайдера…',flush=True)
                    print(instructions(json.loads(PUBLIC.read_text())))
                except (ValueError,OSError,KeyError,subprocess.SubprocessError):
                    print('Не удалось подтвердить состояние Orbit. Проверьте службы и журнал.')
                ui.prompt('Enter — назад: ')
                continue
            from subscription_failover import CONFIG as failover_config,run as observe
            if not failover_config.exists():print('Переключение адреса на этой ноде пока не подключено.');continue
            policy=json.loads(failover_config.read_text())
            if policy.get('quorum'):
                count=len(policy['endpoints'])
                print(f"Для смены адреса нужно голосов — {count//2+1} из {count}")
                print('Порядок выдачи — '+' → '.join(e['node'].upper() for e in policy['endpoints']))
            else:print('Прежний режим с одной управляющей нодой')
            result=observe(False)
            print({'preview':'Подготовлено переключение','unchanged':'Текущий адрес сохранён','no-healthy-replica':'Нет подходящей подтверждённой реплики'}.get(result['status'],'Требуется проверка'))
            if result.get('target'):print('Сервер выдачи:',result['target'])
            if result.get('stale'):print('⚠ Используется последняя доступная версия: новые изменения и отзывы могут ещё не попасть в неё.')
            print('Личные ключи подписок не меняются. Переключение учитывает кеш DNS.')
            if result.get('would_change') and ui.prompt('Применить подготовленное переключение? Введите да: ').lower()=='да':
                result=observe(True)
                if result['status']=='waiting-quorum':print('Большинство пока не подтвердило смену адреса. DNS сохранён.')
                else:print('Подтверждено' if result.get('changed') else 'Изменений нет, состояние перепроверено')
        elif choice=='8':
            from cluster_election import enabled
            if enabled(c):
                print('Включены выборы координатора. Ручной перенос заблокирован.')
                continue
            from cluster_transfer_rpc import run
            state=local(c,'status')['state']
            if c['node']!=state['primary']:print('Выберите «Открыть консоль координатора».');continue
            target=ui.select_items('Кому передать управление?',[{'id':n,'label':n.upper()} for n in state['members'] if n!=state['primary']])
            if target:
                print('Перенос управления:',state['primary'].upper(),'→',target.upper())
                print('Запись настроек будет временно приостановлена. VPN не перезапускается. Конфликты реестров остановят перенос без их перезаписи.')
                if ui.prompt('Начать проверяемый перенос? Введите да: ').lower()=='да':
                    result=run(c,target=target);print('Управление передано ноде',result['primary'].upper())
        elif choice=='11':
            import cluster_rejoin
            try:cluster_rejoin.menu(ui,c)
            except (ValueError,OSError,subprocess.SubprocessError):
                print('Возврат не подтверждён. Проверьте доступность второй ноды и повторите этот пункт.')
            ui.prompt('Enter — назад: ')
        elif choice=='10':
            from cluster_users import recover
            if ui.prompt('Продолжить проверку и восстановление операций пользователей? Введите да: ').lower()=='да':
                results=recover();print('Восстановление подтверждено:' if results else 'Незавершённых операций нет.',len(results) if results else '')
        elif choice=='9':
            from cluster_transfer_rpc import journal,run,Remote
            import sqlite3
            from contextlib import closing
            with closing(sqlite3.connect(journal(c).path)) as db:rows=db.execute("select id,request,phase from transfers where phase!='aborted' order by rowid desc limit 20").fetchall()
            if not rows:
                marker=Path(c['database']).parent/'native-handover.pending'
                source=local(c,'status')['state']['primary'];pending=marker.read_text() if marker.exists() else None
                if pending:
                    import re
                    if not re.fullmatch('[a-f0-9]{32}',pending):raise ValueError('Некорректный журнал переноса')
                    source=json.loads((Path('/var/lib/dkbox2/cluster-handover')/pending/'previous.json').read_text())['primary']
                elif source!=c['node']:pending=Remote(c,source).status().get('native_pending')
                if pending and source!=c['node']:
                    print('Незавершённый перенос координирует',source.upper())
                    action=ui.prompt('1 — продолжить; 2 — отменить до решения; 0 — назад: ')
                    if action in ('1','2'):
                        result=Remote(c,source).resume_driver(pending,action=='2');print('Отменён' if result['phase']=='aborted' else 'Перенос подтверждён')
                else:print('Незавершённых переносов не найдено.')
                continue
            selected=ui.select_items('Переносы с этой ноды',[{'id':r[0],'label':json.loads(r[1])['previous']['primary'].upper()+' → '+json.loads(r[1])['target'].upper()+' · '+{'created':'подготовка','freezing':'проверка и блокировка','deciding':'запись решения','decided':'решение записано','activating':'активация','complete':'завершён','aborting':'отмена'}.get(r[2],'требуется проверка')} for r in rows])
            if selected:
                phase=next(r[2] for r in rows if r[0]==selected)
                # A decision reply may have been lost. The same operation must
                # finish forward. A complete row may still need final acknowledgements.
                if phase in ('deciding','decided','activating','complete'):
                    print('Отмена недоступна. Решение могло быть записано.' if phase=='deciding'
                          else 'Роль передана. Можно повторить завершение на нодах.' if phase=='complete'
                          else 'Решение записано. Доступно только продолжение переноса.')
                    if not ui.confirm_operation('Проверить и завершить перенос'):continue
                    cancel=False
                elif phase=='aborting':
                    if not ui.confirm_operation('Завершить начатую отмену переноса'):continue
                    cancel=True
                elif phase in ('created','freezing'):
                    action=ui.prompt('1 — продолжить; 2 — отменить до решения; 0 — назад: ')
                    if action not in ('1','2'):continue
                    cancel=action=='2'
                else:
                    print('Этап переноса не распознан. Проверьте журнал.')
                    continue
                result=run(c,ident=selected,cancel=cancel)
                print('Перенос отменён' if result['phase']=='aborted' else 'Перенос подтверждён')
