"""Opt-in cluster console. Nothing is enabled without an explicit lab config."""
import json
from pathlib import Path
import re
import subprocess
import uuid
import tempfile
from cluster_fence import guarded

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
    return ['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8','-F',c['ssh_config'],*(['-tt'] if purpose=='console' else []),'dkbox2-'+purpose+'-'+node,purpose]


@guarded(coordinator=True)
def sync(c):
    status=local(c,'status');state=status['state']
    if status['frozen'] or state['primary']!=c['node']:raise ValueError('Синхронизацию запускает доступная главная нода')
    snapshot=local(c,'export');operation=uuid.uuid4().hex;results=[]
    for node in snapshot['state']['members']:
        if node==c['node']:continue
        try:
            p=subprocess.run(remote_args(c,node,'replica'),input=json.dumps({'id':operation,'snapshot':snapshot}),text=True,capture_output=True,timeout=90)
            ok=p.returncode==0 and json.loads(p.stdout).get('ok') is True
        except (ValueError,subprocess.SubprocessError):ok=False
        results.append((node,ok))
    return results


@guarded(coordinator=True)
def publish(c):
    status=local(c,'status')
    if status['frozen'] or status['state']['primary']!=c['node']:raise ValueError('Подготовка выполняется на главной')
    with tempfile.TemporaryDirectory(prefix='subscription-export-',dir=Path(c['database']).parent) as folder:
        path=Path(folder)/'bundle.json'
        p=subprocess.run(['python3',str(Path(__file__).with_name('subscription_replica_export.py')),str(path)],capture_output=True,timeout=120)
        if p.returncode:raise ValueError('Не удалось подготовить согласованную подписку')
        local(c,'publish',{'id':uuid.uuid4().hex,'expected':status['state'],'bundle':json.loads(path.read_text())})


def open_console(c):
    status=local(c,'status')
    if status['frozen']:raise ValueError('Перенос роли: изменения временно запрещены')
    primary=status['state']['primary']
    if primary==c['node']:raise ValueError('Вы уже на главной: используйте обычные разделы меню')
    p=subprocess.run(remote_args(c,primary,'console'))
    if p.returncode:raise ValueError('Главная недоступна или отказала во входе; локальное управление не повышено')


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
        ui.title('🌐 Управление схемой и реплики подписок')
        ui.menu('1. Главная нода и версия данных\n2. Управлять всей схемой через главную\n3. Передать текущую подписку резервным адаптерам\n4. Журнал репликации\n5. Подготовить актуальные подписки\n6. Подготовить архив для переноса главной роли\n7. Доступность общего адреса подписки\n8. Перенести главную роль\n9. Продолжить или отменить перенос\n10. Восстановить изменения пользователей\n0. Назад · M. Главное меню')
        choice=ui.prompt()
        if choice=='0':return
        if choice=='1':
            s=local(c,'status');print('Главная:',s['state']['primary'],'· версия:',s['state']['revision'],'· подписок:',s['subscriptions']);print('Изменения:', 'приостановлены' if s['frozen'] else 'через главную ноду')
        elif choice=='2':open_console(c)
        elif choice=='3':
            if ui.prompt('Передать уже подготовленную версию? Введите да: ').lower()=='да':
                for node,ok in sync(c):print(node, '— подтверждено' if ok else '— нет подтверждения; повторите после восстановления связи')
        elif choice=='4':
            for e in local(c,'audit'):print(e['at'],{'replica':'Принята подписка','handover-decided':'Записан перенос роли'}.get(e['kind'],'Операция'), '· версия',e['revision'])
        elif choice=='5':
            if ui.prompt('Подготовить новую версию подписок? Введите да: ').lower()=='да':publish(c);print('Версия подготовлена. Передайте её резервным адаптерам пунктом 3.')
        elif choice=='6':
            state=local(c,'status')['state']
            target=ui.select_items('Будущая главная нода',[{'id':n,'label':n.upper()} for n in state['members'] if n!=state['primary']])
            if target:
                print('Это подготовка приватного архива. Роли, VPN и доступы не переключаются.')
                if ui.prompt('Подготовить архив? Введите да: ').lower()=='да':
                    result=prepare_transfer(c,target);print('Архив:',result['archive'],'· файлов:',result['files']);print('Для переноса используйте пункт 8; он отдельно проверит готовность всех участников.')
        elif choice=='7':
            from subscription_failover import CONFIG as failover_config,run as observe
            if not failover_config.exists():print('Наблюдатель на этой ноде не настроен. Он должен работать отдельно от серверов выдачи подписки.');continue
            result=observe(False)
            print({'preview':'Подготовлено переключение','unchanged':'Текущий адрес сохранён','no-healthy-replica':'Нет подходящей подтверждённой реплики'}.get(result['status'],'Требуется проверка'))
            if result.get('target'):print('Сервер выдачи:',result['target'])
            if result.get('stale'):print('⚠ Используется последняя доступная версия: новые изменения и отзывы могут ещё не попасть в неё.')
            print('Личные ключи подписок не меняются. Переключение учитывает кеш DNS.')
            if result.get('would_change') and ui.prompt('Применить подготовленное переключение? Введите да: ').lower()=='да':
                result=observe(True);print('Подтверждено' if result.get('changed') else 'Изменений нет; состояние перепроверено')
        elif choice=='8':
            from cluster_transfer_rpc import run
            state=local(c,'status')['state']
            if c['node']!=state['primary']:print('Откройте меню текущей главной через пункт 2.');continue
            target=ui.select_items('Новая главная нода',[{'id':n,'label':n.upper()} for n in state['members'] if n!=state['primary']])
            if target:
                print('Перенос управления:',state['primary'].upper(),'→',target.upper())
                print('Запись настроек будет временно приостановлена. VPN не перезапускается. Конфликты реестров остановят перенос без их перезаписи.')
                if ui.prompt('Начать проверяемый перенос? Введите да: ').lower()=='да':
                    result=run(c,target=target);print('Перенос подтверждён; главная:',result['primary'].upper())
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
                action=ui.prompt('1 — продолжить; 2 — отменить до решения; 0 — назад: ')
                if action in ('1','2'):
                    result=run(c,ident=selected,cancel=action=='2');print('Отменён' if result['phase']=='aborted' else 'Перенос подтверждён')
