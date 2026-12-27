"""Local root menu for signed DKBOX package operations; no arbitrary remote commands."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.request

ROOT=Path(__file__).resolve().parent


def command(action,*args):
    result=subprocess.run([sys.executable,str(ROOT/'runtime_update.py'),action,*args],capture_output=True,text=True,timeout=240)
    if result.returncode:
        # Exception messages contain paths/reasons, never dump backup/config data.
        detail=result.stderr.strip().splitlines()[-1] if result.stderr.strip() else 'No result'
        if 'Release sequence must increase' in detail:
            raise RuntimeError('Опубликованная версия не новее установленной. Понижение запрещено.')
        from runtime_update import atomic
        log=Path('/var/lib/dkbox2/runtime-updates/last-error.txt')
        atomic(log,detail.encode())
        raise RuntimeError('Операция остановлена. Проверьте состояние и возможность восстановления в этом меню. Подробности: '+str(log))
    return json.loads(result.stdout)


def download(url,path,limit):
    with urllib.request.urlopen(url,timeout=30) as response:
        data=response.read(limit+1)
    if len(data)>limit:raise ValueError('Превышен размер файла обновления')
    path.write_bytes(data)


def check(enrol=False):
    import release_bundle
    import re
    source=Path('/etc/dkbox2-update/source.json')
    if not source.exists():raise ValueError('Источник обновлений не зарегистрирован установщиком')
    repository=json.loads(source.read_text())['repository']
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repository):raise ValueError('Недопустимый источник обновлений')
    raw='https://raw.githubusercontent.com/'+repository+'/main/'
    # Read the signed manifest from the publication branch; artifact pinned by
    # that signature and hash. Neither URL nor version can provide shell hooks.
    with tempfile.TemporaryDirectory(prefix='dkbox-update-download-') as name:
        package=Path(name)
        download(raw+'release.json',package/'release.json',release_bundle.MAX_MANIFEST)
        download(raw+'release.sig',package/'release.sig',64)
        subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey','/etc/dkbox2-update/release.pub',
                        '-rawin','-in',str(package/'release.json'),'-sigfile',str(package/'release.sig')],
                       check=True,capture_output=True,timeout=15)
        manifest=release_bundle.metadata((package/'release.json').read_bytes())
        status=command('status')
        if not enrol and status['installed']==manifest['version'] and status['sequence']>=manifest['sequence']:
            return {'version':manifest['version'],'changes':[],'current':True}
        download('https://github.com/'+repository+'/releases/download/v'+manifest['version']+'/dkbox2.tar.gz',
                 package/'dkbox2.tar.gz',release_bundle.MAX_ARCHIVE)
        return command('enrol','--package',str(package),'--allow-local-baseline') if enrol else command('prepare','--package',str(package))


LABELS={'prepared':'Подготовлено','applying':'Применяется','awaiting_acceptance':'Ожидает вашей проверки',
        'committed':'Подтверждено','rolled_back':'Восстановлена прежняя версия',
        'rolling_back':'Восстановление','recovery_needed':'Нужно восстановление', 'cancelled':'Отменено'}


def view(ui, package=None):
    while True:
        ui.title('⬆ Обновление всего DKBOX · эта нода',section='runtime_update')
        status=command('status')
        ui.print('Прежняя установка: локальный состав сохранён, выпуск ещё не применён.'
                 if status['installed'] and status['sequence']==0 else
                 'Установленный пакет: '+str(status['installed'] or 'версия ещё не зарегистрирована'))
        ui.print('VPN-настройки, доступы и SSH сохраняются. Бинарники Xray/Lampac/OxiDNS обновляются отдельно.')
        operations=status['operations']
        for item in operations[-5:]:ui.print(item['version']+' — '+LABELS.get(item['state'],item['state']))
        ui.menu('1. Проверить и подготовить обновление\n2. Просмотреть и применить подготовленное\n3. Подтвердить после проверки подключений\n4. Вернуть прежнюю версию\n5. Зарегистрировать прежнюю установку без изменения служб\n0. Назад · M. Главное меню')
        choice=ui.prompt()
        if choice=='0':return
        try:
            if choice=='5':
                if status['installed']:ui.print('Установка уже зарегистрирована.');continue
                ui.print('Будут сохранены хеши имеющихся файлов; конфигурации и службы не изменятся. Локальные отличия останутся в журнале. Это не подтверждает совпадение с опубликованной версией.')
                if ui.prompt('Введите СОХРАНИТЬ: ').strip().upper()=='СОХРАНИТЬ':
                    result=check(enrol=True);ui.print('Зарегистрировано файлов: '+str(result['owned_files'])+'; отличий: '+str(len(result['local_changes'])))
            elif choice=='1':
                result=command('prepare','--package',str(package)) if package else check()
                ui.print('Установлена опубликованная версия '+result['version'] if result.get('current') else
                         'Подготовлено '+result['version']+'; изменяемых файлов: '+str(len(result['changes'])))
            elif choice in ('2','3','4'):
                wanted=('prepared',) if choice=='2' else (('awaiting_acceptance',) if choice=='3' else ('awaiting_acceptance','recovery_needed','applying','rolling_back'))
                eligible=[s for s in operations if s['state'] in wanted]
                if not eligible:ui.print('Нет подходящей операции.');continue
                # Numeric choices, no UUID entry, and no silently selected unrelated update.
                titles={'2':'Применить подготовленное обновление','3':'Подтвердить после проверки','4':'Откатить обновление'}
                identifier=ui.select_items(titles[choice],[
                    dict(id=item['id'],label=item['version']+' — '+LABELS[item['state']])
                    for item in eligible])
                if identifier is None:continue
                if choice=='2':
                    import runtime_update
                    state=runtime_update.Updater().read(identifier)
                    ui.print('Версия: '+state['version']+'; файлов: '+str(len(state['changes'])))
                    if any(r['path'] in runtime_update.ClusterUpgrade.targets for r in state['changes']):
                        ui.print('Обновится адаптер подписок. Оба файла будут сохранены для отката.')
                    for row in state['changes'][:12]:ui.print(('Удалить: ' if row['after'] is None else 'Обновить: ')+row['path'])
                    if len(state['changes'])>12:ui.print('Полный список: /var/lib/dkbox2/runtime-updates/'+identifier+'/state.json')
                    if Path('/var/lib/dkbox-warp-tests/warp-egress.json').is_file():
                        ui.print('При активном старом WARP обновление перенесёт его на AUTO. Возможен краткий обрыв WARP. При ошибке — откат.')
                    if Path('/etc/systemd/system/dkbox2-warp-links.service').exists():
                        if any(r['path'] in ('/opt/dkbox2/scripts/warp_link_bridge.py',
                                             '/etc/systemd/system/dkbox2-warp-links.service') for r in state['changes']):
                            ui.print('Меняется мост WARP. Его перезапуск прервёт соединения через мост.')
                        else:
                            ui.print('У работающего моста WARP проверим файлы и сохраним процесс без перезапуска.')
                    ui.print('Будут перезапущены затронутые службы DKBOX. Резервная копия создаётся до изменения.\nЗа 10 минут проверьте подписку, VPN, DNS и услуги. Без подтверждения — автоматический откат, в том числе после перезагрузки.')
                    if ui.prompt('Введите ПРИМЕНИТЬ для продолжения: ').strip().upper()!='ПРИМЕНИТЬ':continue
                    result=command('apply','--id',identifier)
                elif choice=='3':
                    if ui.prompt('Подключения, подписка, DNS и услуги проверены с клиента? Введите ДА: ').strip().upper()!='ДА':continue
                    result=command('accept','--id',identifier,'--external-tested')
                else:
                    if ui.prompt('Вернуть резервную копию? Введите ВЕРНУТЬ: ').strip().upper()!='ВЕРНУТЬ':continue
                    result=command('rollback','--id',identifier)
                ui.print(LABELS.get(result['state'],result['state']))
                if any(r['path']=='/opt/dkbox2/bin/dkbox-cluster' for r in result.get('changes',[])):
                    ui.print('Адаптер подписок восстановлен.' if result['state']=='rolled_back' else
                             'Адаптер подписок обновлён. Проверены оба файла и ответ службы.')
                if result.get('warp',{}).get('phase')=='verified':
                    ui.print('WARP перенесён на AUTO. HTTPS и UDP проверены.')
                elif result.get('warp',{}).get('phase')=='restored':
                    ui.print('Предыдущая конфигурация WARP восстановлена и проверена.')
        except (ValueError,RuntimeError,OSError,subprocess.SubprocessError) as error:ui.print('Не выполнено: '+str(error))
