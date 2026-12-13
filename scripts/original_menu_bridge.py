"""Native boundaries for the original DKBOX terminal interface.

No 3x-ui, installer state, arbitrary shell or remote argv forwarding.
"""
import json
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import original_menu as original
from contextlib import contextmanager

GUARD=Path('/usr/local/bin/dkbox-guard')
GUARD_COMMANDS=frozenset('validate-policy audit update-lists modules standard-readiness set-profile set-module sources set-source status events incidents networks decisions retention offenders statistics overview security exceptions web-release blocks ssh-protection ssh-port web-protection web-probe ssh-runtime external-reachability bulk enforcement automatic-bans rules strict-preview address set-address ban unban evaluate collect'.split())

@contextmanager
def bindings(**values):
    missing=object();previous={key:getattr(original,key,missing) for key in values}
    try:
        for key,value in values.items():setattr(original,key,value)
        yield
    finally:
        for key,value in previous.items():
            if value is missing:delattr(original,key)
            else:setattr(original,key,value)

def users():
    import management_ui as native
    service_only=set()
    def listing():
        rows=native_call('users-list')
        service_only.clear()
        for row in rows:
            if not row['enabled'] and not row['profiles']:
                links=native_call('user-services-list',{'user':row['id']})
                if links.get('links'):service_only.add(row['id'])
        return [{**r,'sub_id':r['id'],'owner':r.get('role')=='owner',
                 'name':r['name'].removesuffix(' • владелец')} for r in rows]
    def command(*args):
        if args!=('check-subscriptions',):raise ValueError('Неизвестная проверка подписки')
        report=native_call('users-check-subscriptions')
        # The unchanged old screen has three result kinds. Disabled records are
        # deliberately excluded from requests, and explained in its own row.
        for row in report['results']:
            if row['status']=='disabled':row.update(status='skipped',error='доступ отключён; запрос не выполнялся')
        return report
    def create(ui):
        identifier=native.create_user_wizard()
        if identifier:native.user_card_menu(identifier)
    class UsersUI(original.UI):
        def menu(self,title,text,items,**kwargs):
            if title=='Пользователи':
                items=[(key,'🎛 '+label.removeprefix('🔴 ')+' • сервисы без VPN' if key in service_only else label) for key,label in items]
                import user_provisioning
                pending=user_provisioning.pending()
                if pending:items.insert(2,('__recover__','⚠ Восстановление операций • '+str(len(pending))))
            selected=super().menu(title,text,items,**kwargs)
            if selected=='__recover__':
                from user_onboarding_menu import recover
                recover(native)
                raise native.RefreshSection()
            return selected
    try:
        with bindings(managed_user_list=listing,user_command=command,create_user_wizard=create,
                      manage_one_user=lambda ui,row:native.user_card_menu(row['sub_id'])):
            original.users_menu(UsersUI())
    except original.MainMenu:raise native.MainMenu()
    except original.Cancelled:return
    finally:native.console.entered()

def native_call(action,params=None,node=None,*,confirmed=False):
    import management_ui as native
    request={'action':action,'params':params or {}}
    if confirmed:
        preview=native.send_request({**request,'phase':'preview'},node)
        if not preview.get('token'):raise RuntimeError('Не удалось подготовить безопасную операцию')
        request.update(phase='apply',token=preview['token'])
    result=native.send_request(request,node)
    if not result.get('ok'):raise RuntimeError('Операция не подтверждена. Проверьте журнал; автоматического повтора нет.')
    try:return json.loads(result['output'])
    except (ValueError,KeyError,TypeError) as error:raise RuntimeError('Не удалось прочитать результат') from error

def lampac(node=None):
    import management_ui as native
    def modules(*args):
        if args==('status',):return native_call('lampac-status',node=node)
        if args==('restart',):
            native_call('embedded-ts-restart',node=node,confirmed=True)
            return native_call('lampac-status',node=node)
        if len(args)==3 and args[:2]==('apply','--enabled'):
            if not native_call('lampac-access-status',node=node)['enabled']:
                raise RuntimeError('Сначала включите вход по действующим кодам. Открытая маскировка не включает дополнительные модули.')
            return native_call('lampac-modules',{'enabled':args[2].split(',') if args[2] else []},node,confirmed=True)
        raise ValueError('Неизвестная операция Lampac')
    def auth(*args):
        if args==('status',):return native_call('lampac-access-status',node=node)
        if len(args)==3 and args[:2]==('set','--enabled') and args[2] in ('yes','no'):
            if args[2]=='yes' and not any(r['active'] for r in native_call('lampac-accounts',node=node)['lampac_accounts']):
                raise RuntimeError('Сначала создайте действующий код. Режим доступа не изменён.')
            return native_call('lampac-access',{'enabled':args[2]=='yes'},node,confirmed=True)
        raise ValueError('Неизвестная операция авторизации')
    def embedded(*args):
        if args==('status',):return native_call('embedded-ts-status',node=node)
        if args==('restart',):return native_call('embedded-ts-restart',node=node,confirmed=True)
        if len(args)==3 and args[:2]==('set-cache','--mb'):
            if not native_call('embedded-ts-status',node=node)['enabled']:
                raise RuntimeError('Встроенный TorrServer выключен. Кеш не изменён.')
            return native_call('embedded-ts-cache',{'mb':int(args[2])},node,confirmed=True)
        raise ValueError('Неизвестная операция TorrServer')
    original.lampac_module_command=modules
    original.lampac_auth_command=auth
    original.lampac_torrserver_command=embedded
    original_ts=original.lampac_torrserver_menu
    class LampacUI:
        def __init__(self):self.wrapped=original.UI()
        def __getattr__(self,name):return getattr(self.wrapped,name)
        def checklist(self,title,text,items,**kwargs):
            has_metadata = title == 'Модули Lampac' and any(item[0] == 'metadata' for item in items)
            if has_metadata:
                text += '\nДля онлайн-просмотра и TorrServer постеры и каталог включаются автоматически.'
            selected = self.wrapped.checklist(title,text,items,**kwargs)
            # Normalize before the original menu builds its confirmation text:
            # it must describe the same set that the native handler will apply.
            if has_metadata and selected & {'online','torrserver'}:
                selected.add('metadata')
            return selected
        def yesno(self,title,text,**kwargs):
            if title=='Изменить авторизацию' and kwargs.get('yes')=='Да, открыть':
                text=('Открыть только сайт маскировки без кода?\n\n'
                      'Дополнительные модули будут выключены. Существующие коды сохранятся.\n'
                      'Перед изменением создаётся копия; ошибка проверки возвращает прежние настройки.')
            return self.wrapped.yesno(title,text,**kwargs)
    def ts_menu(ui):
        state=embedded('status')
        if state['enabled']:return original_ts(ui)
        try:
            choice=ui.menu('📺 Встроенный TorrServer Lampac',
                'Модуль выключен. Кеш и тайм-аут не применяются.\nСлужба Lampac: '+('работает' if state['service'] else 'не работает'),
                [('modules','🧩 Перейти к модулям Lampac')],cancel='Назад')
            if choice=='modules':original.lampac_modules_menu(ui)
        except original.Cancelled:return
    try:
        with bindings(users_menu=lambda ui:native.lampac_accounts_menu(node),lampac_torrserver_menu=ts_menu):
            original.lampac_menu(LampacUI())
    except original.MainMenu:raise native.MainMenu()
    except original.Cancelled:return
    finally:native.console.entered()

def print_lampac_accounts(rows,node=None):
    import management_ui as native
    if not native.console.interactive():raise RuntimeError('Откройте список в терминале администратора')
    order=hashlib.sha256('\n'.join(r['id'] for r in rows).encode()).hexdigest()
    if node:
        result=native.run_visible(['ssh','-t','-o','BatchMode=yes','-o','ConnectTimeout=10','-F','/etc/dkbox2/peers/ssh_config','dkbox2-'+node,'lampac-codes '+order])
    else:result=native.run_visible(['python3','/opt/dkbox2/scripts/manage-lampac-accounts.py','codes','--order',order])
    return result.returncode==0

def select_lampac_account(node=None):
    import management_ui as native
    while True:
        rows=native_call('lampac-accounts',node=node)['lampac_accounts']
        if not rows:return None
        original.UI()._plain_heading('🔐 Выберите существующий код Lampac')
        if not print_lampac_accounts(rows,node):continue
        native.print('0. Назад · M. Главное меню')
        answer=native.prompt('Выберите номер: ')
        if answer=='0':return None
        if answer.isdigit() and 1<=int(answer)<=len(rows):return rows[int(answer)-1]['id']

def lampac_codes(node=None):
    import management_ui as native
    ui=original.UI()
    try:
        while True:
            report=native_call('lampac-accounts',node=node)
            rows=report['lampac_accounts']
            ui._plain_heading('👥 Пользователи и коды Lampac')
            if rows:
                if not print_lampac_accounts(rows,node):continue
            else:native.print('Сохранённых кодов нет.')
            native.print('A. Добавить код · 0. Назад · M. Главное меню')
            answer=native.prompt('Выберите номер: ')
            if answer=='0':return
            if answer.upper()=='A':
                date=ui.input('Новый код Lampac','Действует до YYYY-MM-DD (UTC)')
                if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',date):ui.message('Дата','Введите дату YYYY-MM-DD');continue
                if ui.yesno('Добавить код','Lampac кратковременно перезапустится. Прежние коды сохранятся.',yes='Добавить',no='Отмена'):
                    native_call('lampac-account-create',{'expires':date+'T23:59:59+00:00'},node,confirmed=True)
                continue
            if not answer.isdigit() or not 1<=int(answer)<=len(rows):continue
            row=rows[int(answer)-1]
            # Re-read before any operation; a changed list is never indexed again.
            current=native_call('lampac-accounts',node=node)
            selected=next((r for r in current['lampac_accounts'] if r['id']==row['id']),None)
            if selected is None:continue
            ui._plain_heading('🔐 Доступ Lampac')
            native.reveal_lampac_code(row['id'],node)
            try:choice=ui.menu('Доступ Lampac','Действует до: '+selected['expires'][:10]+'\nСостояние: '+('🟢 действует' if selected['active'] else '⚪ истёк / отключён'),[('expires','📅 Изменить срок доступа'),('delete','🗑 Удалить код')])
            except original.Cancelled:continue
            if choice=='expires':
                date=ui.input('Срок доступа','Действует до YYYY-MM-DD (UTC)',selected['expires'][:10])
                if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',date):continue
                if ui.yesno('Изменить срок','Изменить срок только выбранного кода?',yes='Изменить',no='Отмена'):
                    native_call('lampac-account-expires',{'id':row['id'],'expires':date+'T23:59:59+00:00'},node,confirmed=True)
            elif ui.yesno('Удалить код','Отозвать только выбранный код? Lampac перезапустится.',yes='Удалить',no='Отмена'):
                native_call('lampac-account-delete',{'id':row['id']},node,confirmed=True)
    except original.Cancelled:return
    except original.MainMenu:raise native.MainMenu()
    finally:native.console.entered()

def dns(node=None):
    import management_ui as native
    if node and not re.fullmatch('[a-z][a-z0-9-]{0,20}',node):raise ValueError('Некорректная нода')
    previous=os.environ.get('DKBOX_MENU_REPORT_NODE')
    os.environ['DKBOX_MENU_REPORT_NODE']=node or ''
    original.DNS_STATUS=Path(__file__).with_name('original-dns-report.py')
    original.dns_settings_menu=lambda ui:native.dns_settings_menu(node)
    original.dns_access_menu=lambda ui:native.doh_devices_menu(node)
    original.dns_system_menu=lambda ui:native.system_dns_menu(node)
    original.dns_xray_menu=lambda ui:native.xray_dns_menu(node)
    def clients(ui):
        role=json.loads(Path('/etc/dkbox2/management.json').read_text())
        if role.get('role')!='primary':
            ui.message('DNS клиентов','Назначения подписок находятся на главной ноде '+str(role.get('primary','RU'))+'. Откройте там «Пользователи и подписки».')
        else:native.client_dns_menu()
    original.dns_client_trial_menu=clients
    class DNSUI(original.UI):
        def menu(self,title,text,items,**kwargs):
            if title!='🌐 DNS • DKBOX':return super().menu(title,text,items,**kwargs)
            items=[(key,'📱 DNS клиентов • личные подписки' if key=='clients' else label) for key,label in items]
            while True:
                choice=super().menu(title,text,items,**kwargs)
                if choice!='probe':return choice
                native.title('🩺 Проверка DNS сейчас')
                native.rpc('dns-health-now',node=node)
                native.rpc('system-dns-probe',node=node)
                native.prompt('Enter — назад · M — главное: ')
    try:original.dns_menu(DNSUI())
    except original.MainMenu:raise native.MainMenu()
    except original.Cancelled:return
    finally:
        if previous is None:os.environ.pop('DKBOX_MENU_REPORT_NODE',None)
        else:os.environ['DKBOX_MENU_REPORT_NODE']=previous
        native.console.entered()

def load_state(path):
    value=json.loads(Path(path).read_text())
    if str(path)=='/etc/dkbox2/management.json':
        from node_config import load_node
        node=load_node(required=True)
        value={**value,'domains':{'primary':node.get('site','')}}
    return value

def guard_command(*arguments):
    if not arguments or arguments[0] not in GUARD_COMMANDS:
        raise ValueError('Неизвестная команда Guard')
    if any(not isinstance(a,str) or '\x00' in a or len(a)>4096 for a in arguments):
        raise ValueError('Некорректные параметры Guard')
    if not GUARD.is_file():raise RuntimeError('DKBOX Guard на этой ноде не установлен')
    # This boundary is available only in the authenticated terminal menu, never
    # as a generic command exposed by the JSON RPC or a web handler.
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise RuntimeError('Откройте Guard в терминале администратора')
    try:
        import operator_console as console
        result=console.waiting_call(lambda:subprocess.run([str(GUARD),*arguments],capture_output=True,text=True,timeout=180),'Guard выполняет запрос')
    except subprocess.TimeoutExpired as error:
        raise RuntimeError('Guard не завершил запрос за 180 секунд. Результат не подтверждён; не повторяйте изменение, проверьте журнал.') from error
    if result.returncode:
        raise RuntimeError((result.stderr or 'Guard вернул ошибку')[-2000:])
    try:value=json.loads(result.stdout)
    except ValueError as error:raise RuntimeError('Guard вернул повреждённый ответ') from error
    if not isinstance(value,dict):raise RuntimeError('Guard вернул неожиданный формат')
    return value

def guard(node=None):
    import management_ui as native
    if node:
        if not re.fullmatch('[a-z][a-z0-9-]{0,20}',node):raise ValueError('Некорректная нода')
        native.run_visible(['ssh','-t','-o','BatchMode=yes','-o','ConnectTimeout=10','-F','/etc/dkbox2/peers/ssh_config','dkbox2-'+node,'guard-menu'])
        return
    original.STATE=Path('/etc/dkbox2/management.json')
    original.NODE_JOB_MANAGER=Path('/opt/dkbox2/scripts/management_jobs.py')
    original.guard_command=guard_command
    original.load=load_state
    original.guard_nodes_menu=lambda ui:native.central_menu()
    from dns_guard_summary import summary as dns_summary
    from media_guard_menu import summary as media_summary
    original_home_summary=original.guard_home_summary
    original_status_details=original.guard_security_home
    original_dashboard=original.guard_dashboard_menu
    def dashboard(ui,report,hours,items):
        choice,value=original_dashboard(ui,report,hours,items+[('media_auth','🔐 Защита входа Lampac / TorrServer')])
        if choice=='media_auth':
            native.run_visible(['python3','/opt/dkbox2/scripts/media_guard_menu.py'])
            return 'refresh',value
        return choice,value
    original.guard_dashboard_menu=dashboard
    original.guard_home_summary=lambda report:original_home_summary(report)+'\n\n'+dns_summary()+'\n'+media_summary()
    original.guard_security_home=lambda report:original_status_details(report)+'\n\n'+dns_summary()+'\n'+media_summary()
    try:original.guard_menu(original.UI())
    except original.MainMenu:raise native.MainMenu()
    except original.Cancelled:return
    finally:
        original.guard_home_summary=original_home_summary
        original.guard_security_home=original_status_details
        original.guard_dashboard_menu=original_dashboard
        native.console.entered()

if __name__=='__main__':
    if sys.argv[1:]!=['guard']:raise SystemExit('Unknown menu')
    if not sys.stdin.isatty() or not sys.stdout.isatty():raise SystemExit('Interactive menu required')
    import management_ui as native
    try:guard()
    except (native.MainMenu,original.MainMenu,original.Cancelled):pass
