"""Native boundaries for the original DKBOX terminal interface.

No 3x-ui, installer state, arbitrary shell or remote argv forwarding.
"""
import json
import hashlib
from datetime import date as calendar_date
import os
from pathlib import Path
import re
import subprocess
import sys
import original_menu as original
import operator_console as console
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

class TerminalUI(original.UI):
    """Keep the original actions and dialogs, page long numbered SSH lists."""
    _menu_code=staticmethod(console.menu_code)
    _menu_label=staticmethod(console.menu_label)
    _plain_width=staticmethod(console.width)

    @staticmethod
    def _basic_symbols(text):
        return console.basic_symbols(original.UI._basic_symbols(text))

    def _plain_heading(self,title,text=''):
        width=self._plain_width()
        for line in console.wrap(self._menu_label(title),width):
            print(self._paint(console.TITLE,line))
        print(self._paint('0;36','─'*width if os.getenv('DKBOX_ASCII')!='1' else '-'*width))
        if text:print(self._styled_text(text,width))

    def _menu_rows(self,items):
        console.draw_options(self,[('option',str(i),label) for i,(_,label) in enumerate(items,1)])

    def textbox(self,title,text):
        if not console.cursor_enabled():return super().textbox(title,text)
        if console.read_screen(title,text)=='M':raise original.MainMenu()

    def message(self,title,text):
        if not console.cursor_enabled():return super().message(title,text)
        return self.textbox(title,text)

    def _navigation(self,cancel='Назад'):
        first=' 0. '+cancel
        home='M. Главное меню'
        sep='   ' if console.cells(first+home)+3<=self._plain_width() else '\n '
        print(self._paint(console.KEY,first)+(
            sep+self._paint(console.KEY,home) if cancel!='Выход' else ''))

    def yesno(self,title,text,*,yes='Продолжить',no='Назад'):
        if console.cursor_enabled():
            answer=console.cursor(title,[('1',yes)],text,cancel=no,initial='0',search=False)
            if answer=='M':raise original.MainMenu()
            return answer=='1'
        if not self.plain:return super().yesno(title,text,yes=yes,no=no)
        self._plain_heading(title,text)
        code=console.menu_code(yes)
        if code!=console.DANGER:code=console.menu_code(title)
        for line in console.wrap(' 1. '+yes):
            print(self._paint(console.DANGER if code==console.DANGER else console.WARNING,line))
        self._navigation(no)
        while True:
            answer=input(self._paint(console.WARNING,'Ваш выбор: ')).strip()
            command=original.navigation_command(answer)
            if command=='menu':raise original.MainMenu
            if command=='back' or answer.casefold() in ('0','нет','no','n'):return False
            if answer.casefold() in ('1','да','yes','y'):return True
            print('Введите 1 или 0. M — главное меню.')

    def checklist(self,title,text,items,*,cancel='Назад'):
        if not console.cursor_enabled():return super().checklist(title,text,items,cancel=cancel)
        selected={k for k,_,enabled in items if enabled}
        current=None
        while True:
            options=[(str(i),('✅ ' if k in selected else '⬜ ')+label) for i,(k,label,_) in enumerate(items,1)]
            save=str(len(items)+1)
            options.append((save,'💾 Сохранить выбор'))
            current=console.cursor(title,options,text,cancel=cancel,initial=current,done=save)
            if current=='M':raise original.MainMenu()
            if current=='0':raise original.Cancelled()
            if current==save:return selected
            selected.symmetric_difference_update({items[int(current)-1][0]})

    def menu(self,title,text,items,*,cancel='Назад'):
        import operator_console as console
        # Keep the original DKBOX functions intact. Adapt the displayed text
        # here, never a user-supplied record or an action identifier.
        if title=='Guard • порт SSH':
            text=text.replace('и запустите dkbox.', 'и запустите dkbox2.')
        def display(key,label):
            if key=='toggle' and label=='✅ Включить веб-блокировки Fail2ban':
                return '🛡 Включить веб-блокировки Fail2ban'
            if key=='mechanisms' and label=='⚙️ Исполнители • расширенные настройки':
                return '⚙️ Службы блокировки SSH и веб-запросов'
            if key=='toggle' and label=='Включение/выключение • пока недоступно':
                return 'ℹ️ Почему нельзя переключить правило SSH?'
            return console.clean_label(label).replace('🔴 Действия на сервере по IP •','📋 Действия на сервере по IP •') or 'Без названия'
        items=[(k,display(k,label)) for k,label in items]
        if title=='🧹 Хранение Guard' and any(k=='clean' for k,_ in items):
            selected=(cursor_menu(title,text,items,cancel) if console.cursor_enabled()
                      else super().menu(title,text,items,cancel=cancel))
            if selected=='clean' and not self.yesno('Очистить историю Guard?',
                    'Будут удалены старые события, решения, версии списков и копии Guard '
                    'по указанным срокам и лимитам. Отменить удаление нельзя.',
                    yes='Удалить старые данные Guard',no='Оставить'):
                raise original.Cancelled()
            return selected
        if console.cursor_enabled():
            if title in ('Guard • подробное состояние','🩺 Диагностика Guard'):
                hint=('Проверки выполняются на этой ноде.' if title.startswith('Guard')
                      else '\n'.join(text.splitlines()[-2:]))
                while True:
                    choice=cursor_menu(title,hint,[('report','📊 Открыть полный отчёт'),*items],cancel)
                    if choice!='report':return choice
                    self.textbox(title,text)
            return cursor_menu(title,text,items,cancel)
        if not self.plain or len(items)<=5 or not console.interactive():
            return super().menu(title,text,items,cancel=cancel)
        visible=[item for item in items if not (item[0]=='exit' and item[1].startswith('🚪'))]
        browser=console.ActionBrowser([('option',str(i),label) for i,(_,label) in enumerate(visible,1)])
        while True:
            rows=browser.current()
            self._plain_heading(title,text if not browser.page and not browser.query else '')
            browser.draw(self,rows,cancel)
            answer=input(self._paint('1;33','Номер или слово: ')).strip()
            console.entered()
            command=original.navigation_command(answer)
            if command=='menu':raise original.MainMenu()
            if command=='back' or (answer=='0' and not browser.query):raise original.Cancelled()
            if answer in browser.visible:return visible[int(answer)-1][0]
            browser.navigate(answer)


def cursor_menu(title,text,items,cancel,refresh=None,summary=None):
    visible=[item for item in items if not (item[0]=='exit' and item[1].startswith('🚪'))]
    guide={}
    if summary or title=='Пользователи':
        from menu_workspace import record_guides
        guide=record_guides(visible,guard=bool(summary))
    key=console.cursor(title,[(str(i),label) for i,(_,label) in enumerate(visible,1)],
                       text,cancel=cancel,refresh=refresh,summary=summary,shortcuts=('S',) if summary else (),guide=guide)
    if key=='M':raise original.MainMenu()
    if key=='0':raise original.Cancelled()
    return visible[int(key)-1][0]


def guard_short(report):
    mode={'enforce':'🛡 Применение правил включено','observe':'👁 Наблюдение'}.get(report.get('global_mode'),'⚠ Режим защиты неизвестен')
    lines=[mode]
    stale=report.get('cache_stale') or any((report.get(k) or {}).get('state')!='fresh' for k in ('collector','audit'))
    lines.append('⚠ Данные требуют обновления' if stale else '✅ Сбор событий и проверка работают')
    blocks=report.get('blocks') or {}
    if blocks.get('complete') and isinstance(blocks.get('total'),int):
        lines.append('Записей о блокировках · '+str(blocks['total']))
    web=report.get('web_runtime') or {}
    if web.get('state')=='recent' and (web.get('result') or {}).get('verified') is True:
        lines.append('✅ Веб-блокировка проверена')
    else:
        lines.append('⚠ Веб · нет подтверждения автопроверки')
    return '\n'.join(lines)


def guard_pages(dashboard,ui,report,hours,items):
    """Keep timed refresh and keyboard handling in the original Guard loop."""
    import operator_console as console
    if console.cursor_enabled():
        def refresh():
            nonlocal report
            try:report=original.guard_command('security','--hours',str(hours),'--summary')
            except RuntimeError:report={**report,'cache_stale':True}
            return guard_short(report)
        def summary():
            refresh()
            return original.guard_home_summary(report)
        return cursor_menu('🛡️ Guard · обновление каждые 5 мин',guard_short(report),
                           items,'Назад',refresh,summary),report
    if not (getattr(ui,'ansi',False) and ui.plain and console.interactive() and os.name=='posix'):
        return dashboard(ui,report,hours,items)
    import shutil
    rows=[('option',str(i),label) for i,(_,label) in enumerate(items)]
    pages=console.action_pages(rows,'',max(4,shutil.get_terminal_size((48,24)).lines-13))
    page=0
    while True:
        choices=[items[int(i)] for _,i,_ in pages[page]]
        if page+1<len(pages):choices.append(('__next__',f'Дальше · {page+2}/{len(pages)}'))
        if page:choices.append(('__prev__','Предыдущая страница'))
        if len(pages)>1:choices.append(('__find__','Найти раздел'))
        key,report=dashboard(ui,report,hours,choices)
        if key=='__next__':page+=1
        elif key=='__prev__':page-=1
        elif key=='__find__':
            try:return ui.menu('🛡 Guard','Введите слово или номер.',items,cancel='Назад'),report
            except original.Cancelled:continue
        else:return key,report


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
    class UsersUI(TerminalUI):
        def menu(self,title,text,items,**kwargs):
            if title=='Пользователи':
                def user_label(key,label):
                    if key=='__create__':return '➕ Создать пользователя'
                    if key=='__check__':return label
                    if label.casefold().endswith(' владелец • владелец'):
                        label=label.removesuffix(' • владелец')
                    name=label.removeprefix('🔴 ').removeprefix('🟢 ')
                    if key in service_only:return '🎛 Карточка «'+name+'» · сервисы без VPN'
                    if label.startswith('🔴 '):return '⚪ Карточка «'+name+'» · VPN отключён'
                    return '🟢 Карточка «'+name+'»'
                items=[(key,user_label(key,label)) for key,label in items]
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
    original_ts=original.lampac_torrserver_menu
    class LampacUI:
        def __init__(self):self.wrapped=TerminalUI()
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
        with bindings(users_menu=lambda ui:native.lampac_accounts_menu(node),lampac_torrserver_menu=ts_menu,
                      lampac_module_command=modules,lampac_auth_command=auth,lampac_torrserver_command=embedded):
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

def code_choice(native,rows,create=False):
    if console.cursor_enabled():
        options=[(str(i),'Код №'+str(i)+' · до '+str(r.get('expires','—'))[:10]) for i,r in enumerate(rows,1)]
        if create:options.append(('A','Добавить код'))
        result=console.cursor('Коды Lampac',options,'',shortcuts=('A',) if create else (),
                              search=False,inline=True)
        console.entered()
        if result=='M':raise native.MainMenu()
        return result
    native.print(('A. Добавить код · ' if create else '')+'0. Назад · M. Главное меню')
    return native.prompt('Выберите номер: ')


def select_lampac_account(node=None):
    import management_ui as native
    while True:
        rows=native_call('lampac-accounts',node=node)['lampac_accounts']
        if not rows:return None
        TerminalUI()._plain_heading('🔐 Выберите существующий код Lampac')
        if not print_lampac_accounts(rows,node):
            native.print('Не удалось показать коды. Проверьте связь с нодой и откройте список заново.')
            return None
        answer=code_choice(native,rows)
        if answer=='0':return None
        if answer.isascii() and answer.isdecimal() and len(answer)<=8 and 1<=int(answer)<=len(rows):
            return rows[int(answer)-1]['id']
        native.print('Введите номер из списка или 0 для возврата.')

def valid_expiry(value):
    if not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',value):return False
    try:calendar_date.fromisoformat(value)
    except ValueError:return False
    return True

def lampac_codes(node=None):
    import management_ui as native
    ui=TerminalUI()
    try:
        while True:
            report=native_call('lampac-accounts',node=node)
            rows=report['lampac_accounts']
            ui._plain_heading('👥 Пользователи и коды Lampac')
            if rows:
                if not print_lampac_accounts(rows,node):
                    ui.message('Коды недоступны','Проверьте связь с нодой и откройте список заново.')
                    return
            else:native.print('Сохранённых кодов нет.')
            answer=code_choice(native,rows,True)
            if answer=='0':return
            if answer.upper()=='A':
                date=ui.input('Новый код Lampac','Действует до YYYY-MM-DD (UTC)')
                if not valid_expiry(date):ui.message('Неверная дата','Введите существующую дату в формате ГГГГ-ММ-ДД.');continue
                if ui.yesno('Добавить код','Lampac кратковременно перезапустится. Прежние коды сохранятся.',yes='Добавить',no='Отмена'):
                    native_call('lampac-account-create',{'expires':date+'T23:59:59+00:00'},node,confirmed=True)
                continue
            if not answer.isascii() or not answer.isdecimal() or len(answer)>8 or not 1<=int(answer)<=len(rows):
                native.print('Введите номер из списка или A для добавления кода.');continue
            row=rows[int(answer)-1]
            # Re-read before any operation; a changed list is never indexed again.
            current=native_call('lampac-accounts',node=node)
            selected=next((r for r in current['lampac_accounts'] if r['id']==row['id']),None)
            if selected is None:continue
            ui._plain_heading('🔐 Доступ Lampac')
            native.reveal_lampac_code(row['id'],node)
            if console.cursor_enabled():native.prompt('Enter — управление кодом · M — главное: ')
            try:choice=ui.menu('Доступ Lampac','Действует до: '+selected['expires'][:10]+'\nСостояние: '+('🟢 действует' if selected['active'] else '⚪ истёк / отключён'),[('expires','📅 Изменить срок доступа'),('delete','🗑 Удалить код')])
            except original.Cancelled:continue
            if choice=='expires':
                date=ui.input('Срок доступа','Действует до YYYY-MM-DD (UTC)',selected['expires'][:10])
                if not valid_expiry(date):ui.message('Неверная дата','Введите существующую дату в формате ГГГГ-ММ-ДД.');continue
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
    def clients(ui):
        role=json.loads(Path('/etc/dkbox2/management.json').read_text())
        if role.get('role')!='primary':
            ui.message('DNS клиентов','Откройте «Пользователи и подписки» в меню координатора'+(' '+role['primary'].upper() if role.get('primary') else '')+'.')
        else:native.client_dns_menu()
    class DNSUI(TerminalUI):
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
    os.environ['DKBOX_MENU_REPORT_NODE']=node or ''
    try:
        with bindings(DNS_STATUS=Path(__file__).with_name('original-dns-report.py'),
                      dns_settings_menu=lambda ui:native.dns_settings_menu(node),
                      dns_access_menu=lambda ui:native.doh_devices_menu(node),
                      dns_system_menu=lambda ui:native.system_dns_menu(node),
                      dns_xray_menu=lambda ui:native.xray_dns_menu(node),
                      dns_client_trial_menu=clients):
            original.dns_menu(DNSUI())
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

def menu_guard_command(*args):
    # The imported dialogs assume complete plans. Reject an incompatible
    # Guard response before showing a confirmation or requesting changes.
    report=guard_command(*args)
    def lines(key):
        value=report.get(key)
        return isinstance(value,list) and all(isinstance(v,str) for v in value)
    def present(key):
        return isinstance(report.get(key),str) and bool(report[key].strip())
    if args[:2]==('exceptions','--plan'):
        if (not present('address') or not isinstance(report.get('ban_state_complete'),bool)
                or not isinstance(report.get('limitation'),str)
                or not all(lines(k) for k in ('policy_diff','remaining_trust_sources','existing_fail2ban_bans'))
                or (report.get('config_diff') and not lines('config_diff'))
                or (report.get('can_apply_safely') and not present('plan_id'))):
            raise RuntimeError('Guard прислал неполный план исключения. Адрес не изменён.')
    elif args[:2]==('ssh-port','plan'):
        if not (present('plan_id') and lines('changes') and report['changes'] and present('rollback')):
            raise RuntimeError('Guard прислал неполный план. Проверьте состояние SSH в диагностике.')
    return report


def guard_peers(ui):
    import management_ui as native
    nodes=native.peer_nodes()
    if not nodes:
        ui.message('Guard','Нет подключённых нод для удалённого управления.')
        return
    try:
        node=ui.menu('🛡 Guard на другой ноде','Выберите сервер для просмотра защиты.',
                     [(n,console.node_label(n)) for n in nodes],cancel='Назад')
    except original.Cancelled:
        return
    if node in nodes:guard(node)


def guard_web_check(ui):
    """Run a local probe without changing the saved automatic audit result."""
    bundle=Path(__file__).with_name('dkbox-guard.py')
    if bundle.is_file() and bundle.with_name('guard-web-probe.py').is_file():
        # A staged menu can carry the matching read-only verifier before an upgrade.
        def verify():
            result=subprocess.run([sys.executable,'-B',str(bundle),'web-probe'],capture_output=True,text=True,timeout=25)
            if result.returncode:raise RuntimeError('Локальная проверка не завершена.')
            return json.loads(result.stdout)
        try:
            value=console.waiting_call(verify,'Проверяю веб-блокировку')
        except (ValueError,OSError,subprocess.TimeoutExpired) as error:
            raise RuntimeError('Нет ответа от локальной проверки Guard.') from error
    else:
        host=original.public_service_domain(load_state('/etc/dkbox2/management.json'))
        value=guard_command('web-probe','--host',host)
    if value.get('verified') is True:
        lines=['✅ Блокировка сработала',
               'Заблокированный адрес · HTTP '+str(value['banned_http_status']),
               'Контрольный адрес · HTTP '+str(value['control_http_status'])]
    else:
        lines=['⚠ Блокировка не подтверждена',str(value.get('reason') or 'Нет данных')]
    lines.append('Проверка локальная. Правила и результат фоновой проверки сохранены без изменений.')
    ui.message('🛡 Проверка сайта','\n'.join(lines))


def guard(node=None):
    import management_ui as native
    if node:
        if not re.fullmatch('[a-z][a-z0-9-]{0,20}',node):raise ValueError('Некорректная нода')
        native.run_visible(['ssh','-t','-o','BatchMode=yes','-o','ConnectTimeout=10','-F','/etc/dkbox2/peers/ssh_config','dkbox2-'+node,'guard-menu'])
        return
    from dns_guard_summary import summary as dns_summary
    from media_guard_menu import summary as media_summary
    original_home_summary=original.guard_home_summary
    original_status_details=original.guard_security_home
    original_dashboard=original.guard_dashboard_menu
    def dashboard(ui,report,hours,items):
        labels={
            'overview':'📊 Состояние защиты и последние проверки',
            'groups':'🔍 Попытки входа по SSH и веб-атаки',
            'blocked':'⛔ Заблокированные адреса и подсети',
            'history':'📋 История событий и решений',
            'sources':'🌐 Внешние списки угроз',
            'settings':'⚙ Настройки SSH, веб-защиты и исключений',
            'rules':'📐 Правила блокировки и сроки',
            'diagnostics':'🩺 Проверить работу Guard',
            'live':'▶ Следить за событиями',
            'refresh':'🔄 Обновить сводку сейчас',
            'period':'📅 Период сводки',
            'nodes':'🌍 Guard на другой ноде',
        }
        items=[(key,labels.get(key,label)) for key,label in items]
        choice,value=guard_pages(original_dashboard,ui,report,hours,items+[('media_auth','🔐 Защита входа Lampac / TorrServer')])
        if choice=='media_auth':
            native.run_visible(['python3','/opt/dkbox2/scripts/media_guard_menu.py'])
            return 'refresh',value
        return choice,value
    try:
        with bindings(STATE=Path('/etc/dkbox2/management.json'),
                      NODE_JOB_MANAGER=Path('/opt/dkbox2/scripts/management_jobs.py'),
                      guard_command=menu_guard_command,load=load_state,
                      guard_nodes_menu=guard_peers,guard_run_web_test=guard_web_check,
                      guard_dashboard_menu=dashboard,
                      guard_home_summary=lambda report:original_home_summary(report)+'\n\n'+dns_summary()+'\n'+media_summary(),
                      guard_security_home=lambda report:original_status_details(report)+'\n\n'+dns_summary()+'\n'+media_summary()):
            original.guard_menu(TerminalUI())
    except original.MainMenu:raise native.MainMenu()
    except original.Cancelled:return
    finally:native.console.entered()

if __name__=='__main__':
    if sys.argv[1:]!=['guard']:raise SystemExit('Unknown menu')
    if not sys.stdin.isatty() or not sys.stdout.isatty():raise SystemExit('Interactive menu required')
    import management_ui as native
    try:guard()
    except (native.MainMenu,original.MainMenu,original.Cancelled):pass
