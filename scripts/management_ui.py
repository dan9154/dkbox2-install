"""Compact native operator UI, shared by local and forced SSH consoles."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import re
import functools
from management_control import execute, SERVICES
import operator_console as console
print=console.output
import menu_workspace as workspace
_menu_rows=[]
_section=''
_section_heading=''
_section_node=None
_focus={}

class RefreshSection(Exception):pass

def menu(text):
    _menu_rows.extend(text.splitlines())

def record_option(key,label):
    # A name may contain a newline or another number. Never parse it as a menu.
    _menu_rows.append((str(key),console.clean_label(label) or 'Без названия'))


def action_prompt():
    """Direct, predictable navigation: one level per section, no hidden groups.

    Display numbers are contiguous for the current node, while returning the
    original action key to preserve all backend handlers and permissions.
    """
    raw_lines=list(_menu_rows)
    _menu_rows.clear()
    entries=[]
    seen=set()
    records=False
    for raw in raw_lines:
        if isinstance(raw,tuple):
            records=True
            key,label=raw
            if key in seen:raise ValueError('Повторяющийся пункт меню: '+key)
            seen.add(key)
            entries.append(('option',key,label))
            continue
        # Some older menus put two numbered actions on one visual line.
        parts=re.split(r'(?:\s+·\s+|\s{2,})(?=(?:\d+|[A-Z])\.\s)',raw)
        for part in parts:
            match=re.match(r'^\s*(\d+|[A-Z])\.\s+(.+)$',part)
            if match:
                key,label=match.groups()
                label=console.clean_label(label)
                if key in ('0','M','R','S'):continue
                if key in seen:raise ValueError('Повторяющийся пункт меню: '+key)
                seen.add(key)
                entries.append(('option',key,label))
            elif part.strip():
                entries.append(('heading',None,part.strip()))
    numbered={}
    letters={}
    displayed=[]
    counter=0
    for kind,key,label in entries:
        if kind=='heading':
            displayed.append(('heading','',label))
        elif key.isdigit():
            counter+=1
            shown=str(counter)
            numbered[shown]=key
            displayed.append(('option',shown,label))
        else:
            letters[key]=key
            displayed.append(('option',key,label))
    if not numbered and not letters:
        console.output('В разделе нет доступных команд.')
        return '0'
    if console.cursor_enabled():
        options=[(shown,label) for kind,shown,label in displayed if kind=='option']
        shortcuts=set(letters)|{'R'}
        if _section in workspace.SOURCES:shortcuts.add('S')
        def summary():
            lines=[]
            workspace.overview(_section,_section_node,rpc,lines.append,details=True)
            return '\n'.join(lines)
        guide=workspace.guides(_section,displayed,numbered) if not records else {}
        # Remember only navigation hubs, never forms, dynamic user records or confirmations.
        remember=_section in ('main','routing_menu','cascades_home','warp_home','dns_home_menu',
                              'services_hub','nodes_hub','system_hub','system_menu')
        identity=(_section,_section_node,tuple(options)) if remember else None
        answer=console.cursor(_section_heading,options,cancel='Выход' if _section=='main' else 'Назад',
                              shortcuts=shortcuts,summary=summary if 'S' in shortcuts else None,
                              guide=guide,initial=_focus.get(identity))
        if remember:
            if answer in ('0','M'):_focus.pop(identity,None)
            elif answer in numbered or answer in letters:_focus[identity]=answer
        console.entered()
        if answer=='M':raise MainMenu()
        if answer=='R':raise RefreshSection()
        return numbered.get(answer,answer)
    # Record selectors already paginate and search their complete catalogue.
    browser=console.ActionBrowser(displayed,enabled=not records)
    redraw=False
    while True:
        rows=browser.current()
        if redraw:
            console.entered()
            console.heading(_section_heading)
            redraw=False
        browser.draw(console.original_ui(),rows,'Выход' if _section=='main' else 'Назад')
        try: raw=input(console.paint('1;33','Номер или слово: ' if browser.enabled else 'Пункт: ')).strip()
        except EOFError:return '0'
        answer=raw.upper()
        console.entered()
        if answer in ('M','М','MENU','МЕНЮ'):raise MainMenu()
        if answer=='R' or (not browser.enabled and answer=='ОБНОВИТЬ'):raise RefreshSection()
        if answer=='S' or (not browser.enabled and answer in ('СТАТУС','СОСТОЯНИЕ')):
            if _section in workspace.SOURCES:workspace.overview(_section,_section_node,rpc,print,details=True)
            else:console.output('Для этого экрана отдельной сводки нет.')
            continue
        if answer=='0' and not browser.query:return '0'
        if answer=='Ф' and 'A' in letters:answer='A'
        if answer in browser.visible:
            if answer in numbered:return numbered[answer]
            if answer in letters:return letters[answer]
        if browser.enabled:
            redraw=browser.navigate(raw)
            continue
        console.output('Выберите номер из списка.')



class MainMenu(Exception):pass
class CancelForm(Exception):pass


def prompt(label='Пункт: '):
    if label=='Пункт: ' and _menu_rows:return action_prompt()
    if console.cursor_enabled() and label.startswith('1 — '):
        # Older shortcuts are explicit choices. Never infer a command from
        # printed data such as a username, code or remote service output.
        pair=re.split(r'(?:;| ·) 2 — ',label[4:],maxsplit=1)
        pair[-1]=re.split(r'(?:;| ·) (?:0 |Enter )',pair[-1])[0].rstrip(': ')
        result=console.cursor(_section_heading,[(str(i),v) for i,v in enumerate(pair,1)],
                              initial='0' if len(pair)==1 or pair[0]=='продолжить' else '1',search=False)
        console.entered()
        if result=='M':raise MainMenu()
        return result
    value=input(console.paint('1;33',label)).strip()
    console.entered()
    if value.lower() in ('m','м','menu','меню'):raise MainMenu()
    if label!='Пункт: ' and value.casefold() in ('q','назад','отмена'):raise CancelForm()
    return value


def field(label,default=None):
    """Required human input; Enter keeps an explicit default, 0/Q cancel."""
    while True:
        value=prompt(label+(f' [Enter: {default}]' if default is not None else '')+' · 0 — назад: ')
        if value=='0':raise CancelForm()
        if not value and default is not None:return str(default)
        if value:return value
        print('Введите значение или 0, чтобы вернуться. Изменения ещё не применены.')


def named_id(label,used=(),prefix=''):
    from user_provisioning import friendly_login
    name=field(label)
    # Storage identifiers stay private implementation details; Russian labels
    # are transliterated consistently with user/service account creation.
    existing=[str(v).removeprefix(prefix) for v in used]
    value=friendly_login(name,existing)
    if not value[0].isalpha():value=friendly_login('n-'+value,existing)
    value=prefix+value
    print('Название: '+name+' · имя в системе: '+value)
    return value


def yes_no(label,default=None):
    question=re.split(r'\s*1\s*[—.-]\s*да\b',label,flags=re.I)[0].strip()
    question=re.sub(r'\s+да/нет:?\s*$','',question,flags=re.I).rstrip(': ')
    if console.cursor_enabled():
        answer=console.cursor(question,[('1','Да'),('2','Нет')],initial='1' if default else '2',search=False)
        console.entered()
        if answer=='M':raise MainMenu()
        if answer=='0':raise CancelForm()
        return answer=='1'
    while True:
        value=prompt(question+' 1 — да · 2 — нет'+(' · Enter — '+('да' if default else 'нет') if default is not None else '')+' · 0 — назад: ').lower()
        if value=='0':raise CancelForm()
        if not value and default is not None:return default
        if value in ('да','yes','y','1'):return True
        if value in ('нет','no','n','2'):return False
        print('Введите да или нет. 0 — назад. Изменения ещё не применены.')


def confirm_operation(label='Применить изменение',queue=False):
    if console.cursor_enabled():
        options=[('1','Подтвердить сейчас')]
        if queue:options.append(('2','В очередь · выполнить в фоне'))
        answer=console.cursor(label+'?',options,cancel='Отменить',initial='0',search=False)
        console.entered()
        if answer=='M':raise MainMenu()
        if answer=='2':return 'queue'
        return answer=='1'
    while True:
        value=prompt(label+'? 1 — подтвердить'+(' · 2 — в очередь' if queue else '')+' · 0 — отменить: ').strip().casefold()
        if value in ('1','да'):return True
        if value=='2' and queue:return 'queue'
        if value in ('0','нет'):return False
        if not value:
            print('Действие ожидает выбора: 1 — подтвердить, 0 — отменить.');continue
        print('Неверный ответ. Выберите 1 или 0. Изменение ещё не применено.')


def number(label,default=None):
    while True:
        value=prompt(label+(f' [Enter: {default}]' if default is not None else '')+' · Q — назад: ')
        if not value and default is not None:value=str(default)
        try:result=int(value)
        except ValueError:
            print('Введите целое число. M — главное меню.');continue
        bounds=re.search(r'(\d+)[–—](\d+)',label)
        if bounds and not int(bounds[1])<=result<=int(bounds[2]):
            print('Допустимо от '+bounds[1]+' до '+bounds[2]+'.');continue
        return result


def title(text,root=False,section=None,node=None):
    global _section,_section_heading,_section_node
    _menu_rows.clear();_section=section or '';_section_heading=text;_section_node=node
    def home():raise MainMenu()
    try:console.heading(text,root=root,on_home=home)
    except (EOFError,KeyboardInterrupt):
        if root:raise SystemExit(0)
        raise
    if section and (root or os.getenv('DKBOX_MENU_SHOW_STATUS')=='1'):
        workspace.overview(section,node,rpc,print)


def run_visible(args,**kwargs):
    # Interactive children keep their own terminal; output must remain visible.
    # Use the same UI version as the parent, including in an isolated preview.
    child_menu=args[:1]==['python3'] and len(args)>1 and args[1] in (
        '/opt/dkbox2/scripts/manage-peers.py','/opt/dkbox2/scripts/owner_access.py',
        '/opt/dkbox2/scripts/media_guard_menu.py')
    if child_menu:
        args=[args[0],str(Path(__file__).with_name(Path(args[1]).name)),*args[2:]]
    result=subprocess.run(args,**kwargs)
    if child_menu:
        if result.returncode==42:raise MainMenu()
        if not result.returncode and console.cursor_enabled():
            console.entered()
            return result
    console.mark_output()
    if result.returncode:print('❌ Команда завершилась с ошибкой. Код:',result.returncode)
    return result


def menu_section(function):
    @functools.wraps(function)
    def run(*args,**kwargs):
        while True:
            try:return function(*args,**kwargs)
            except RefreshSection:continue
            except CancelForm:
                print('Ввод отменён. Возврат в раздел.');continue
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:
                message=str(error)
                if re.search('[А-Яа-яЁё]',message) and len(message)<=200:
                    print('❌ Операция не завершена: '+message)
                else:print('❌ Операция не завершена. Проверьте ввод и состояние ноды; подробности есть в журнале службы.')
                print('Возврат в этот раздел. Изменение автоматически не повторяется.')
                prompt('Enter — вернуться в раздел · M — главное: ')
    return run


def show(result,action=None):
    if action in ('client-dns-set','client-dns-reset','client-dns-accept','client-dns-rollback') and result and result.get('requires_confirmation'):
        labels={'client-dns-set':'Изменить DNS подписки','client-dns-reset':'Вернуть базовый DNS подписки',
                'client-dns-accept':'Сохранить проверенные настройки DNS','client-dns-rollback':'Вернуть прежние настройки DNS'}
        print('📝 '+labels[action])
        if action in ('client-dns-reset','client-dns-rollback'):
            print('При изменении настроек перезапустится служба подписок. Xray продолжит работать.')
        return
    if action in ('youtube-set','youtube-cascade-set') and result.get('token'):
        mode=result.get('params',{}).get('mode')
        label={'ru':'выход в интернет с '+exit_node(result.get('display_node')),
               'relay':'передать следующей ноде','inherit':'как в общем режиме'}
        print('Только выбранный каскад' if action=='youtube-cascade-set' else 'Общий маршрут каскадов')
        print('YouTube · '+label[mode])
        print('Применение потребует перезапуска Xray.')
        return
    if action=='routing-service-save' and result.get('token'):
        from route_library import show_value
        before=result['detail']['before']
        after=result['detail']['after']
        if before and after:
            print('Категория · '+before['name']+(' → '+after['name'] if before['name']!=after['name'] else ''))
            print('Адресов · '+str(len(before['values']))+' → '+str(len(after['values'])))
        else:
            print(('Создать · ' if after else 'Удалить · ')+(after or before)['name'])
        for label,row,other in [('Убрать',before,after),('Добавить',after,before)]:
            if row:
                for value in row['values']:
                    if not other or value not in other['values']:
                        print('  '+label+' · '+show_value(value))
        print('Изменится только библиотека сервисов. Маршруты и подписки останутся прежними.')
        return
    if action in ('client-route-apply','routing-add','routing-edit') and result.get('token'):
        category=result.get('detail',{}).get('category')
        if category:
            from route_menu import summary
            print(summary(category))
    if action in ('routing-add','routing-edit','routing-remove') and result.get('token'):
        print('🧭 Серверное правило · проверка Xray пройдена')
        for note in result['detail'].get('advice',[]):print('⚠ '+note)
        for field,label in (('before','Было'),('after','Будет')):
            row=result['detail'].get(field)
            if row:
                direction=row.get('channel') or route_label(row['destination'],result.get('display_node'))
                print(label+' · № '+str(row['index']+1)+' · '+direction)
                if row.get('regional_exception'):
                    print('🔓 Исключение из блокировки РФ для совпавшего трафика. Локальные сети защищены.')
                print((row.get('network') or 'TCP и UDP')+' · '+str(row.get('port') or 'все порты')+' · '+('учётных записей Xray '+str(row['users']) if row.get('users') else 'все подключения Xray'))
                from route_menu import item_label
                print(', '.join(map(item_label,row['domain'] or row['ip'])))
            elif field=='after':print('Правило будет удалено.')
        if result['detail'].get('restart_peer'):
            print('⚠ Будет создан отдельный канал. Xray перезапустится сначала на '+result['detail']['restart_peer'].upper()+', затем на входной ноде. Возможен краткий обрыв.')
            print('Канал сохранится для следующих правил даже после удаления последнего правила.')
        else:print('⚠ Применение перезапустит Xray этой ноды. При ошибке запуска восстановится прежняя конфигурация.')
        return
    if action=='client-route-apply' and result.get('token'):
        for note in result.get('detail',{}).get('advice',[]):print('⚠ '+note)
        print('Синтаксис правил проверен Xray. Изменения вступят в силу после обновления JSON-подписки. Перезапуска нет.')
        return
    if action=='app-bypass-apply' and result.get('token'):
        print('Изменится только обход приложений. Предыдущий список можно вернуть через меню.')
        return
    if action=='warp-apply' and result.get('token'):
        print('⚠ Применение затронет отдельный тестовый WARP этой ноды. Возможен перерыв его тестовых подключений.')
        print('Будут сохранены прежние настройки, проверена конфигурация и фактический выход. При ошибке — откат.');return
    if action=='warp-apply' and result.get('output'):
        try:receipt=json.loads(result['output'])
        except (ValueError,TypeError):receipt=None
        if isinstance(receipt,dict) and 'rollback_verified' in receipt:
            if receipt.get('applied'):print('✅ Тестовый WARP обновлён, выход проверен.')
            elif receipt.get('rollback_verified'):print('↩ Изменение не прошло проверку. Прежние настройки возвращены, выход проверен.')
            else:print('❌ Изменение не принято. Восстановление выхода не подтверждено; нужна диагностика.')
            print('Операция: '+receipt['operation']);return
    if action=='warp-draft' and result.get('token'):
        print('📝 Будет сохранён показанный черновик WARP. Прежний черновик сохраняется в резервной копии.')
        print('Действующие настройки, подключения и службы не изменятся.');return
    if action=='warp-draft' and result.get('ok'):
        print('✅ Черновик WARP сохранён. К действующим подключениям он не применён.');return
    if action=='youtube-status' and isinstance(result,dict) and result.get('ok'):
        try:status=json.loads(result['output'])
        except (KeyError,TypeError,ValueError):status=None
        if isinstance(status,dict):
            if not status.get('supported'):
                if 'only to a Russian cascade entry' in str(status.get('reason','')):
                    print('Маршрут YouTube для каскадов на этой ноде недоступен. Настройка выполняется на входной RU.')
                else:print('❌ Не удалось определить маршрут YouTube в серверных правилах. Изменение не выполняйте до проверки конфигурации.')
                return
            mode={'ru':'выход в интернет с '+exit_node(result.get('display_node')),'relay':'передать следующей ноде'}.get(status.get('mode'))
            if mode is None:
                print('❌ Не удалось определить текущий маршрут YouTube. Проверьте серверные правила.');return
            print('Общий маршрут YouTube · '+mode)
            locked=sum(bool(r.get('warp_locked')) for r in status.get('cascades',[]))
            if locked:print('Отдельно управляются через WARP или пересекаются с его правилами:',locked)
            if status.get('global_locked'):print('Общее переключение ограничено правилами WARP. Откройте «YouTube в каскадах» → «Один каскад».')
            print('Каскадных маршрутов: '+str(status.get('cascade_route_count','неизвестно')))
            exceptions=sum(r.get('override')!='inherit' for r in status.get('cascades',[]))
            if exceptions:print('Индивидуально настроено: '+str(exceptions)+' · см. «Один каскад».')
            print('Прямые подключения сохраняют свой выход. Остальные правила и исключения не менялись.');return
    if action=='youtube-plan' and isinstance(result,dict) and result.get('ok'):
        try:plan=json.loads(result['output'])
        except (KeyError,TypeError,ValueError):plan=None
        if isinstance(plan,dict) and isinstance(plan.get('after'),dict):
            mode={'ru':'выход в интернет с '+exit_node(result.get('display_node')),'relay':'передать следующей ноде'}.get(plan['after'].get('mode'))
            if mode:
                print('План: YouTube в каскадах → '+mode)
                print('Каскадных маршрутов: '+str(plan['after'].get('cascade_route_count','неизвестно')))
                exceptions=sum(r.get('override')!='inherit' for r in plan['after'].get('cascades',[]))
                if exceptions:print('Индивидуальные маршруты сохраняются: '+str(exceptions)+'.')
                print('Конфигурация Xray проверена.' if plan.get('core_validated') else '❌ Проверка конфигурации Xray не подтверждена.')
                print('Потребуется короткий перезапуск Xray.' if plan.get('xray_restart_required') else 'Изменений нет; перезапуск Xray не нужен.')
                print('Прямые подключения, пользователи и подписки сохраняются.');return
    if action=='youtube-cascade-plan' and isinstance(result,dict) and result.get('ok'):
        try:plan=json.loads(result['output'])
        except (KeyError,TypeError,ValueError):plan=None
        if isinstance(plan,dict) and isinstance(plan.get('after'),dict):
            row=next((r for r in plan['after'].get('cascades',[]) if r['id']==plan.get('cascade')),None)
            if row:
                names={'ru':'выход в интернет с '+exit_node(result.get('display_node')),'relay':'передать следующей ноде','inherit':'как в общем режиме'}
                print('План для выбранного каскада: '+names[row['override']])
                print('Маршрут YouTube по правилам: '+names[row['effective']])
                print('Остальные каскады и прямые подключения сохраняют свои маршруты.')
                print('Конфигурация Xray проверена.' if plan.get('core_validated') else '❌ Проверка конфигурации Xray не подтверждена.')
                print('Потребуется короткий перезапуск Xray.' if plan.get('xray_restart_required') else 'Изменений нет; перезапуск не нужен.');return
    if action=='youtube-cascade-set' and isinstance(result,dict) and result.get('ok'):
        try:applied=json.loads(result['output'])
        except (KeyError,TypeError,ValueError):applied=None
        if isinstance(applied,dict) and applied.get('verified'):
            print('✅ Маршрут выбранного каскада '+('применён и проверен.' if applied.get('changed') else 'уже установлен.'))
            if applied.get('transaction'):print('Копия и запись операции:',applied['transaction'])
            return
    if isinstance(result,dict) and (result.get("requires_confirmation") or ("output" in result and not result.get("ok"))):
        console.render(result,action);return
    if isinstance(result,dict) and 'output' in result:
        try:diagnostic=json.loads(result['output'])
        except (TypeError,ValueError):diagnostic=None
        if result.get('ok'):
            import report_cards
            if action in ('chain-create','chain-remove','chain-accept','chain-recover',
                          'relay-create','relay-remove','relay-accept','relay-recover') and isinstance(diagnostic,dict):
                from cascade_menu import describe_result
                if describe_result(sys.modules[__name__],diagnostic):return
            if action=='services' and isinstance(result['output'],str) and 'Id=' in result['output']:
                report_cards.report(sys.modules[__name__],'📋 Службы и таймеры',workspace.service_lines(result['output'],True))
                return
            if action=='client-dns-plan' and isinstance(diagnostic,dict) and 'policy' in diagnostic:
                scope=diagnostic['policy']
                if scope.get('nodes'):
                    print('Свои ноды · '+' → '.join(n['id'].upper() for n in scope['nodes']))
                print(('Резервные DoH' if scope.get('nodes') else 'Публичные DoH')+' · '+' → '.join(scope['providers']))
                print('Таймаут одного источника · '+str(scope['timeout_ms'])+' мс')
                print('Проверено профилей · '+str(diagnostic['profiles_checked']))
                return
            if action in ('client-dns-set','client-dns-reset','client-dns-accept','client-dns-rollback') and isinstance(diagnostic,dict):
                if diagnostic.get('changed') is False:print('Настройки уже действуют. Изменений нет.');return
                state=diagnostic.get('state')
                if state=='awaiting_acceptance':
                    print('⏳ Обновите подписку и проверьте DNS на устройстве. За 5 минут выберите «Подтвердить проверку на телефоне», иначе вернутся прежние настройки.')
                    return
                if state=='committed':print('✅ Настройки DNS уже подтверждены.');return
                if state=='rolled_back':print('↩ Возвращены прежние настройки DNS подписки.');return
            if action=='journal':
                report_cards.report(sys.modules[__name__],'📋 Журнал службы · до 60 строк',
                                    result['output'].splitlines() or ['Записей нет.'])
                return
            if report_cards.diagnostic(sys.modules[__name__],action,diagnostic):return
        if isinstance(diagnostic,dict) and diagnostic.get('system_dns_probe'):
            print(('✅' if diagnostic['ok'] else '❌')+' Системный DNS: '+diagnostic['domain'])
            print('Проверено: '+diagnostic['checked_at'])
            print('Ответ: '+(', '.join(diagnostic['addresses']) or 'не получен'))
            print('Проверен системный механизм разрешения имён; он может использовать кеш.')
            return
        if action and action.startswith('user-services-') and isinstance(diagnostic,dict) and diagnostic.get('applied'):
            print('✅ '+('Доступ связан с пользователем' if diagnostic['linked'] else 'Связь с карточкой убрана'))
            print('Сервис: '+diagnostic['service']+' · '+console.node_label(diagnostic['node']))
            print('Коды, пароли и настройки службы не изменены.');return
        if isinstance(diagnostic,dict) and 'subscriber_dns' in diagnostic:
            states={'committed':'выдан и проверен','preparing':'выдаётся','publishing':'публикуется','recovering':'восстановление','recovery_needed':'нужна повторная связь с нодой','rolled_back':'выдача отменена','revoked':'отозван'}
            for row in diagnostic['subscriber_dns']:
                print(' ·',row['user'],'·',states.get(row['state'],row['state']),'·',', '.join(row['nodes']))
                if row['needs_recovery']:print('   Не подтверждены:',', '.join(row['needs_recovery']))
            if not diagnostic['subscriber_dns']:print('Новых управляемых личных DNS-ключей пока нет.')
            print('Прежние ключи защищены:',', '.join(diagnostic['legacy_keys']) or 'нет')
            return
        if isinstance(diagnostic,dict) and 'lampac_accounts' in diagnostic:
            print('Доступ:', 'по коду' if diagnostic['closed'] else 'открытая маскировка')
            for row in diagnostic['lampac_accounts']:print(' ·',row['label'],'·', 'действует' if row['active'] else 'истёк / заблокирован','· до',row['expires'])
            print('Коды скрыты. Выберите «Показать выбранный код» в этом разделе.');return
        if isinstance(diagnostic,dict) and 'global_mode' in diagnostic and isinstance(diagnostic.get('rules'),list):
            print('Общий режим:',console.scalar(diagnostic['global_mode']))
            for rule in diagnostic['rules']:
                print(' ·',rule.get('name',rule['id']),'·',console.scalar(rule.get('mode','—')),'·',str(rule.get('events','—'))+' событий / '+str(rule.get('window_seconds','—'))+' с','·',console.scalar(rule.get('scope','—')))
            print('Порог правила и фактический исполнитель проверяются раздельно; настройки не снимают исключения управления.');return
        if isinstance(diagnostic,dict) and 'installed_through_coordinator' in diagnostic:
            if not diagnostic['installed_through_coordinator']:print('На этой ноде нет журнала нового установщика. Это не ошибка службы и не повод переустанавливать ноду.')
            else:
                states={'pending':'ожидает','running':'выполняется / после обрыва требует проверки','complete':'завершён','failed':'ошибка'}
                print('Установка:',console.scalar(diagnostic['state']))
                for i,s in enumerate(diagnostic['stages'],1):print(str(i)+'.',s['script'],'·',states.get(s['state'],s['state']))
                print('Подробные журналы закрыты и находятся на ноде. Автоматический повтор незавершённых этапов запрещён.')
            return
        if isinstance(diagnostic,dict) and 'completed' in diagnostic and 'backup' in diagnostic and 'service' in diagnostic:
            print(('✅ Выполнено и проверено' if diagnostic['completed'] else '❌ Операция не прошла проверку')+' · '+diagnostic['service'])
            print('Операция:',diagnostic['id'],'· копия:',diagnostic['backup'])
            if diagnostic.get('service_recovered'):print('Служба восстановлена с прежней неизменённой конфигурацией.')
            elif not diagnostic['completed']:print('Нужна диагностика службы; автоматического повторения нет.')
            return
        if isinstance(diagnostic,dict) and 'stamp' in diagnostic and 'short_interruption' in diagnostic:
            print(diagnostic['label'],'·',diagnostic['service'])
            print('Сейчас:',diagnostic['active_before'],'· перед операцией создаётся резервная копия.')
            print('Краткий перерыв работы службы возможен.' if diagnostic['short_interruption'] else 'Применяется плавное перечитывание без остановки службы.')
            print('Конфигурация и пользователи не изменяются.');return
        if isinstance(diagnostic,dict) and 'checked_at' in diagnostic and 'ok' in diagnostic and 'checks' not in diagnostic and ('local_doh' in diagnostic or 'dot_tls' in diagnostic):
            print(('✅ DNS отвечает' if diagnostic['ok'] else '❌ Проверка DNS не прошла')+' · '+str(diagnostic['checked_at']))
            print('DoH:', 'проверен' if diagnostic.get('local_doh') else 'не подтверждён','· DoT/TLS:','проверен' if diagnostic.get('dot_tls') else 'не подтверждён')
            if diagnostic.get('error_type'):print('Ошибка:',diagnostic['error_type'])
            return
        if result.get('ok'):
            try:payload=json.loads(result['output'])
            except (TypeError,ValueError):payload=None
            if isinstance(payload,list) and all(isinstance(u,dict) and 'profiles' in u for u in payload):
                if not payload:print('Пользователей пока нет.')
                for u in payload:
                    print(('🟢' if u['enabled'] else '⚪'),u['name'],'·',u['id'],'· подключений:',len(u['profiles']))
                return
            if isinstance(payload,dict) and isinstance(payload.get('modules'),list) and all('effective_mode' in m for m in payload['modules']):
                print('Профиль:',payload.get('profile','—'),'· общий режим:',console.scalar(payload.get('mode','—')))
                for m in payload['modules']:
                    print(' ·',m['title'],'('+m['id']+')',console.scalar(m['configured_mode']),'→',console.scalar(m['effective_mode']))
                    if 'managed_rules' in m:print('   Правила:',', '.join(k+': '+str(v) for k,v in m['managed_rules'].items()))
                return
            if isinstance(payload,dict) and 'modules' in payload and isinstance(payload['modules'],list) and all('key' in m and 'healthy' in m for m in payload['modules']):
                for m in payload['modules']:
                    print(('🟢' if m['enabled'] else '⚪'),m['label'],'·',m['key'],'·',('проверен' if m['healthy'] else 'нужна проверка'))
                return
            if isinstance(payload,dict) and 'inbounds' in payload and 'outbounds' in payload:
                print('Входы:')
                for row in payload['inbounds']:
                    print(f"  {row['tag']} · {row['listen']}:{row['port']} · {row['transport']} / {row['security']} · клиентов {row['clients']} · определение домена {'вкл' if row['sniffing'] else 'выкл'}")
                print('Выходы и каскадные соединения:')
                for row in payload['outbounds']:
                    peers=', '.join(f"{p['address']}:{p['port']}" for p in row['peers'])
                    print(f"  {row['tag']} · {row['protocol']} / {row['transport']} · {peers} · mux {'вкл' if row['mux_enabled'] else 'выкл'}")
                print('Автоматический выбор выходов:')
                for row in payload['balancers']:print(' ',row['tag'],'·',', '.join(row.get('selector',[])),'→ резерв',row.get('fallbackTag','—'))
                print('Правил:',payload['routing_rules'],'· журнал:',payload['log_level'])
                print('DNS:',', '.join(p['endpoint'] for p in payload['dns']));return
        console.render(result,action)
    else:console.render(result,action)


def send_request(request,node=None):
    if not node:return console.waiting_call(lambda:execute(request),'Выполняю операцию' if request.get('phase')=='apply' else 'Получаю данные')
    if not re.fullmatch('[a-z][a-z0-9-]{0,20}',node):raise ValueError('Некорректная нода')
    deadline={'warp-install-apply':1230,'doh-devices':15}.get(request.get('action'),390)
    p=console.waiting_call(lambda:subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=10','-F','/etc/dkbox2/peers/ssh_config','dkbox2-'+node,'control'],input=json.dumps(request),text=True,capture_output=True,timeout=deadline),'Связь с '+node.upper())
    if p.returncode:raise RuntimeError('Нода недоступна или отказала в операции')
    return json.loads(p.stdout)


def rpc(action,params=None,node=None,mutation=False,display=True):
    def send(request):return send_request(request,node)
    request={'action':action,'params':params or {}} if action!='history' else {'action':action}
    if mutation:
        request['phase']='preview';preview=send(request)
        if action in ('routing-add','routing-edit','routing-remove','youtube-set','youtube-cascade-set'):preview=dict(preview,display_node=node)
        if not preview.get('token'):
            show(preview,action)
            return
        confirmed=False
        try:
            try:show(preview,action)
            except (KeyError,IndexError,TypeError,AttributeError,ValueError):
                print('⚠ Не удалось прочитать изменения. Проверьте ответ ноды в истории операций.')
                return
            confirmed=confirm_operation(queue=True) if node else confirm_operation()
        finally:
            if not confirmed:
                try:
                    cancelled=send({'action':'operation-cancel','token':preview['token']})
                    if cancelled.get('state')=='cancelled':print('Изменение отменено до выполнения.')
                    else:print('⚠ Отмена не подтверждена. Проверьте историю операций; повторять применение нельзя.')
                except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
                    print('⚠ Нет подтверждения отмены от ноды. Проверьте историю операций.')
        if not confirmed:return
        if confirmed=='queue':
            import management_jobs as jobs
            queued=None
            try:
                queued=jobs.record_preview(node,action,params or {},preview)
                jobs.approve(queued['id'])
            except Exception:
                if queued:jobs.cancel(queued['id'])
                send({'action':'operation-cancel','token':preview['token']})
                raise
            print('✅ Команда в очереди. Результат в разделе «Ноды и управление → Очередь и результаты команд».')
            if action in ('routing-add','routing-edit'):return {'queued':True}
            return
        request.update(phase='apply',token=preview['token'])
    result=send(request)
    if display:show(dict(result,display_node=node) if action in ('youtube-status','youtube-plan','youtube-cascade-plan') else result,action)
    return result


def read_payload(action,params=None,node=None):
    result=rpc(action,params,node=node,display=False)
    if not result or not result.get('ok'):show(result or {'ok':False,'output':'Ответ не получен'},action);return None
    try:return json.loads(result['output'])
    except (ValueError,TypeError):
        print('❌ Ответ службы не соответствует ожидаемому формату. Операция не продолжена.');return None


def select_items(heading,items,multiple=False,selected=(),actions=None,intro=None,*,local_search=True):
    from menu_selection import select
    return select(sys.modules[__name__],heading,items,multiple,selected,actions,intro,local_search=local_search)



def choose_providers():
    names=[('cloudflare','Cloudflare'),('google','Google'),('quad9','Quad9'),('adguard','AdGuard'),('controld','Control D'),('dnssb','DNS.SB')]
    while True:
        selected=select_items('Публичные DoH · минимум два',[{'id':k,'label':v} for k,v in names],True,['cloudflare','google','quad9'])
        if selected is None:return None
        if len(selected)<2:print('Нужны хотя бы два независимых источника.');continue
        return order_items('Порядок резервов',[{'id':k,'label':dict(names)[k]} for k in selected])


def order_items(heading,items):
    remaining=list(items);ordered=[]
    while remaining:
        names={r['id']:r['label'] for r in items}
        identifier=select_items(heading,remaining,intro='Новый порядок: '+(' → '.join(names[i] for i in ordered) or 'выберите первый источник'))
        if identifier is None:return None
        ordered.append(identifier);remaining=[r for r in remaining if r['id']!=identifier]
    return ordered


def reveal_service_access(kind,identifier,node=None):
    patterns={'doh-device':r'device_[a-z][a-z0-9_-]{0,40}','torrserver':r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}','mtproto':r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}'}
    if kind not in patterns or not re.fullmatch(patterns[kind],identifier):raise ValueError('Некорректный идентификатор доступа')
    if not console.interactive():raise ValueError('Личные данные доступны только в терминале администратора')
    print('🔑 Личные данные ниже. В очередь команд они не записываются.')
    commands={'doh-device':['manage-doh-devices.py','access','--id'], 'torrserver':['manage-torrserver-native.py','credentials','--account'], 'mtproto':['manage-mtproto-native.py','url','--account']}
    if node:run_visible(['ssh','-t','-o','BatchMode=yes','-o','ConnectTimeout=10','-F','/etc/dkbox2/peers/ssh_config','dkbox2-'+node,kind+'-access '+identifier])
    else:
        script,*args=commands[kind];run_visible(['python3','/opt/dkbox2/scripts/'+script,*args,identifier])


def reveal_lampac_code(identifier,node=None):
    if not re.fullmatch('[a-f0-9]{24}',identifier):raise ValueError('Некорректный идентификатор кода')
    if not console.interactive():raise ValueError('Код показывается только в интерактивном терминале администратора')
    print('🔑 Личный код будет показан ниже. В журнал операций он не записывается.')
    if node:
        run_visible(['ssh','-t','-o','BatchMode=yes','-o','ConnectTimeout=10','-F','/etc/dkbox2/peers/ssh_config','dkbox2-'+node,'lampac-code '+identifier])
    else:run_visible(['python3','/opt/dkbox2/scripts/manage-lampac-accounts.py','code','--id',identifier])


def choose_lampac_code(node=None):
    data=read_payload('lampac-accounts',node=node)
    if data is None:return
    if not data['lampac_accounts']:
        print('На этой ноде кодов нет. Открытая маскировка не требует кода.');return
    selected=select_items('🔑 Какой код показать · '+console.node_label(node),[{'id':r['id'],'label':r['label']+' · '+('действует' if r['active'] else 'истёк / отключён')+' · до '+r['expires'][:10]} for r in data['lampac_accounts']])
    if selected is not None:reveal_lampac_code(selected,node)


@menu_section
def lampac_hub(codes_only=False):
    role=json.loads(Path('/etc/dkbox2/management.json').read_text())
    if role.get('role')!='primary':
        if codes_only:choose_lampac_code()
        else:lampac_menu()
        return
    while True:
        rows=[]
        for node in [role['node']]+[n for n in peer_nodes() if n!=role['node']]:
            target=None if node==role['node'] else node
            data=read_payload('lampac-access-status',node=target)
            if data is None:rows.append({'id':node,'label':console.node_label(node)+' · нет связи'});continue
            rows.append({'id':node,'label':console.node_label(node)+' · '+('закрыт' if data['enabled'] else 'открытая маскировка')+' · кодов '+str(data['users'])})
        selected=select_items('🔑 Коды Lampac · выберите ноду' if codes_only else '📺 Lampac · все ноды',rows)
        if selected is None:return
        target=None if selected==role['node'] else selected
        if codes_only:choose_lampac_code(target)
        else:lampac_menu(target)


@menu_section
def lampac_menu(node=None):
    from original_menu_bridge import lampac
    return lampac(node)


@menu_section
def native_lampac_maintenance_menu(node=None):
    while True:
        title('📺 Lampac · '+console.node_label(node),section='lampac_menu',node=node)
        menu('1. Модули и проверка маршрутов\n2. Изменить набор модулей\n3. Режим доступа и число кодов\n4. Закрыть по существующим кодам\n5. Открыть только маскировку\n6. Встроенный TorrServer: состояние\n7. Размер кеша TorrServer\n8. Перезапустить Lampac и TorrServer\n9. Коды доступа Lampac\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':rpc('lampac-status',node=node)
        elif c=='2':
            access=read_payload('lampac-access-status',node=node)
            if access is None:continue
            if not access['enabled']:
                print('Это открытая маскировка. Дополнительные модули отключены. Для их настройки сначала закройте доступ по существующим кодам.');continue
            data=read_payload('lampac-status',node=node)
            if data is None:continue
            rows=data['modules']
            selected=select_items('📺 Выберите модули',[{'id':m['key'],'label':m['label']} for m in rows],True,[m['key'] for m in rows if m['enabled']])
            if selected is not None:rpc('lampac-modules',{'enabled':selected},node,True)
        elif c=='3':rpc('lampac-access-status',node=node)
        elif c in ('4','5'):
            if c=='4':
                accounts=read_payload('lampac-accounts',node=node)
                if accounts is None:continue
                if not any(row['active'] for row in accounts['lampac_accounts']):
                    print('Нет действующего кода для закрытого доступа. Сначала откройте «Коды доступа Lampac» и создайте код. Режим сайта не изменён.');continue
            else:print('Сайт станет открытой маскировкой: дополнительные модули отключатся, существующие коды сохранятся.')
            rpc('lampac-access',{'enabled':c=='4'},node,True)
        elif c=='6':rpc('embedded-ts-status',node=node)
        elif c=='7':
            current=read_payload('embedded-ts-status',node=node)
            if not current:continue
            if not current['enabled']:
                print('Встроенный TorrServer выключен. Кеш настраивается после включения модуля в закрытом Lampac.');continue
            rpc('embedded-ts-cache',{'mb':number('Кеш в МБ (32–65536): ')},node,True)
        elif c=='8':rpc('embedded-ts-restart',node=node,mutation=True)
        elif c=='9':lampac_accounts_menu(node)


@menu_section
def standalone_ts_menu(node=None):
    current=read_payload('standalone-ts-status',node=node)
    if current is None:return
    if current.get('installed') is False:
        print('Отдельный TorrServer здесь не установлен. Встроенный находится в разделе Lampac.');return
    while True:
        title('🎞 Отдельный TorrServer · '+console.node_label(node),section='standalone_ts_menu',node=node)
        menu('1. 📊 Кеш и пользователи\n2. ⚙️ Кеш и время отключения\n3. ➕ Создать доступ\n4. 🗑️ Удалить доступ\n5. 🕘 История и восстановление\n6. 🔑 Показать логин и пароль\n7. 🎬 Просмотр и остановка торрентов\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':
            data=read_payload('standalone-ts-status',node=node)
            if data:
                print('Кеш:',data['cache_mib'],'МБ · Отключение:',data['disconnect_seconds'],'сек')
                for user in data['accounts']:print(' ·',user['id'],'· владелец' if user['owner'] else '')
        elif c=='2':
            data=read_payload('standalone-ts-status',node=node)
            if data is None:continue
            params={'mb':number('Кеш (32–65536 МБ): ',data['cache_mib']),'disconnect':number('Отключение (30–3600 сек): ',data['disconnect_seconds'])}
            plan=read_payload('standalone-ts-plan',params,node)
            if not plan:continue
            print('Настройки сбросят текущие загрузки TorrServer. VPN и Lampac не перезапускаются.')
            rpc('standalone-ts-apply',{**params,'stamp':plan['stamp']},node,True)
        elif c=='3':
            data=read_payload('standalone-ts-status',node=node)
            if data is None:continue
            account=named_id('Имя владельца доступа', [r['id'] for r in data['accounts']])
            print('TorrServer перезапустится; текущие просмотры будут прерваны. VPN не меняется.')
            rpc('standalone-ts-create',{'account':account},node,True)
        elif c in ('4','6'):
            data=read_payload('standalone-ts-status',node=node)
            if not data:continue
            rows=[u for u in data['accounts'] if c=='6' or not u['owner']]
            name=select_items('Доступ',[{'id':r['id'],'label':r['id']} for r in rows])
            if name is None:continue
            if c=='4':
                print('TorrServer перезапустится; выбранный доступ будет отозван.')
                rpc('standalone-ts-delete',{'account':name},node,True)
            else:reveal_service_access('torrserver',name,node)
        elif c=='5':
            rows=read_payload('standalone-ts-history',node=node)
            if rows is None:continue
            for i,row in enumerate(rows,1):
                print(f"№{i} · {console.scalar(row['kind'])} · {console.scalar(row['state'])} · …{row['operation'][-8:]}")
            pending=[{'id':r['operation'],'label':f"№{i} · {console.scalar(r['kind'])} · …{r['operation'][-8:]}"}
                     for i,r in enumerate(rows,1) if r['state']=='prepared']
            if not pending:
                print('Операций, ожидающих восстановления, нет.')
                continue
            operation=select_items('Восстановить операцию TorrServer',pending)
            if operation is not None:rpc('standalone-ts-recover',{'operation':operation},node,True)
        elif c=='7':
            data=read_payload('standalone-ts-torrents',node=node)
            if data is None:continue
            states={0:'добавлен',1:'получение данных',2:'предзагрузка',3:'работает',4:'закрыт',5:'сохранён'}
            rows=data['torrents']
            if not rows:print('Список торрентов пуст.');continue
            print('Свежий список. Дата добавления не означает последний просмотр.')
            for row in rows[:30]:print(row['hash'][:12],states.get(row['state'],'неизвестно'),row['label'])
            if len(rows)>30:print('Показаны первые 30 из',len(rows),'; выбор ниже поддерживает поиск.')
            if prompt('1 — остановить выбранную загрузку; 0 — назад: ')!='1':continue
            key=select_items('Остановить загрузку',[{'id':r['hash'],'label':r['label']+' · '+r['hash'][:12]} for r in rows if r['can_stop']])
            if key is None:continue
            plan=read_payload('standalone-ts-drop-plan',{'hash':key},node)
            if plan:
                print('Выбранный просмотр прервётся. Запись останется; клиент может запустить её снова. Восстановить прежний поток автоматически нельзя.')
                rpc('standalone-ts-drop',{'hash':key,'stamp':plan['stamp']},node,True)


@menu_section
def mtproto_ingress_menu(node=None):
    while True:
        title('✉ Telegram · подключение к 443',section='mtproto_ingress_menu',node=node)
        print('Нужны отдельное имя маскировки, его сертификат, модуль Nginx stream и включённая тестовая запись Telegram. Xray не перестраивается.')
        menu('1. Проверить готовность и план\n2. Применить с откатом через 5 минут\n3. Подтвердить внешнюю проверку\n4. Вернуть прежний маршрут\n5. Состояние операций\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c in ('1','2'):
            plan=read_payload('mtproto-ingress-plan',node=node)
            if plan is None:continue
            show(plan)
            if c=='2':rpc('mtproto-ingress-apply',{'stamp':plan['stamp']},node,True)
        elif c in ('3','4','5'):
            state=read_payload('mtproto-ingress-status',node=node)
            if state is None:continue
            for i,row in enumerate(state['operations'],1):
                print(f"№{i} · {console.scalar(row['state'])} · …{row['operation'][-8:]}")
            if c=='5':continue
            available=[{'id':r['operation'],'label':f"№{i} · {console.scalar(r['state'])} · …{r['operation'][-8:]}"}
                       for i,r in enumerate(state['operations'],1)
                       if r['state']=='awaiting_acceptance' or c=='4' and r['state']=='applying']
            operation=select_items('Telegram · подтвердить подключение' if c=='3' else 'Telegram · вернуть прежние настройки',available)
            if operation is None:continue
            params={'operation':operation}
            if c=='3':
                print('С другого устройства должны пройти VPN-трафик и настоящее подключение Telegram на 443. Открытия сайта недостаточно.')
                print('Подтверждая следующий план, вы подтверждаете обе внешние проверки.')
                params['external_verified']=True
            rpc('mtproto-ingress-'+('accept' if c=='3' else 'rollback'),params,node,True)


@menu_section
def mtproto_menu(node=None):
    while True:
        title('✉ Telegram · '+console.node_label(node),section='mtproto_menu',node=node)
        installed=read_payload('mtproto-status',node=node)
        if installed is None:return
        if not installed['installed']:
            print('Telegram на этой ноде не установлен. Доступы отсутствуют.');menu('0. Назад · M. Главное меню')
            if prompt()=='0':return
            continue
        menu('1. Служба, учётные записи и трафик\n2. Создать отключённую запись\n3. Включить\n4. Отключить\n5. Удалить отключённую запись\n6. История и восстановление\n7. Подключить к 443 / восстановить маршрут')
        menu('8. Показать личную / временную тестовую ссылку')
        menu('9. Проверить связь с Telegram через порт 443')
        menu('0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='7':mtproto_ingress_menu(node);continue
        if c=='6':
            data=read_payload('mtproto-history',node=node)
            if data is None:continue
            pending=[]
            for number,row in enumerate(data['operations'],1):
                label=f"Изменение №{number} · {console.scalar(row['state'])} · …{row['operation'][-8:]}"
                print(label)
                if row['state']=='prepared':pending.append({'id':row['operation'],'label':label})
            if not pending:print('Незавершённых операций в последних 50 записях нет.');continue
            operation=select_items('Восстановить предыдущую конфигурацию',pending)
            if operation is not None:rpc('mtproto-recover',{'operation':operation},node,True)
            continue
        if c not in ('1','2','3','4','5','8','9'):continue
        data=read_payload('mtproto-status',node=node)
        if data is None:continue
        if not data['installed']:
            print('Отдельная служба MTProto на этой ноде не установлена.');continue
        print('Проверено:',data['checked_at'],'· локальная служба; это не внешний тест подключения.')
        for row in data['accounts']:
            metrics=row.get('metrics',{})
            print(' ·',row['id'],'·','🟢 включён' if row['enabled'] else '⚪ отключён','· соединений:',metrics.get('connections','нет измерения'))
        if c=='1':continue
        if c=='2':
            account=named_id('Имя владельца Telegram-доступа',[r['id'] for r in data['accounts']])
        else:
            rows=[r for r in data['accounts'] if (c!='3' or not r['enabled']) and (c!='4' or r['enabled'] and not r['owner']) and (c!='5' or not r['enabled'] and not r['owner']) and (c not in ('8','9') or r['enabled'])]
            account=select_items('Выберите учётную запись Telegram',[{'id':r['id'],'label':r['id']} for r in rows])
            if account is None:continue
        if c=='8':
            reveal_service_access('mtproto',account,node);continue
        if c=='9':
            print('Запрос с этой ноды через её публичный IPv4:443; доступность с телефона проверяется отдельно.')
            rpc('mtproto-check',{'account':account},node);continue
        print('Изменится только учётная запись Telegram. VPN-пользователи и Xray не изменяются.')
        rpc('mtproto-'+{'2':'create','3':'enable','4':'disable','5':'delete'}[c],{'account':account},node,True)


@menu_section
def lampac_accounts_menu(node=None):
    from original_menu_bridge import lampac_codes
    return lampac_codes(node)


@menu_section
def native_lampac_accounts_maintenance_menu(node=None):
    while True:
        title('🔑 Коды Lampac · '+console.node_label(node),section='lampac_accounts_menu',node=node)
        menu('1. Список без раскрытия кодов\n2. Создать код\n3. Изменить срок\n4. Отозвать код')
        menu('5. Показать выбранный код')
        menu('0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':rpc('lampac-accounts',node=node);continue
        if c not in ('2','3','4','5'):continue
        params={}
        if c!='2':
            data=read_payload('lampac-accounts',node=node)
            if data is None:continue
            selected=select_items('Выберите код',[{'id':r['id'],'label':r['label']+' · до '+r['expires']} for r in data['lampac_accounts']])
            if selected is None:continue
            params['id']=selected
        if c=='5':
            reveal_lampac_code(params['id'],node);continue
        if c in ('2','3'):
            date=prompt('Последний день доступа YYYY-MM-DD (UTC): ')
            if date=='0':continue
            from original_menu_bridge import valid_expiry
            if not valid_expiry(date):
                print('Введите существующую дату в формате ГГГГ-ММ-ДД.')
                continue
            params['expires']=date+'T23:59:59+00:00'
        print('Изменится только выбранный код; Lampac будет перезапущен. VPN и его пользователи не изменяются.')
        rpc('lampac-account-'+{'2':'create','3':'expires','4':'delete'}[c],params,node,True)


def peer_nodes(path=Path('/etc/dkbox2/peers/ssh_config')):
    if not path.exists():return []
    nodes=[]
    for line in path.read_text().splitlines():
        tokens=line.split('#',1)[0].split()
        if tokens and tokens[0].lower()=='host':
            for name in tokens[1:]:
                if re.fullmatch('dkbox2-[a-z][a-z0-9-]{0,20}',name):nodes.append(name[7:])
    return list(dict.fromkeys(nodes))


@menu_section
def central_menu():
    while True:
        nodes=peer_nodes()
        selected=select_items('🌍 Ноды · выберите сервер для управления',[{'id':n,'label':console.node_label(n)} for n in nodes],actions={'A':'Зарегистрировать ноду','D':'Вывод ноды и восстановление'})
        if selected is None:return
        if selected=='@D':
            from node_retirement_menu import view
            view(sys.modules[__name__]);continue
        if selected=='@A':
            run_visible(['python3','/opt/dkbox2/scripts/manage-peers.py','wizard']);continue
        node=selected
        while True:
            title('🌐 Нода · '+console.node_label(node),section='central_menu',node=node)
            menu('ПОДКЛЮЧЕНИЯ И ЗАЩИТА\n1. 👥 Пользователи всех нод\n2. Подключения VLESS\n3. 🧭 Маршруты и обход VPN\n4. Guard · защита\n5. Настройки DNS\n\nСЕРВИСЫ\n6. Lampac · модули и доступ\n8. Отдельный TorrServer\n9. Telegram-прокси\n\nОБСЛУЖИВАНИЕ\n10. 🖥 Система и диагностика\n11. Диагностика ноды\n12. Обслуживание и геобазы\n13. Резервные копии\n14. История операций\n15. Полное меню ноды\n16. ☁ WARP\n17. 📦 Установить сервисы\n0. Назад · M. Главное меню')
            c=prompt()
            if c=='0':break
            if c=='1':users_menu()
            elif c=='2':vpn_menu(node)
            elif c=='3':routing_menu(node)
            elif c=='4':guard_menu(node)
            elif c=='5':dns_home_menu(node)
            elif c=='6':lampac_menu(node)
            elif c=='8':standalone_ts_menu(node)
            elif c=='9':mtproto_menu(node)
            elif c=='10':system_menu(node)
            elif c=='11':rpc('node-health',node=node)
            elif c=='12':maintenance_menu(node)
            elif c=='13':backup_menu(node)
            elif c=='14':history_menu(node)
            elif c=='16':warp_menu(node)
            elif c=='17':
                from service_install_menu import view
                view(sys.modules[__name__],node)
            elif c=='15':run_visible(['ssh','-t','-F','/etc/dkbox2/peers/ssh_config','dkbox2-'+node,'menu'])



@menu_section
def guard_menu(node=None):
    from original_menu_bridge import guard
    return guard(node)


@menu_section
def native_guard_maintenance_menu(node=None):
    while True:
        title('🛡 Guard · '+console.node_label(node),section='guard_menu',node=node)
        menu('1. Общая сводка\n2. Фактическое состояние защиты\n3. Блокировки\n4. Правила\n5. Исключения управления\n6. Найти IP\n7. Настроить защиту SSH\n8. Настроить защиту сайта\n9. События по IP\n10. Статистика\n11. Источники списков\n12. Изменить исключение\n13. Снять блокировку\n14. Настроить правило\n15. Готовность защиты\n16. Профиль и модули политики\n17. Управление источниками списков\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='16':guard_policy_menu(node);continue
        if c=='17':guard_sources_menu(node);continue
        if c in ('1','2','3','4','5'):rpc({'1':'guard-overview','2':'guard-status','3':'guard-blocks','4':'guard-rules','5':'guard-exceptions'}[c],node=node)
        elif c=='6':rpc('guard-address',{'ip':field('IP')},node)
        elif c=='9':rpc('guard-events',{'hours':number('За сколько часов (1–168): '),'address':prompt('IP (пусто — все): ')},node)
        elif c in ('10','11','15'):rpc({'10':'guard-statistics','11':'guard-sources','15':'guard-readiness'}[c],node=node)
        elif c in ('12','13'):
            kind='exception' if c=='12' else 'release';params={'ip':field('IP')}
            if c=='12':params['enabled']=yes_no('Добавить исключение? «Нет» уберёт его.')
            result=rpc('guard-'+kind+'-plan',params,node)
            if not result or not result.get('ok'):continue
            native=json.loads(result['output'])
            if not native.get('plan_id'):print('Нет безопасного плана применения; см. причину выше.');continue
            rpc('guard-'+kind+'-apply',{**params,'plan_id':native['plan_id']},node,True)
        elif c=='14':guard_rules_menu(node)
        elif c in ('7','8'):
            kind='ssh' if c=='7' else 'web'
            params={'attempts':number('Событий до блокировки (2–100): '),
                    'window':number('Окно наблюдения, секунд (30–86400): '),
                    'duration':number('Срок блокировки, секунд (60–2592000): '),
                    'incremental':yes_no('Увеличивать срок повторных блокировок? да/нет: ')}
            result=rpc('guard-'+kind+'-plan',params,node)
            if not result or not result.get('ok'):continue
            native=json.loads(result['output'])
            if not native.get('plan_id'):print('Guard не выдал план применения.');continue
            rpc('guard-'+kind+'-apply',{**params,'plan_id':native['plan_id']},node,True)


@menu_section
def guard_policy_menu(node=None):
    while True:
        title('🛡 Политика Guard · '+console.node_label(node),section='guard_policy_menu',node=node)
        print('Профиль задаёт режимы модулей; firewall и Fail2Ban проверяются отдельно.')
        menu('1. Текущий профиль и модули\n2. Сменить профиль\n3. Настроить модуль\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':rpc('guard-modules',node=node)
        elif c=='2':
            names=[('audit','Наблюдение'),('cautious','Осторожный'),('balanced','Сбалансированный'),('strict','Строгий'),('custom','Собственные настройки'),('emergency-off','Выключить модули политики')]
            name=select_items('Выберите профиль',[{'id':k,'label':v} for k,v in names])
            if name is not None:rpc('guard-profile-set',{'profile':name},node,True)
        elif c=='3':
            data=read_payload('guard-modules',node=node)
            if not data:continue
            module=select_items('Выберите модуль',[{'id':m['id'],'label':m.get('title',m['id'])+' · '+console.scalar(m['effective_mode'])} for m in data['modules']])
            if module is None:continue
            mode=select_items('Режим модуля',[{'id':k,'label':v} for k,v in [('inherit','Из профиля'),('off','Выключен'),('learn','Обучение'),('observe','Наблюдение'),('soft','Мягкий'),('strict','Строгий')]])
            if mode is not None:rpc('guard-module-set',{'id':module,'mode':mode},node,True)


@menu_section
def guard_rules_menu(node=None):
    while True:
        title('🛡 Правила Guard · '+console.node_label(node),section='guard_rules_menu',node=node)
        menu('1. Правила и режимы\n2. Изменить правило\n3. Проверить на прошлых событиях без применения\n4. Создать собственное выключенное правило\n5. Удалить своё выключенное правило\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':rpc('guard-rules',node=node);continue
        if c=='4':
            data=read_payload('guard-rule-catalog',node=node)
            if not data:continue
            selected=select_items('Тип события',data['templates'])
            if selected is None:continue
            template=next(t for t in data['templates'] if t['id']==selected)
            print('Правило создаётся выключенным. Блокировки начнутся только после отдельного включения и проверки.')
            params={'template':selected,'name':field('Название'),'events':number('Порог событий (1–100000): ',template['events']),'window':number('Окно в секундах (1–86400): ',template['window'])}
            rpc('guard-rule-create',params,node,True);continue
        if c not in ('2','3','5'):continue
        data=read_payload('guard-rules',node=node)
        if not data:continue
        rules=[r for r in data['rules'] if c!='5' or r.get('template') and r.get('mode')=='off']
        selected=select_items('Выберите правило',[{'id':r['id'],'label':r.get('name',r['id'])+' · '+console.scalar(r.get('mode','—'))} for r in rules])
        if selected is None:continue
        rule=next(r for r in rules if r['id']==selected)
        if c=='5':rpc('guard-rule-delete',{'id':selected},node,True);continue
        if c=='3':rpc('guard-rule-preview',{'id':selected,'hours':number('За сколько часов (1–168): ',24)},node);continue
        mode=select_items('Режим',[{'id':k,'label':v} for k,v in [('off','Выключено'),('observe','Наблюдение'),('block','Блокировка')]])
        if mode is None:continue
        params={'id':selected,'mode':mode,'events':number('Порог событий (1–100000): ',rule['events']),'window':number('Окно, секунд (1–86400): ',rule['window_seconds'])}
        if yes_no('Изменить срок бана и ступени повторов? да/нет: '):
            params['seconds']=number('Первый бан, секунд (1–2592000): ');params['repeats']=[int(v) for v in prompt('Сроки повторов по возрастанию через пробел; Enter — без усиления · Q — назад: ').split()]
        print('Изменение не должно наказывать за старые события. Неподдерживаемые настройки исполнителя будут отклонены самим Guard.')
        rpc('guard-rule-set',params,node,True)


@menu_section
def guard_sources_menu(node=None):
    while True:
        title('📚 Источники Guard · '+console.node_label(node),section='guard_sources_menu',node=node)
        menu('1. Состав и свежесть списков\n2. Включить или отключить источник\n3. Обновить включённые источники\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':rpc('guard-sources',node=node)
        elif c=='2':
            data=read_payload('guard-sources',node=node)
            if not data:continue
            identifier=select_items('Источник',[{'id':s['id'],'label':s['id']+' · '+('включён' if s['enabled'] else 'выключен')} for s in data['sources']])
            if identifier is None:continue
            source=next(s for s in data['sources'] if s['id']==identifier)
            print('При ошибке загрузки сохранится прежний набор списков и настройка источника.')
            rpc('guard-source-set',{'id':identifier,'enabled':not source['enabled']},node,True)
        elif c=='3':rpc('guard-lists-update',node=node,mutation=True)


@menu_section
def backup_menu(node=None):
    while True:
        title('💾 Резервные копии · '+console.node_label(node),section='backup_menu',node=node)
        menu('1. Список копий\n2. Создать и проверить копию\n3. Проверить существующую копию\n4. Восстановить конфигурацию DNS\n0. Назад · M. Главное меню')
        print('Архив содержит секреты и хранится только для root. Автоматическая замена SSH-ключей не выполняется.')
        c=prompt()
        if c=='0':return
        if c=='1':rpc('backup-list',node=node)
        elif c=='2':rpc('backup-create',node=node,mutation=True)
        elif c in ('3','4'):
            rows=read_payload('backup-list',node=node)
            if rows is None:continue
            identifier=select_items('💾 Выберите копию',[{'id':r['id'],'label':workspace.backup_name(r['id'])+' · '+str(round(r['bytes']/1048576,1))+' МБ'} for r in rows])
            if identifier is not None:rpc('backup-verify' if c=='3' else 'backup-restore-dns',{'id':identifier},node,c=='4')


@menu_section
def vpn_menu(node=None):
    import connection_menu
    connection_menu.cards(sys.modules[__name__],node)


@menu_section
def xray_settings_menu(node=None):
    while True:
        title('🔧 Диагностика и настройки Xray · '+console.node_label(node),section='xray_settings_menu',node=node)
        menu('1. Технические сведения по объектам\n2. Проверить конфигурацию\n3. Журнал\n4. Уровень журнала\n5. Определение доменов для маршрутизации\n6. Mux межсерверного выхода\n7. Доменные правила\n8. Версия и обновление Xray\n9. DNS серверного Xray\n10. Мастер подключений и каскадов\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':
            import connection_menu
            connection_menu.technical(sys.modules[__name__],node)
        elif c=='2':rpc('xray-check',node=node)
        elif c=='3':rpc('journal',{'service':'dkbox-xray'},node)
        elif c=='4':
            level=select_items('Уровень журнала',[{'id':k,'label':v} for k,v in [('none','Без журнала'),('error','Ошибки'),('warning','Предупреждения'),('info','Информация'),('debug','Отладка')]])
            if level:rpc('xray-log-level',{'level':level},node,True)
        elif c=='5':
            print('Изменение только определения доменов для правил; адрес назначения сохраняется.')
            data=read_payload('xray-settings',node=node)
            if data is None:continue
            rows=[r for r in data['inbounds'] if r.get('protocol')=='vless']
            tag=select_items('Вход · определение домена',[{'id':r['tag'],'label':r['transport']+' / '+r['security']+' · '+str(r['port'])+' · '+('вкл' if r['sniffing'] else 'выкл')} for r in rows])
            if tag is not None:rpc('xray-sniffing',{'tag':tag,'enabled':yes_no('Определять домен для правил на этом входе? да/нет',next(r['sniffing'] for r in rows if r['tag']==tag))},node,True)
        elif c=='6':
            print('Изменяет межсерверный выход. Vision TCP mux запрещён; у XHTTP собственный механизм.')
            data=read_payload('xray-settings',node=node)
            if data is None:continue
            rows=[r for r in data['outbounds'] if r['peers'] and r.get('protocol')=='vless' and (r.get('mux_supported') or r['mux_enabled'])]
            tag=select_items('Межсерверный выход',[{'id':r['tag'],'label':r['tag']+' · '+r['transport']+' · mux '+('вкл' if r['mux_enabled'] else 'выкл')} for r in rows],intro='Показаны выходы, где Mux поддерживается, либо уже включён и может быть отключён.')
            if tag is not None:
                row=next(r for r in rows if r['tag']==tag)
                if not row.get('mux_supported'):
                    print(row.get('mux_reason','Mux не поддерживается')+'. Доступно только отключение.');enabled=False
                else:enabled=yes_no('Объединять потоки через Mux на этом выходе? да/нет',row['mux_enabled'])
                concurrency=number('Параллельность (1–128): ',row.get('mux_concurrency') or 8) if enabled else max(1,min(128,row.get('mux_concurrency') or 8))
                rpc('xray-mux',{'tag':tag,'enabled':enabled,'concurrency':concurrency},node,True)
        elif c=='7':routing_menu(node)
        elif c=='8':core_menu(node)
        elif c=='9':xray_dns_menu(node)
        elif c=='10':connections_menu(node)


@menu_section
def connections_menu(node=None):
    while True:
        title('🧩 Подключения на существующих входах · '+console.node_label(node),section='connections_menu',node=node)
        menu('1. Доступные транспорты, выходы и незавершённые операции\n2. Создать прямое подключение или каскад\n3. Удалить созданное этим мастером\n4. Подтвердить проверенное изменение\n5. Откатить незавершённое изменение\n6. 🔀 Открыть мастер каскадов всех нод\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='6':
            if routing_role().get('role')=='secondary':
                import cluster_menu
                if not cluster_menu.CONFIG.is_file():
                    print('Мастер каскадов доступен после подключения ноды к общей консоли.')
                    continue
                cluster_menu.open_section('cascades')
            elif node is None:
                # The local profile browser has only a node lock. Acquire the
                # same coordinator guard as the home page before opening it.
                run_action(cascades_menu)
            else:
                # central_menu already holds the coordinator guard.
                cascades_menu()
            continue
        data=read_payload('connections-list',node=node)
        if data is None:continue
        if not data.get('publication_supported',True):print('На этой ноде доступен просмотр подключений. Чтобы публиковать изменения, сначала перенесите подписки со старой службы.')
        if c=='1':
            print('Транспорты:')
            for row in data['sources']:print(' ·',row['label'])
            print('Выходы:')
            for row in data['destinations']:print(' ·',row['label'])
            print('Ожидают проверки:')
            for row in data['pending']:print(' ·',row['id'],row['name'],row['state'])
        elif c=='2':
            if not data.get('publication_supported',True):continue
            if data['pending']:print('Сначала подтвердите или откатите незавершённое изменение.');continue
            source=select_items('Выберите входной транспорт',data['sources'])
            if source is None:continue
            destination=select_items('Куда направлять трафик',data['destinations'])
            if destination is None:continue
            params={'id':named_id('Название нового подключения',[r['id'] for r in data['managed']]),'source':source,'destination':destination}
            planned=rpc('connection-plan',params,node)
            if not planned or not planned.get('ok'):continue
            print('При применении перезапустятся Xray и подписка.\nНовый профиль появится у владельца; назначения пользователей не меняются.\nПроверьте подключение и обновление подписки, затем подтвердите здесь в течение 5 минут.\nБез подтверждения файлы и службы вернутся к прежнему состоянию.')
            rpc('connection-create',params,node,True)
        elif c=='3':
            name=select_items('Удаление только созданных мастером профилей',data['managed'])
            if name is None:continue
            print('Назначенный пользователю профиль удалить нельзя. Старые профили защищены.\nПосле удаления проверьте подписку и подтвердите операцию в течение 5 минут.')
            rpc('connection-remove',{'id':name},node,True)
        elif c in ('4','5'):
            token=select_items('Незавершённые операции',[{**r,'label':r['name']+' · '+console.scalar(r['action'])+' · '+console.scalar(r['state'])} for r in data['pending']])
            if token is None:continue
            if c=='4':
                print('Подтверждайте следующий план только после проверки подключения и обновления подписки с клиента.')
                rpc('connection-accept',{'transaction':token,'external_tested':True},node,True)
            else:rpc('connection-rollback',{'transaction':token},node,True)


@menu_section
def relay_menu():
    while True:
        title('🔀 Межсерверные каскады · координатор')
        data=read_payload('relay-list',{'peer':None})
        if data is None:return
        print('Ноды: '+', '.join(data['peers'])+' · операций '+str(len(data['operations'])))
        if not data['primary']:print('Откройте консоль координатора, чтобы создать каскад. Здесь можно принять служебный доступ для связи между нодами.');return
        entry=console.node_label(None)
        menu('1. Ноды и история\n2. Создать каскад · вход '+entry+' → выход по выбору\n3. Подтвердить каскад после проверки с устройства\n4. Восстановить операцию двух нод\n5. Удалить каскад из двух нод\n6. Создать цепочку с любым входом\n7. Подтвердить цепочку после теста\n8. Восстановить цепочку\n9. Удалить цепочку\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':
            print('Доступные ноды:',', '.join(data['peers']))
            for row in data['operations']:print(' ·',row['name'],row['peer'],row['intent'],row['state'])
        elif c=='2':
            peer=select_items('Выберите выходную ноду',[{'id':p,'label':p.upper()} for p in data['peers']])
            if peer is None:continue
            info=read_payload('relay-list',{'peer':peer})
            if info is None:continue
            source=select_items('Транспорт входа на координаторе',info['sources'])
            if source is None:continue
            target=select_items('Транспорт между нодами',info['exit']['sources'])
            if target is None:continue
            families=[{'id':'v4','label':'IPv4'}]
            if info['exit']['ipv6']:families += [{'id':'v6','label':'IPv6'},{'id':'auto','label':'AUTO: IPv6, при отказе IPv4'}]
            family=select_items('Семейство межсерверного соединения',families)
            if family is None:continue
            ipv6=None
            if family!='v4':
                ipv6=select_items('IPv6 выходной ноды',[{'id':a,'label':a} for a in info['exit']['ipv6']])
                if ipv6 is None:continue
            name=named_id('Название нового каскада',[r['id'] for r in data['managed']])
            print('Будет создан отдельный служебный доступ на выходной ноде и новый профиль на координаторе. Назначения пользователей сохранятся. Перезапустятся Xray на обеих нодах и служба подписок на координаторе. Проверьте профиль и прежнюю подписку. Подтвердите результат за 5 минут, иначе изменения отменятся.')
            rpc('relay-create',{'id':name,'peer':peer,'source':source,'exit_source':target,'family':family,'ipv6':ipv6},mutation=True)
        elif c in ('3','4'):
            rows=[{'id':r['operation'],'label':r['name']+' · '+console.scalar(r['intent'])+' · '+console.scalar(r['state'])} for r in data['operations'] if r['state'] not in ('committed','rolled_back','removed')]
            token=select_items('Незавершённая операция',rows)
            if token is None:continue
            params={'operation':token}
            if c=='3':
                print('Подтверждайте следующий план только после проверки нового каскада и прежних подписок с клиента.')
                params['external_tested']=True
            rpc('relay-accept' if c=='3' else 'relay-recover',params,mutation=True)
        elif c=='5':
            rows=data['managed']
            name=select_items('Каскад для удаления',rows)
            if name is None:continue
            print('Сначала снимите назначения пользователей. После удаления локального профиля подтвердите проверку подписки; только тогда будет отозван служебный доступ на выходной ноде.')
            rpc('relay-remove',{'id':name},mutation=True)
        elif c=='6':
            chain=read_payload('chain-list',{'node':None})
            if chain is None:continue
            entry=select_items('Первая нода цепочки',[{'id':n,'label':n.upper()} for n in chain['nodes']])
            if entry is None:continue
            info=read_payload('chain-list',{'node':entry})
            if info is None:continue
            source=select_items('Входной транспорт',[{'id':s['id'],'label':s['label']} for s in info['node']['sources']])
            if source is None:continue
            hops=[];used={entry}
            while len(used)<min(len(chain['nodes']),8):
                available=[n for n in chain['nodes'] if n not in used]
                peer=select_items('Следующая нода цепочки',[{'id':n,'label':n.upper()} for n in available])
                if peer is None:break
                remote=read_payload('chain-list',{'node':peer})
                if remote is None:break
                target=select_items('Транспорт до '+peer.upper(),[{'id':s['id'],'label':s['label']} for s in remote['relay']['sources']])
                if target is None:break
                families=[{'id':'v4','label':'IPv4'}]
                if remote['relay']['ipv6']:
                    if len(remote['relay']['ipv6'])==1:families[0]['label']='IPv4 · резерв IPv6'
                    families.append({'id':'v6','label':'IPv6 · резерв IPv4'})
                family=select_items('Адрес '+peer.upper(),families)
                if family is None:break
                ipv6=None
                if family=='v6':
                    ipv6=select_items('IPv6 '+peer.upper(),[{'id':a,'label':a} for a in remote['relay']['ipv6']])
                    if ipv6 is None:break
                hops.append({'node':peer,'source':target,'family':family,'ipv6':ipv6});used.add(peer)
                print('Путь: '+' → '.join(n.upper() for n in [entry]+[h['node'] for h in hops]))
                if len(used)>=min(len(chain['nodes']),8) or not yes_no('Добавить ещё одну ноду? да/нет',False):break
            if not hops:continue
            name=named_id('Название новой цепочки',[r['id'] for r in info['node']['managed']])
            spec={'name':name,'entry':entry,'source':source,'hops':hops}
            print('Профиль и подписка появятся на входной ноде '+entry.upper()+'. Будут выданы отдельные служебные доступы на следующих нодах. После внешней проверки подтвердите за 5 минут; иначе откат.')
            rpc('chain-create',{'spec':spec},mutation=True)
        elif c in ('7','8','9'):
            chain=read_payload('chain-list',{'node':None})
            if chain is None:continue
            if c=='9':
                rows=[r for r in chain['operations'] if r['intent']=='create' and r['state']=='committed']
                name=select_items('Цепочка для удаления',[{'id':r['name'],'label':' → '.join(n.upper() for n in r['nodes'])+' · '+r['name']} for r in rows])
                if name is not None:rpc('chain-remove',{'id':name},mutation=True)
                continue
            rows=[r for r in chain['operations'] if r['state'] not in ('committed','rolled_back','removed') or (c=='7' and r.get('assignment_state') in ('pending','needs_retry'))]
            token=select_items('Незавершённая цепочка',[{'id':r['operation'],'label':r['name']+' · '+console.scalar(r['state'])+(' · назначения требуют повтора' if r.get('assignment_state')=='needs_retry' else '')} for r in rows])
            if token is None:continue
            if c=='7':
                print('Подтверждайте только после проверки нового профиля и прежних подписок с внешнего клиента.')
                rpc('chain-accept',{'operation':token,'external_tested':True},mutation=True)
            else:rpc('chain-recover',{'operation':token},mutation=True)


@menu_section
def xray_dns_menu(node=None):
    while True:
        title('🌐 DNS серверного Xray · '+console.node_label(node),section='xray_dns_menu',node=node)
        print('Область: только DNS Xray. ОС и подписки настраиваются отдельно.')
        menu('1. Текущие источники\n2. Свой OxiDNS и публичные резервы\n3. Публичные DoH-источники\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':rpc('xray-dns-status',node=node)
        elif c in ('2','3'):
            names=choose_providers()
            if names is None:continue
            value=number('Таймаут источника, мс (500–10000): ',2000)
            print('Применение перезапустит Xray. Прежняя конфигурация сохраняется, при ошибке выполняется откат.')
            rpc('xray-dns-set',{'mode':'own' if c=='2' else 'public','providers':names,'timeout_ms':value},node,True)


@menu_section
def core_menu(node=None):
    while True:
        title('📦 Ядро Xray · '+console.node_label(node),section='core_menu',node=node)
        menu('1. Текущая версия и подготовленные обновления\n2. Скачать и проверить указанную версию Xray\n3. Установить подготовленную версию Xray\n4. Подтвердить после проверки с устройства\n5. Вернуть прежнюю версию до подтверждения\n0. Назад · M. Главное меню')
        print('Применение перезапускает Xray. Без подтверждения за 5 минут вернётся прежнее ядро.')
        c=prompt()
        if c=='0':return
        if c=='1':rpc('core-status',node=node)
        elif c=='2':rpc('core-prepare',{'version':field('Точная версия (например 26.11.9)')},node,True)
        elif c in ('3','4','5'):
            data=read_payload('core-status',node=node)
            if data is None:continue
            import time
            stages=[r for r in data['stages'] if (c=='3' and r['state']=='prepared' and r['created']+86400>time.time()) or (c=='4' and r['state']=='awaiting_acceptance' and r['deadline']>time.time()) or (c=='5' and r['state'] in ('applying','awaiting_acceptance'))]
            identifier=select_items('Доступные версии для этой операции',[{'id':r['id'],'label':r['version']+' · '+console.scalar(r['state'])} for r in stages])
            if identifier is None:continue
            params={'id':identifier}
            if c=='4':
                print('Подтверждайте следующий план только после проверки подключения и передачи данных с внешнего клиента.')
                params['external_tested']=True
            rpc({'3':'core-apply','4':'core-accept','5':'core-rollback'}[c],params,node,True)


@menu_section
def jobs_menu():
    import management_jobs as jobs
    while True:
        title('📬 Очередь и результаты команд',section='jobs_menu')
        print('Здесь видны команды, отправленные в очередь. Они выполняются даже после выхода из SSH.')
        listing=jobs.listing()
        pending=sum(r['state'] in ('prepared','queued','running','unknown') for r in listing)
        print(f'Показано команд · {len(listing)} · без результата · {pending}')
        if listing:
            row=listing[0]
            print('Последняя · '+row['node'].upper()+' · '+console.ACTION_NAMES.get(row['action'],row['action'])+' · '+console.scalar(row['state']))
        else:print('Очередь пуста. Обычные команды смотрите в истории операций.')
        menu('1. 🔄 Обновить список')
        unresolved=any(row['state'] in ('running','unknown') for row in listing)
        if unresolved:menu('2. 🔎 Сверить с журналом ноды')
        if any(row['state'] in ('prepared','queued') for row in listing):menu('3. ⏸ Отменить до запуска')
        if listing:menu('4. 📋 Команды и результаты')
        if unresolved:menu('5. ⛔ Отозвать команду без ответа')
        menu('0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c in ('2','3','4','5'):
            states={'2':('running','unknown'),'3':('prepared','queued'),'5':('running','unknown')}.get(c)
            rows=[r for r in jobs.listing() if states is None or r['state'] in states]
            task={'2':'Сверить результат','3':'Отменить задание','4':'Подробности результата','5':'Отозвать доставку'}[c]
            identifier=select_items(task+' · выберите задание',[{'id':r['id'],'label':r['node'].upper()+' · '+console.ACTION_NAMES.get(r['action'],r['action'])+' · '+console.scalar(r['state'])} for r in rows])
            if identifier is None:continue
            if c=='2':show(jobs.reconcile(identifier))
            elif c=='3':
                if confirm_operation('Отменить ещё не начатое задание'):
                    jobs.cancel(identifier);print('✅ Задание отменено до запуска.')
            elif c=='5':
                print('Отмена возможна, только если нода подтвердит, что обработчик ещё не запускался.\nУже запущенная или неопределённая операция останется на проверке; повторного применения не будет.')
                if confirm_operation('Отозвать доставку ещё не начатого задания'):show(jobs.cancel_delivery(identifier))
            else:
                row=next((x for x in jobs.listing() if x['id']==identifier),None)
                if row:
                    if row['result']:show(json.loads(row['result']),row['action'])
                    else:print('Состояние · '+console.scalar(row['state']))
                else:print('Команда уже не входит в последние 100 записей. Проверьте историю операций.')


@menu_section
def dns_settings_menu(node=None):
    groups={
        '1':('Источники DoH и резервы', [('1','1','Показать порядок и адреса'),('2','3','Изменить источник'),('3','4','Добавить DoH'),('4','5','Удалить DoH'),('5','6','Изменить порядок DoH')]),
        '2':('Кеш', [('1','1','Показать кеш'),('2','2','Размер и TTL'),('3','7','Кеш отрицательных ответов')]),
        '3':('Фильтры и журнал', [('1','1','Показать настройки'),('2','8','Фильтр рекламы'),('3','9','Российские домены'),('4','10','Уровень журнала')]),
    }
    group=None
    while True:
        title('🌐 OxiDNS · '+(groups[group][0] if group else console.node_label(node)),section='dns_settings_menu',node=node)
        if group:
            for position,_,label in groups[group][1]:menu(position+'. '+label)
            menu('0. К настройкам OxiDNS · M. Главное меню')
        else:
            menu('1. 🌍 Источники DoH и резервы\n2. ⚙ Кеш\n3. 🛡 Фильтры и журнал\n4. 🔑 Ключи устройств\n5. 📋 Исключения и списки\n6. 🩺 Проверить DoH и DoT сейчас\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':
            if group:group=None;continue
            return
        if not group:
            if c in groups:group=c;continue
            if c=='4':doh_devices_menu(node)
            elif c=='5':dns_rules_menu(node)
            elif c=='6':rpc('dns-health-now',node=node)
            continue
        c=next((action for position,action,_ in groups[group][1] if c==position),None)
        if c is None:continue
        if c=='1':
            data=read_payload('dns-settings',node=node)
            if data is None:continue
            if group=='1':
                print('Основной порядок DoH:')
                for position,tag in enumerate(data['doh_order'],1):
                    source=next((r for r in data['sources'] if r['tag']==tag),None)
                    print(str(position)+'. '+tag+' · '+(source['host'] if source else 'источник не найден'))
                for protocol,label in (('tls','Резерв DoT'),('udp','Резерв DNS/53'),('tcp','Резерв DNS/53')):
                    names=list(dict.fromkeys(r['tag'] for r in data['sources'] if r['protocol']==protocol))
                    if names:print(label+': '+', '.join(names))
            elif group=='2':
                cache=data.get('cache') or {}
                print('Размер: '+str(cache.get('size','неизвестно'))+' записей')
                print('Положительный TTL: до '+str(cache.get('max_positive_ttl','неизвестно'))+' с')
                print('Отрицательные ответы: '+('включены' if cache.get('cache_negative') else 'выключены'))
                if cache.get('cache_negative'):print('Их TTL: до '+str(cache.get('max_negative_ttl','неизвестно'))+' с')
            else:
                print('Рекламный фильтр: '+('включён' if data.get('ads_filter') else 'выключен'))
                print('Отдельный источник RU: '+('включён' if data.get('ru_selection') else 'выключен'))
                print('Журнал: '+str((data.get('log') or {}).get('level','неизвестно')))
        elif c=='2':
            data=read_payload('dns-settings',node=node)
            if data is None:continue
            cache=data.get('cache') or {}
            rpc('dns-cache',{'size':number('Записей в кеше (128–65536): ',cache.get('size')),'ttl':number('Максимальный TTL (30–86400 с): ',cache.get('max_positive_ttl'))},node,True)
        elif c in ('3','4'):
            data=read_payload('dns-settings',node=node)
            if data is None:continue
            sources=list({r['tag']:r for r in data['sources']}.values())
            tag=select_items('Изменить источник',[{'id':r['tag'],'label':r['host']+' · '+r['protocol']+' · '+r['tag']} for r in sources]) if c=='3' else named_id('Название нового DoH-источника',[r['tag'] for r in sources])
            if tag is None:continue
            source=next((r for r in sources if r['tag']==tag),{})
            primary=c=='4' or tag in data['doh_order']
            address=field('Адрес DoH (https://)' if primary else 'Адрес резервного DNS (https://, tls://, udp://, tcp://)')
            if primary and not address.startswith('https://'):
                print('Основная цепочка использует DoH. DoT и обычный DNS изменяются в резервных источниках.');continue
            rpc('dns-upstream' if c=='3' else 'dns-add-source',{'tag':tag,'address':address,'dial':field('IP для соединения с источником без DNS',source.get('dial'))},node,True)
        elif c=='5':
            data=read_payload('dns-settings',node=node)
            if data is None:continue
            if len(data['doh_order'])<=2:
                print('Должны остаться хотя бы два DoH-источника. Сначала добавьте замену.');continue
            sources=list({r['tag']:r for r in data['sources']}.values())
            tag=select_items('Источник DoH для удаления',[{'id':r['tag'],'label':r['tag']+' · '+r['host']} for r in sources if r['tag'] in data['doh_order']])
            if tag is not None:rpc('dns-remove-source',{'tag':tag},node,True)
        elif c=='6':
            data=read_payload('dns-settings',node=node)
            if data is None:continue
            order=order_items('Порядок источников DoH',[{'id':tag,'label':tag} for tag in data['doh_order']])
            if order is not None:rpc('dns-source-order',{'order':order},node,True)
        elif c=='7':
            data=read_payload('dns-settings',node=node)
            if data is None:continue
            cache=data.get('cache') or {}
            enabled=yes_no('Кешировать отрицательные ответы? да/нет',cache.get('cache_negative',False))
            ttl=number('TTL отрицательных ответов (0–300 с): ',cache.get('max_negative_ttl',0)) if enabled else cache.get('max_negative_ttl',0)
            rpc('dns-negative-cache',{'enabled':enabled,'ttl':ttl},node,True)
        elif c in ('8','9'):
            data=read_payload('dns-settings',node=node)
            if data is None:continue
            question='Фильтровать рекламу в OxiDNS?' if c=='8' else 'Использовать отдельный DNS для российских доменов?'
            enabled=yes_no(question+' да/нет',data['ads_filter' if c=='8' else 'ru_selection'])
            rpc('dns-ads-filter' if c=='8' else 'dns-ru-selection',{'enabled':enabled},node,True)
        elif c=='10':
            level=select_items('Уровень журнала',[{'id':k,'label':v} for k,v in [('error','Ошибки'),('warn','Предупреждения'),('info','Информация'),('debug','Отладка')]])
            if level:rpc('dns-log-level',{'level':level},node,True)


@menu_section
def dns_home_menu(node=None):
    while True:
        title('🌐 DNS · '+console.node_label(node),section='dns_home_menu',node=node)
        print('Настройки разделов независимы.')
        menu('1. 🩺 Проверить DNS сейчас\n2. 🏠 OxiDNS: источники, фильтры, исключения\n3. 🖥 DNS системы этой ноды\n4. 🔀 DNS серверного Xray\n5. 📱 DNS подписок и мой доступ\n6. 📡 DNS устройств: DoH и DoT\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':
            for action,label in [('dns-health-now','OxiDNS, DoH и DoT'),('system-dns-probe','DNS системы')]:
                result=read_payload(action,node=node)
                if result is None:print('❌ '+label+' · проверка не получена')
                else:
                    ok=result.get('ok',bool(result.get('addresses')))
                    print(('✅ ' if ok else '❌ ')+label+' · '+str(result.get('checked_at','время не получено')))
                    if action=='dns-health-now':print('  DoH:', 'отвечает' if result.get('local_doh') else 'ошибка','· DoT:', 'отвечает' if result.get('dot_tls') else 'ошибка')
        elif c=='2':dns_settings_menu(node)
        elif c=='3':system_dns_menu(node)
        elif c=='4':xray_dns_menu(node)
        elif c=='5':
            if node:
                print('DNS подписок общий для всей схемы. Вернитесь в главное меню координатора и откройте «DNS» → «DNS подписок и мой доступ».')
            else:client_dns_menu()
        elif c=='6':doh_devices_menu(node)


@menu_section
def dns_rules_menu(node=None):
    while True:
        title('📋 DNS: исключения и списки · '+console.node_label(node),section='dns_rules_menu',node=node)
        menu('1. Список исключений\n2. Проверить домен сейчас\n3. Добавить исключение\n4. Удалить исключение\n5. Обновить списки из установленной geosite\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':rpc('dns-list',node=node)
        elif c in ('2','3','4'):
            if c=='4':
                data=read_payload('dns-list',node=node)
                if data is None:continue
                domain=select_items('Удалить исключение',[{'id':d,'label':d} for d in data['exceptions']])
                if domain is None:continue
            else:domain=field('Домен')
            rpc({'2':'dns-test','3':'dns-add','4':'dns-remove'}[c],{'domain':domain},node,c!='2')
        elif c=='5':
            print('Обновление использует установленный geosite; при изменении списков перезапустит OxiDNS. VPN-конфигурация не меняется.')
            rpc('dns-rules-update',node=node,mutation=True)


@menu_section
def system_dns_menu(node=None):
    while True:
        title('🖥 Системный DNS · '+console.node_label(node),section='system_dns_menu',node=node)
        menu('1. Текущие адреса и режим\n2. Локальный OxiDNS + два аварийных DNS\n3. Два публичных DNS без OxiDNS\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':rpc('system-dns-status',node=node)
        elif c in ('2','3'):
            print('Резервные/публичные IP используют обычный DNS, порт 53.\nВ режиме OxiDNS основные внешние источники задаются в его меню.\nИзменится системный resolv.conf; при необходимости перезапустится OxiDNS.\nDNS внутри Xray и подписок не меняется. При отказе проверки — автоматический откат.')
            servers=field('Два разных IP через пробел','1.1.1.1 8.8.8.8').split()
            rpc('system-dns-set',{'mode':'own' if c=='2' else 'public','servers':servers},node,True)


@menu_section
def doh_device_label(identifier):
    name=identifier.removeprefix('device_').replace('_',' ').replace('-',' ').strip()
    return '📱 '+(name or identifier)+' · DoH'


def doh_device_choices(data):
    from collections import Counter
    rows=[r['id'] for r in data['identities'] if r['independent_device'] and not r['protected']]
    names=[doh_device_label(key) for key in rows]
    counts=Counter(names)
    return [{'id':key,'label':label if counts[label]==1 else label+' · '+key}
            for key,label in zip(rows,names)]


def doh_devices_menu(node=None):
    while True:
        title('📡 DNS для устройств · '+console.node_label(node),section='doh_devices_menu',node=node)
        print('DoH: личный URL с ключом, только для выбранной ноды.\nDoT: публичное имя без ключа, с ограничением частоты запросов.')
        menu('1. DoH: выданные ключи\n2. DoH: выдать ключ устройству\n3. DoH: заменить ключ\n4. DoH: отозвать ключ\n5. DoH: показать личный URL\n6. DoT: имя сервера и проверка\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':
            data=read_payload('doh-devices',node=node)
            if data is None:continue
            identities=data['identities']
            print('Защищённых ключей: '+str(sum(bool(r['protected']) for r in identities)))
            own=doh_device_choices(data)
            print('Отдельных устройств: '+str(len(own)))
            for row in own:print(row['label'])
            print('Личный ключ владельца: '+('есть, изменение запрещено' if any(r['id']=='owner' and r['protected'] for r in identities) else 'не найден на этой ноде'))
        elif c in ('2','3','4'):
            if c=='2':
                data=read_payload('doh-devices',node=node)
                if data is None:continue
                identifier=named_id('Название устройства (например Домашний роутер)',[r['id'] for r in data['identities']],prefix='device_')
            else:
                data=read_payload('doh-devices',node=node)
                if data is None:continue
                identifier=select_items('Заменить ключ DoH' if c=='3' else 'Отозвать ключ DoH',doh_device_choices(data))
                if identifier is None:continue
            if c in ('3','4'):print('После подтверждения прежняя ссылка DNS на этом устройстве перестанет работать.')
            rpc('doh-device-'+{'2':'issue','3':'rotate','4':'revoke'}[c],{'id':identifier},node,True)
        elif c=='5':
            data=read_payload('doh-devices',node=node)
            if data is None:continue
            identifier=select_items('Показать ссылку DoH',doh_device_choices(data))
            if identifier is not None:reveal_service_access('doh-device',identifier,node)
        elif c=='6':
            identity=read_payload('node-identity',node=node)
            if identity is None:continue
            health=read_payload('dns-health-now',node=node)
            print('DoT для этой ноды: '+identity.get('dns_host',identity['address'])+' · порт 853')
            print('На Android: «Частный DNS» → имя сервера. В роутере: DNS-over-TLS → имя и порт.')
            print('Отдельные ключи для DoT не выдаются; доступ публичный, с лимитом запросов.')
            if health is not None:
                print('Проверено: '+str(health.get('checked_at','время не получено')))
                print('DoT: '+('отвечает' if health.get('dot_tls') else 'ошибка проверки'))



APP_NAMES={
        'com.newword.medved.bbb':'POIZON · Россия (ДЭВУ)',
        'com.shizhuang.poizon.hk':'POIZON · международная версия',
        'com.shizhuang.duapp':'POIZON · Китай (得物 / Dewu)',
        'com.vkontakte.android':'ВКонтакте','ru.ozon.app.android':'Ozon',
        'ru.ozon.fintech.finance':'Ozon Банк','ru.beru.android':'Яндекс Маркет',
        'com.wildberries.ru':'Wildberries','ru.oneme.app':'MAX',
        'ru.sberbankmobile':'СберБанк Онлайн','ru.vtb24.mobilebanking.android':'ВТБ Онлайн',
        'com.idamob.tinkoff.android':'Т-Банк','ru.alfabank.mobile.android':'Альфа-Банк',
        'ru.mts.mymts':'Мой МТС','ru.megafon.mlk':'МегаФон','ru.beeline.services':'Билайн',
        'ru.tele2.mytele2':'Мой t2','ru.yota.android':'Yota','ru.nspk.mirpay':'Mir Pay',
        'ru.nspk.sbpay':'СБПэй','ru.tander.magnit':'Магнит','ru.vkusvill':'ВкусВилл',
        'ru.perekrestok.app':'Перекрёсток','club.chizhik':'Чижик','ru.mts.bank':'МТС Банк',
        'ru.pyaterochka.app.browser':'Пятёрочка','ru.sberbank_sbbol':'СберБизнес',
        'ru.tinkoff.sme':'Т-Бизнес','ru.tinkoff.mvno':'Т-Мобайл',
        'ru.sberbank.sberkids':'СберKids','ru.otpbank.mobile':'ОТП Банк',
        'ru.gazprombank.android.mobilebank.app':'Газпромбанк','ru.mkb.mobile':'МКБ',
        'ru.bestprice.fixprice':'Fix Price','com.icemobile.lenta.prod':'Лента',
        'ru.myauchan.droid':'Ашан','goldapple.ru.goldapple.customers':'Золотое яблоко'}


PLAY_LABELS={}

def app_label(package):
    name=APP_NAMES.get(package) or PLAY_LABELS.get(package)
    return name+' · '+package if name else package


def app_search(query):
    def norm(text):
        return ''.join(ch for ch in text.casefold().replace('ё','е') if ch.isalnum())
    key=norm(query)
    if not key:return []
    matches=[]
    for package,name in APP_NAMES.items():
        aliases=' пойзон поизон' if name.startswith('POIZON') else ''
        if any(key in norm(term) for term in (name,package,*aliases.split())):
            matches.append(package)
    return matches


def app_input(current):
    from app_bypass import batch
    from urllib.parse import urlsplit, parse_qs
    while True:
        print('Для названия с точкой введите ? перед ним. Пакеты можно вставлять списком.')
        raw=prompt('Google Play, RuStore, GetApps · название, ссылка или ID пакета · 0 назад: ').strip()
        if raw in ('','0'):return []
        if '://' in raw:
            try:
                url=urlsplit(raw)
                ids=parse_qs(url.query,keep_blank_values=True).get('id',[])
                if url.scheme!='https':raise ValueError
                if url.netloc in ('rustore.ru','www.rustore.ru') and url.path.startswith('/catalog/app/'):
                    ids=[url.path.removeprefix('/catalog/app/').removesuffix('/')]
                elif (url.netloc,url.path) not in {
                        ('play.google.com','/store/apps/details'),
                        ('global.app.mi.com','/details'),('app.mi.com','/details')}:
                    raise ValueError
                if len(ids)!=1 or batch(ids[0])!=ids:raise ValueError
                return ids
            except ValueError:
                print('Нужна HTTPS-ссылка на приложение из Google Play, RuStore или GetApps.')
                continue
        if '.' in raw and raw.isascii() and not raw.startswith('?'):
            try:return batch(raw)
            except ValueError:
                print('Проверьте ID пакетов. До 128 разных ID через пробел или запятую.')
                continue
        import google_play_search as play
        raw=raw.removeprefix('?').strip()
        remote,sources,status=console.waiting_call(lambda:play.search_all(raw),'Поиск в трёх магазинах')
        local=app_search(raw)
        if 'invalid' in status.values():
            print('Введите только название приложения, до 120 символов.')
            continue
        notices={'cached':'из кеша','empty':'нет совпадений','offline':'недоступен'}
        intro=' · '.join(store+' — '+notices[state] for store,state in status.items() if state in notices)
        if not local and not remote:
            print(intro)
            print('Попробуйте другое название, ссылку магазина или ID пакета.')
            continue
        def label(p):
            if p in remote:
                title,developer=remote[p]
                stores=' + '.join(x+(' (старый кеш)' if status[x]=='offline' else '') for x in sources[p])
                name=APP_NAMES.get(p,title)+' · '+developer+' · '+stores
            else:
                name=APP_NAMES[p]+' · локально'
            return name+' · '+p+(' · уже в обходе' if p in current else '')
        matches=list(dict.fromkeys(local+list(remote)))
        chosen=select_items('📱 Выберите приложение',[
            {'id':p,'label':label(p)} for p in matches],
            intro=(intro+'\n' if intro else '')+'Сверьте разработчика и ID перед добавлением.')
        if chosen in remote:
            PLAY_LABELS[chosen]=' · '.join(remote[chosen])
        if chosen is None:return []
        if chosen in current:
            print('Это приложение уже выходит через интернет устройства.')
            continue
        return [chosen]


@menu_section
def bypass_menu(user=None):
    if Path('/etc/dkbox2/cluster-console.json').is_file():
        import cluster_menu
        cfg=cluster_menu.settings()
        primary=cluster_menu.local(cfg,'status')['state']['primary']
        if primary!=cfg['node']:
            print('Общий список хранится на '+primary.upper()+'. Откройте там «Маршруты и обход VPN» → «Приложения без VPN».')
            if prompt('1 — открыть консоль '+primary.upper()+' · 0 — назад: ')=='1':
                cluster_menu.open_console(cfg)
            return
    scope = 'all' if user is None else '@owner' if user.get('role')=='owner' else 'user-'+user['id']
    from google_play_search import known_labels
    PLAY_LABELS.update(known_labels())
    while True:
        title('📱 В обход VPN · '+(user['name'] if user else 'Общий список'),section='bypass_menu')
        state=read_payload('app-bypass-list',{'scope':scope})
        if state is None:return
        print('Приложений:',len(state['packages']),' · добавлено:',len(state['added']),' · исключено:',len(state['removed']))
        print('Wi-Fi или мобильная сеть без VPN.\nПосле обновления подписки на Android.')
        menu('1. 🔎 Список и поиск\n2. ➕ Найти и добавить приложение\n3. ➖ Вернуть под правила клиента\n4. ↩ Сбросить изменения списка')
        if state['undo']:menu('5. ⏪ Отменить последнее изменение')
        menu('6. 💡 Что изменится и для кого?')
        if not user:menu('7. 👤 Настроить для одного человека')
        menu('0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='6':
            print('Обход действует для всего приложения. Оно не попадёт ни на ноду, ни в каскад.')
            print('Можно искать по названию, ссылке магазина или имени пакета Android.')
            print('Список получают Incy, Happ и Rawline. В v2rayNG настройте обход вручную.')
            print('Личные исключения имеют приоритет. Удаление из обхода возвращает приложение под обычные правила клиента.')
            prompt('Enter — назад ')
            continue
        if c=='7' and not user:
            people=read_payload('users-list') or []
            selected=select_items('👤 Личный обход VPN',[dict(id=u['id'],label=u['name']) for u in people])
            if selected:bypass_menu(next(u for u in people if u['id']==selected))
            continue
        package=''
        if c in ('1','3'):
            if not state['packages']:
                print('Список пуст.')
                continue
            package=select_items('Убрать из обхода' if c=='3' else 'Приложения в обход VPN',
                                 [{'id':p,'label':app_label(p)} for p in state['packages']],multiple=c=='3')
            if not package:continue
            if c=='1':
                print(package, '· добавлено вручную' if package in state['added'] else '· из базового списка')
                prompt('Enter — назад ')
                continue
            if len(package)>128:
                print('Выберите до 128 приложений за один раз.')
                continue
            package=','.join(package)
            op='remove'
        elif c=='2':
            packages=app_input(state['packages'])
            if not packages:continue
            pending=[item for item in packages if item not in state['packages']]
            if len(pending)!=len(packages):
                print('Уже в обходе, пропущено:',len(packages)-len(pending))
            if not pending:continue
            package=','.join(pending)
            op='add'
        elif c=='4':op='reset'
        elif c=='5' and state['undo']:op='undo'
        else:continue
        params=dict(scope=scope,op=op,package=package,expected=state['revision'])
        plan=read_payload('app-bypass-plan',params)
        if plan is None:continue
        print('📱 Через сеть устройства без VPN:',', '.join(map(app_label,plan['added'])) or 'без добавлений')
        print('Вернуть под правила клиента:',', '.join(map(app_label,plan['removed'])) or 'без удалений')
        print('Изменится подписок:',len(plan['affected']),'· приложений в списке:',plan['count'])
        if not (plan['added'] or plan['removed']):
            if not plan.get('overrides_changed'):
                print('Состав списка не меняется.')
                continue
            print('Изменятся личные исключения для будущих обновлений общего списка.')
        result=rpc('app-bypass-apply',params,mutation=True,display=False)
        if result:
            from route_menu import refresh_notice
            print('Сохранено. '+refresh_notice(result) if result.get('ok') else 'Не удалось сохранить. Обновите список.')
            prompt('Enter — продолжить ')


def exit_node(node):
    name=console.node_label(node)
    return 'этой ноды' if name=='эта нода' else name


def route_label(target,node=None):
    if target=='dkbox-warp-profile-custom-web-auto-reserve':return '☁ WARP '+exit_node(node)+' · AUTO по доступности HTTPS'
    if target in ('dkbox-warp-profile-custom-ru-reserve','dkbox-warp-profile-custom-web-ru-reserve'):return '☁ WARP '+exit_node(node)+' · предпочтительно RU'
    if target=='direct':return '🖥 Выход в интернет с '+exit_node(node)
    if target=='block':return '⛔️ Блокировка на '+console.node_label(node)
    if str(target).startswith('dkbox-warp-slot-'):
        return '☁ WARP на '+exit_node(node)+' · '+target.removeprefix('dkbox-warp-slot-').upper()
    return str(target)


def routing_role():
    p=Path('/etc/dkbox2/management.json')
    return json.loads(p.read_text()) if p.is_file() else {}


def route_nodes(role):
    import cluster_menu
    here=role['node']
    if role.get('role')!='primary':
        raise ValueError('Откройте «Выбрать ноду для маршрутов» для управления несколькими серверами')
    nodes=[here]+[n for n in peer_nodes() if n!=here]
    if cluster_menu.CONFIG.is_file():
        status=cluster_menu.local(cluster_menu.settings(),'status')
        if status['frozen'] or status['state']['primary']!=here or here not in status['state']['members']:
            raise ValueError('Координатор меняется. Откройте маршруты заново.')
        nodes=[n for n in nodes if n in status['state']['members']]
    return nodes


def choose_route_node(role):
    if role.get('role')!='primary':
        import cluster_menu
        cluster_menu.open_section('routes')
        return None
    nodes=route_nodes(role)
    return select_items('🌍 Маршруты какой ноды открыть?',
        [{'id':n,'label':console.node_label(n)} for n in nodes],
        intro='Выберите сервер, на котором сработает правило. Для каскада выбирайте нужную ступень. Просмотр ничего не меняет.')


@menu_section
def routing_menu(node=None,*,picker=False):
    import route_menu
    from report_cards import routing
    ui=sys.modules[__name__]
    initial=node
    role=routing_role()
    switch=bool(role.get('node')) and (role.get('role')=='primary' or Path('/etc/dkbox2/cluster-console.json').is_file())
    picking=picker
    while True:
        if picking:
            selected=choose_route_node(role)
            if selected is None:
                if picker:return
                picking=False
                continue
            node=None if selected==role['node'] else selected
            picking=False
        title('🧭 Маршруты и обход VPN · '+console.node_label(node),section='routing_menu',node=node)
        if switch:menu('19. 🌍 Выбрать ноду для маршрутов')
        if node:print('Серверные правила · '+console.node_label(node)+'. Обход на телефоне настраивается в подписке.')
        menu('15. ➕ Создать правило\n16. 🖥 Мои правила на ноде')
        if not node:menu('11. 📱 Правила на устройствах')
        menu('10. 🔎 Проверить путь до сайта/IP\n17. 🗂 Сайты, категории и журнал\n18. ▶️ YouTube в каскадах')
        if not node:menu('8. 📲 Приложения без VPN')
        menu('1. 📋 Все правила Xray по порядку\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':
            if picker:picking=True;continue
            if node!=initial:node=initial;continue
            return
        if c=='19' and switch:picking=True;continue
        if c=='15':route_menu.create(ui,node)
        elif c in ('16','1'):routing(ui,node,own=c=='16')
        elif c=='17':routing_sources(ui,node)
        elif c=='18':youtube_routes(node)
        elif c=='8' and not node:bypass_menu()
        elif c=='11' and not node:route_menu.client(ui)
        elif c=='10':route_menu.explain(ui,node)


def routing_sources(ui,node):
    import route_menu,route_library
    while True:
        title('🗂 Адреса для правила · '+console.node_label(node))
        menu('2. 🔎 Домен, IP, GeoSite или GeoIP\n12. 📋 Найти в журнале ноды\n13. 🗂 Мои категории сервисов\n14. 🌐 Найти сайт по названию\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='2':route_menu.search(ui,node)
        elif c=='13':route_library.categories(ui,node)
        elif c in ('12','14'):
            selected=route_library.activity(ui,node) if c=='12' else route_library.sites(ui)
            if selected:route_menu.assign(ui,node,selected)


def youtube_routes(node):
    while True:
        title('▶️ YouTube в каскадах · '+console.node_label(node))
        print('Индивидуальный маршрут важнее общего.\nДля каскадов с отдельным правилом WARP откройте настройки этого каскада.')
        menu('5. 🔎 Посмотреть настройки\n7. 🔗 Один каскад\n6. 🌍 Общий маршрут для остальных\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        youtube_action(c,node)


def youtube_action(c,node):
    if c=='5':rpc('youtube-status',node=node)
    elif c=='6':
        status=read_payload('youtube-status',node=node)
        if not status or not status.get('supported'):
            print('Общий маршрут YouTube доступен только на российской входной ноде с подтверждёнными каскадами.')
            return
        if status.get('global_locked'):
            print('Общее правило пересекается с WARP. Выберите «Один каскад».')
            return
        print('Более приоритетные правила WARP и отдельные настройки каскадов сохраняются.')
        print('Входная нода · '+console.node_label(node)+'. Прямые подключения сохранят свой маршрут.')
        mode=prompt('1 — выход с '+console.node_label(node)+' · 2 — передать следующей ноде · 0 — назад: ')
        if mode not in ('1','2'):return
        params={'mode':'ru' if mode=='1' else 'relay'}
        result=rpc('youtube-plan',params,node)
        if result and result.get('ok'):rpc('youtube-set',params,node,True)
    elif c=='7':
        status=read_payload('youtube-status',node=node)
        if not status or not status.get('supported'):
            print('Индивидуальные маршруты доступны на входной RU после проверки её правил.');return
        catalog=read_payload('users-catalog',node=node)
        names={p['id']:p['title'] for p in (catalog or {}).get('profiles',[])} if isinstance(catalog,dict) else {}
        modes={'ru':'выход с '+console.node_label(node),'relay':'передать следующей ноде','inherit':'по общему правилу'}
        rows=status['cascades']
        from route_menu import profile_picker
        selected=profile_picker(sys.modules[__name__],{r['id']:names.get(r['profile_id'],r['id'])+' · '+('☁ WARP' if r.get('warp_locked') else modes[r['override']]) for r in rows},'YouTube · выбрать каскад',False)
        if selected is None:return
        row=next(r for r in rows if r['id']==selected)
        if row.get('warp_locked'):
            print('Здесь действует отдельное правило WARP. Откройте «Каскады» → нужный каскад → «Настроить WARP и резервы».')
            return
        current=modes[row['override']]+' · итог по настройкам — '+modes[row['effective']]
        mode=select_items('Куда направлять YouTube только в этом каскаде',[
            {'id':'inherit','label':'↩ Как в общем режиме'},
            {'id':'ru','label':'Выход с '+console.node_label(node)},
            {'id':'relay','label':'➡ Передать следующей ноде'}],intro=names.get(row['profile_id'],selected)+'\nСейчас · '+current)
        if mode is None:return
        params={'cascade':selected,'mode':mode}
        plan=rpc('youtube-cascade-plan',params,node)
        if plan and plan.get('ok'):rpc('youtube-cascade-set',params,node,True)


@menu_section
def maintenance_menu(node=None):
    while True:
        title('🔧 Обслуживание · '+console.node_label(node),section='maintenance_menu',node=node)
        menu('1. Проверить и перечитать Nginx\n2. Проверить и перезапустить Xray\n3. Проверить и перезапустить OxiDNS\n4. Проверить и перезапустить подписки\n5. Версия и источники геобаз\n6. Обновить геобазы\n7. Результаты обслуживания\n8. Диагностика ноды сейчас\n9. Ход и результат установки\n10. Настройки: история и восстановление\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c in ('1','2','3','4'):
            action={'1':'nginx-reload','2':'xray-restart','3':'dns-restart','4':'subscription-restart'}[c]
            result=rpc('maintenance-plan',{'action':action},node)
            if not result or not result.get('ok'):continue
            plan=json.loads(result['output'])
            rpc('maintenance-apply',{'action':action,'stamp':plan['stamp']},node,True)
        elif c=='5':
            data=read_payload('geodata-status',node=node)
            if data is None:continue
            print('Версия на диске:',data['version'] or 'не установлена')
            for source in data['sources']:print(' ·',source['source'],source['release'],source['file'])
            print('Ядро загружает файлы при запуске. Номер на диске сам по себе не доказывает версию в памяти.')
            if data['pending']:print('⚠ Есть незавершённое переключение. Требуется восстановление; новые изменения заблокированы.')
        elif c=='6':
            print('Загрузка двух проверяемых источников, проверка ядром и сохранение прежней пары файлов. При новой версии Xray будет перезапущен; ошибка запуска возвращает прежнюю пару, аварийное завершение страхует таймер.')
            rpc('geodata-update',node=node,mutation=True)
        elif c=='7':rpc('maintenance-status',node=node)
        elif c=='8':rpc('node-health',node=node)
        elif c=='9':rpc('install-status',node=node)
        elif c=='10':config_recovery_menu(node)


@menu_section
def config_recovery_menu(node=None):
    while True:
        title('🛟 Настройки Xray/DNS · восстановление')
        data=read_payload('config-history',node=node)
        if data is None:return
        states={'prepared':'Требуется восстановление','committed':'Применено и проверено','rolled_back':'Прежнее состояние восстановлено'}
        print('Операций: '+str(len(data))+' · требуют восстановления: '+str(sum(r['state']=='prepared' for r in data)))
        if not data:print('Операций настройки ещё нет.')
        menu('1. Восстановить незавершённое изменение\n2. История настроек\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='2':
            from report_cards import browse
            browse(sys.modules[__name__],data,'История настроек');continue
        if c!='1':continue
        token=select_items('Выберите незавершённое изменение',[{'id':r['id'],'label':r['kind']+' · …'+r['id'][-8:]} for r in data if r['state']=='prepared'])
        if token is None:continue
        print('Проверяется резервная копия и возвращается прежняя конфигурация выбранной службы. Служба будет перезапущена. Внешние изменения не затираются.')
        rpc('config-recover',{'transaction':token},node,True)


@menu_section
def system_menu(node=None):
    while True:
        title('🖥 Система и диагностика · '+console.node_label(node),section='system_menu',node=node)
        menu('1. 🖥 CPU и память\n2. 💽 Диски\n3. 🌐 Сетевые интерфейсы\n4. ⚙ Службы\n5. 📋 Журнал службы\n6. Проверить Nginx\n7. 🔒 Сертификаты\n8. Связь с другими нодами\n9. Диагностика ноды сейчас\n10. Обслуживание служб и геобаз\n11. Ход и результат установки\n12. 📦 Установить дополнительные сервисы\n13. 🌐 Межсерверные пути · отказы и восстановление\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        sections={'1':'resources','2':'disks','3':'network','6':'nginx','7':'certificates'}
        if c in sections:
            from system_menu import view
            view(sys.modules[__name__],sections[c],node)
        elif c=='4':rpc('services',node=node)
        elif c=='13':
            from link_monitor_menu import view
            view(sys.modules[__name__],node)
        elif c=='9':rpc('node-health',node=node)
        elif c=='10':maintenance_menu(node)
        elif c=='11':rpc('install-status',node=node)
        elif c=='12':
            from service_install_menu import view
            view(sys.modules[__name__],node)
        elif c=='8':
            if node:rpc('node-identity',node=node)
            else:run_visible(['python3','/opt/dkbox2/scripts/manage-peers.py'])
        elif c=='5':
            service=select_items('📋 Журнал какой службы открыть?',[
                {'id':name,'label':workspace.SERVICE_NAMES.get(name,name)} for name in SERVICES])
            if service:rpc('journal',{'service':service},node)


@menu_section
def subscriber_dns_menu():
    while True:
        title('🔑 Личный DNS-доступ · координатор',section='subscriber_dns_menu')
        print('Здесь управляются только новые личные DoH-ключи. Ключ владельца защищён.')
        menu('1. Действующие доступы\n2. Выдать новый ключ\n3. Проверить доступ сейчас\n4. Отозвать выданный ключ\n5. Восстановить незавершённое\n6. История отозванных и отменённых\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c in ('1','6'):
            state=read_payload('subscriber-dns-status')
            if state is None:continue
            terminal=('revoked','rolled_back')
            rows=[r for r in state['subscriber_dns'] if (r['state'] in terminal)==(c=='6')]
            if not rows:print('Действующих новых ключей нет.' if c=='1' else 'История отзывов пуста.')
            else:
                users=read_payload('users-list') or []
                names={u['id']:u['name'] for u in users}
                for r in rows:print('• '+names.get(r['user'],r['user'])+' · '+{'committed':'доступен','revoked':'отозван ранее','rolled_back':'выдача отменена'}.get(r['state'],'требует проверки')+' · '+', '.join(n.upper() for n in r['nodes']))
            if c=='1':print('Прежние ключи владельца и пользователей показаны в их подписках; здесь они не отзываются.')
            continue
        if c=='2':
            users=read_payload('users-list')
            if users is None:continue
            user=select_items('Отключённые пользователи',[{'id':u['id'],'label':u['name']} for u in users if not u['enabled'] and u.get('role')!='owner'])
            if user is None:continue
            inventory=read_payload('client-dns-nodes')
            if inventory is None:continue
            nodes=select_items('DNS-ноды',[{'id':n['id'],'label':n['id'].upper()+' · '+n['host']} for n in inventory['nodes'] if not n.get('unavailable')],True)
            if not nodes:continue
            params={'user':user,'nodes':nodes}
            plan=rpc('subscriber-dns-plan',params,display=False)
            if plan and plan.get('ok'):
                print('Личный ключ DoH · '+', '.join(n.upper() for n in nodes))
                print('Nginx перечитает таблицу доступа. После выдачи выберите режим в «DNS в подписках».')
                rpc('subscriber-dns-issue',params,mutation=True)
            else:show(plan or {'ok':False,'output':'Ответ не получен'},'subscriber-dns-plan')
            continue
        if c in ('3','4','5'):
            state=read_payload('subscriber-dns-status')
            if state is None:continue
            allowed={'3':('committed',),'4':('committed',),'5':('recovery_needed','recovering','publishing','preparing')}
            users=read_payload('users-list') or []
            names={u['id']:u['name'] for u in users}
            rows=[{'id':r['operation'],'label':names.get(r['user'],r['user'])+' · '+', '.join(n.upper() for n in r['nodes'])} for r in state['subscriber_dns'] if r['state'] in allowed[c]]
            if not rows:print('Подходящих действующих операций нет. История находится в отдельном пункте.');continue
            task={'3':'🔎 Проверить личный доступ DoH','4':'⛔ Отозвать личный доступ DoH',
                  '5':'🛠 Восстановить выдачу DoH'}[c]
            op=select_items(task,rows)
            if op is not None:rpc('subscriber-dns-'+{'3':'verify','4':'revoke','5':'recover'}[c],{'operation':op},mutation=c!='3')


def owner_dns_presence(target,label):
    try:
        inventory=read_payload('doh-devices',node=target)
        if not isinstance(inventory,dict) or not isinstance(inventory.get('identities'),list):
            raise ValueError('inventory')
        present=any(r['id']=='owner' and r['protected'] for r in inventory['identities'])
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError):
        return '⚠ '+label+' · состояние не получено. Повторите проверку позже.'
    return ('✅ ' if present else '⚠ ')+label+' · '+('ключ владельца установлен' if present else 'ключ владельца не найден')


def dns_card(title,lines):
    from report_cards import report
    report(sys.modules[__name__],title,lines)


def local_subscription_dns(node):
    import cluster_menu as cluster
    while True:
        title('📱 DNS в подписках · '+node.upper())
        print('Здесь можно проверить наличие ключа на этой ноде. Общие правила подписок меняет координатор.')
        menu('1. 🔑 Проверить ключ владельца на '+node.upper())
        if cluster.CONFIG.is_file():menu('2. 🖥 Открыть консоль координатора')
        menu('0. Назад')
        choice=prompt()
        if choice=='0':return
        if choice=='1':dns_card('🔑 DNS · '+node.upper(),[owner_dns_presence(None,node.upper())])
        if choice=='2' and cluster.CONFIG.is_file():cluster.open_console(cluster.settings())


@menu_section
def client_dns_menu(selected_user=None):
    while True:
        role_path=Path('/etc/dkbox2/management.json')
        role=json.loads(role_path.read_text()) if role_path.exists() else {}
        local=role.get('node')
        if not selected_user and role.get('role')=='secondary' and local:
            return local_subscription_dns(local)
        title('📱 DNS в подписках'+(' · '+selected_user['name'] if selected_user else ''),section='client_dns_menu')
        print('Это DNS внутри VPN-подписки. DNS системы, Xray и OxiDNS на нодах меняются отдельно.')
        menu('1. 🔎 DNS подписки и наличие ключей\n2. ✏️ Изменить DNS подписки\n3. ↩ Вернуть базовый режим\n4. 📱 Подтвердить проверку на телефоне\n5. ⏪ Откатить ожидающее изменение\n6. 🔑 Личные DoH-ключи пользователей\n0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='6':subscriber_dns_menu();continue
        if c=='1':
            state=read_payload('client-dns-status')
            if state is None:continue
            user=('owner' if selected_user.get('role')=='owner' else selected_user['id']) if selected_user else 'owner'
            from dns_policy import key_for
            policy=state.get('overrides',{}).get(user,state.get('default'))
            mode='базовый режим · прежние правила сохранены'
            if policy:mode='свои DNS-ноды → публичные резервы' if policy['mode']=='own' else 'публичные DoH'
            lines=['Подписка · '+(selected_user['name'] if selected_user else 'владельца'),'Режим · '+mode]
            if policy:
                if policy.get('nodes'):lines.append('Свои ноды · '+' → '.join(n['host'] for n in policy['nodes']))
                if policy.get('providers'):lines.append(('Резервы · ' if policy.get('nodes') else 'Источники · ')+' → '.join(policy['providers']))
            lines.append('Личный DoH-ключ · '+('есть, значение скрыто' if key_for(user) else 'не найден в реестре подписки'))
            if user=='owner':
                targets=[(None,(local or 'эта нода').upper())]
                if role.get('role')=='primary':
                    targets.extend((name,name.upper()) for name in peer_nodes() if name!=local)
                else:lines.append('Проверка только этой ноды. Все ноды видны в меню координатора.')
                lines.extend(owner_dns_presence(target,label) for target,label in targets)
                lines.append('Проверено наличие ключей. Для запроса DoH откройте «Проверить DNS сейчас» на нужной ноде.')
            lines.append('Ожидают проверки · '+str(sum(1 for t in state.get('pending',[]) if t['user']==user)))
            lines.append('Выход напрямую с устройства и обход VPN для приложений сохраняются.')
            dns_card('📱 DNS подписки и ключи',lines)
            continue
        if c in ('4','5'):
            state=read_payload('client-dns-status')
            if state is None:continue
            pending=[t for t in state['pending'] if not selected_user or t['user']==('owner' if selected_user.get('role')=='owner' else selected_user['id'])]
            if not pending:print('Для этой подписки нет ожидающих изменений.' if selected_user else 'Нет ожидающих изменений DNS.');continue
            token=select_items('Ожидающие операции',[{'id':t['id'],'label':t['user']+' · '+console.scalar(t['state'])} for t in pending])
            if token is None:continue
            print('Подписка · '+(selected_user['name'] if selected_user else next(t['user'] for t in pending if t['id']==token)))
            params={'transaction':token}
            if c=='4':
                print('Подтверждайте следующий план только после обновления подписки на устройстве и проверки DNS и Direct.')
                params['external_tested']=True
            rpc('client-dns-accept' if c=='4' else 'client-dns-rollback',params,mutation=True);continue
        if c not in ('2','3'):continue
        users=read_payload('users-list')
        if users is None:continue
        user=('owner' if selected_user.get('role')=='owner' else selected_user['id']) if selected_user else select_items('Изменить DNS подписки' if c=='2' else 'Вернуть базовый DNS подписки',[{'id':'owner' if u.get('role')=='owner' else u['id'],'label':u['name']} for u in users])
        if user is None:continue
        display_name=selected_user['name'] if selected_user else next((u['name'] for u in users if ('owner' if u.get('role')=='owner' else u['id'])==user),user)
        if c=='3':
            print('Подписка · '+display_name)
            rpc('client-dns-reset',{'user':user},mutation=True);continue
        mode=prompt('1 — свои ноды с резервами; 2 — публичные DoH: ')
        if mode not in ('1','2'):continue
        nodes=[]
        if mode=='1':
            inventory=read_payload('client-dns-nodes')
            if inventory is None:continue
            nodes=select_items('DNS-ноды, ключ пользователя проверяется перед применением',[{'id':n['id'],'label':n['id'].upper()+' · '+n['host']} for n in inventory['nodes'] if not n.get('unavailable')],True)
            if nodes is None:continue
            ordered=order_items('Порядок своих DNS-нод',[{'id':n,'label':console.node_label(n)} for n in nodes])
            if ordered is None:continue
            nodes=ordered
        providers=choose_providers()
        if providers is None:continue
        params={'user':user,'mode':'own' if mode=='1' else 'public','nodes':nodes,'providers':providers,'timeout_ms':number('Таймаут одного источника, мс [2000]: ','2000')}
        print('Подписка · '+display_name)
        result=rpc('client-dns-plan',params)
        if not result or not result.get('ok'):continue
        print('Применение перезапустит только выдачу подписок. Xray и ключи не меняются. После обновления клиента подтвердите проверку за 5 минут, иначе откат.')
        rpc('client-dns-set',params,mutation=True)


def create_user_wizard():
    from user_onboarding_menu import create
    return create(sys.modules[__name__])


def delete_user_wizard(user):
    from user_removal import menu as remove
    return remove(sys.modules[__name__],user)



def assign_user(user):
    import assignment_menu
    catalog=read_payload('users-catalog')
    if catalog is None:return
    if user.get('role')=='owner':
        print('Назначения владельца защищены от изменения.');return
    profiles=assignment_menu.edit(sys.modules[__name__],user['name'],catalog['profiles'],user['profiles'])
    if profiles is None:return
    # Do not silently overwrite an operator's concurrent assignment/access edit.
    latest=read_payload('users-list')
    if latest is None:return
    current=next((r for r in latest if r['id']==user['id']),None)
    if current is None or set(current['profiles'])!=set(user['profiles']) or current['enabled']!=user['enabled'] or current.get('role')=='owner':
        print('Назначения или доступ уже изменились. Откройте карточку заново; этот план не применён.');return
    if user['enabled']:print('Применение может перезапустить Xray. Прежние назначения сохраняются для восстановления.')
    rpc('users-assign',{'id':user['id'],'profiles':profiles},mutation=True)


def shared_subscription_host():
    from subscription_replica_export import replica_geo_host
    try:
        front=Path('/etc/nginx/conf.d/29-dkbox2-subscription.conf')
        if not front.exists() or 'rewrite ^/(.*)$ /sub/$1 break;' not in front.read_text():
            return None
        return replica_geo_host(json.loads(Path('/opt/dkbox2/config/node.json').read_text()),front)
    except (OSError,ValueError,KeyError):
        return None


def published_short_url(host,path,database):
    import hashlib,sqlite3
    if not re.fullmatch(r'/sub/[a-zA-Z0-9_-]{20,256}',path):
        raise ValueError('Некорректный путь')
    digest=hashlib.sha256(path.encode()).hexdigest()
    db=sqlite3.connect(Path(database).as_uri()+'?mode=ro',uri=True,timeout=2)
    try:
        row=db.execute('SELECT 1 FROM subscription_responses WHERE path_hash=?',(digest,)).fetchone()
    finally:
        db.close()
    if not row:
        raise ValueError('Подписка не опубликована')
    return 'https://'+host+path[4:]


def show_shared_subscription(identifier,host):
    import sqlite3
    import cluster_menu
    from cluster_users import owner_state
    try:
        node=json.loads(Path('/opt/dkbox2/config/node.json').read_text())
        if identifier==node['owner']:
            path=owner_state(Path('/etc/dkbox-xray'))['path']
        else:
            users=json.loads(Path('/var/lib/dkbox2/users/registry.json').read_text())['users']
            user=next((x for x in users if x['id']==identifier),None)
            if not user or not user['enabled'] or not user['assignments']:
                print('VPN не назначен или отключён.')
                return
            path=user['path']
        url=published_short_url(host,path,cluster_menu.settings()['database'])
    except (OSError,KeyError,ValueError,sqlite3.Error):
        print('Не удалось подтвердить публикацию. Проверьте синхронизацию подписок.')
        return
    print('Личная ссылка подписки. Передавайте только владельцу.')
    # Keep one uninterrupted line for copying on narrow SSH terminals.
    sys.stdout.write(url+'\n')
    console.mark_output()
    print('Одна ссылка для браузера и приложения. В Incy или Happ вставьте её в «Подписки».')


@menu_section
def user_card_menu(identifier):
    while True:
        data=read_payload('users-list')
        if data is None:return
        user=next((u for u in data if u['id']==identifier),None)
        if user is None:print('Пользователь больше не существует.');return
        owner=user.get('role')=='owner'
        import user_access
        access_state=user_access.existing(identifier) if not owner else None
        frozen=bool(access_state and access_state['state']!='prepared')
        title('👤 Карточка пользователя «'+user['name']+'»',section='user_card')
        if frozen:print('⏸ Общая приостановка · откройте «Все услуги» для проверки и возврата')
        print('🟢 VPN включён' if user['enabled'] else '⚪ VPN отключён' if user['profiles'] else 'VPN не выдан')
        if user['enabled'] or user['profiles']:
            catalog=read_payload('users-catalog')
            names={r['id']:r['title'] for r in (catalog or {}).get('display_profiles',(catalog or {}).get('profiles',[]))} if isinstance(catalog,dict) else {}
            print('Подключений: '+str(len(user['profiles']))+' назначено из '+str(len(names)))
            dns=read_payload('client-dns-status')
            if isinstance(dns,dict):
                policy=dns.get('overrides',{}).get('owner' if owner else user['id'],dns.get('default'))
                print('DNS: '+(('свои ноды' if policy['mode']=='own' else 'публичные источники')+' · '+' → '.join(policy['providers']) if policy else 'базовый режим подписки'))
            else:print('DNS: состояние не получено')
        import user_services_menu
        for line in user_services_menu.summary(sys.modules[__name__],identifier):print(line)
        print('')
        if owner:print('🔐 Ключи и назначения владельца защищены.')
        shared=shared_subscription_host() if owner or (user['enabled'] and user['profiles'] and not frozen) else None
        menu('1. 🔐 Все ссылки, коды и пароли')
        if user['profiles'] or owner:menu('2. 🔗 Назначенные подключения')
        if not owner and not frozen:
            menu('3. 🔀 '+('Изменить подключения VPN' if user['profiles'] else 'Назначить подключения VPN'))
            if user['profiles']:menu('4. '+('🔒 Отключить VPN' if user['enabled'] else '🟢 Включить VPN'))
            menu('5. ✏️ Изменить имя')
            if user['profiles']:menu('6. 🔄 Заменить только ссылку')
            if not user['enabled']:menu('7. 🗑️ Удалить отключённого пользователя')
        if user['profiles'] or owner:menu('8. 🌐 DNS этой подписки')
        menu('9. 🎛 Выдать или продлить услуги')
        if not owner: menu('10. ⏸ Все услуги: приостановить или вернуть')
        if shared:menu('11. 🔗 Подписка '+shared.split('.')[0].capitalize()+' · показать ссылку')
        if (owner or user['profiles']) and not frozen:menu('12. 📱 Приложения в обход VPN')
        if (owner or (user['profiles'] and user['enabled'])) and not frozen:menu('13. 📊 Лимиты, устройства и трафик')
        if shared and not owner and not frozen:
            menu('14. 🔐 Заменить ссылку и все VPN-ключи')
            if user['enabled'] and user['profiles']:
                menu('15. 🔢 Выдать или отключить ПИН для замены ключей')
        menu('0. Назад · M. Главное меню')
        c=prompt()
        if c=='0':return
        if c=='1':user_services_menu.access(sys.modules[__name__],user,shared=shared)
        elif c=='12' and (owner or user['profiles']) and not frozen:bypass_menu(user)
        elif c=='13' and (owner or (user['profiles'] and user['enabled'])) and not frozen:
            import usage_view
            usage_view.menu(sys.modules[__name__],user)
        elif c=='11' and shared:show_shared_subscription(identifier,shared)
        elif c=='14' and shared and not owner and not frozen:
            import subscription_reissue
            subscription_reissue.menu(sys.modules[__name__],user,shared)
        elif c=='15' and shared and not owner and not frozen and user['enabled'] and user['profiles']:
            import reissue_pin
            reissue_pin.menu(sys.modules[__name__],user)
        elif c=='2':
            catalog=read_payload('users-catalog')
            if catalog is None:continue
            names={p['id']:p['title'] for p in catalog['profiles']}
            if not user['profiles']:print('Подключения ещё не назначены.')
            for profile in user['profiles']:print('• '+names.get(profile,profile))
        elif c=='8':client_dns_menu(selected_user=user)
        elif c=='9':user_services_menu.menu(sys.modules[__name__],user)
        elif c=='10' and not owner:
            import user_access
            user_access.menu(sys.modules[__name__],user)
        elif owner:print('У владельца доступны просмотр назначений и личной ссылки.')
        elif frozen:print('Откройте «Все услуги»: сначала завершите возврат или проверку.')
        elif c=='3':assign_user(user)
        elif c=='4':rpc('users-disable' if user['enabled'] else 'users-enable',{'id':identifier},mutation=True)
        elif c=='5':
            name=prompt('Новое имя (0 — отмена): ')
            if name!='0':rpc('users-rename',{'id':identifier,'name':name},mutation=True)
        elif c=='6':
            print('Прежняя ссылка перестанет обновляться. Уже выданные подключения не отзываются этой операцией.')
            rpc('users-rotate-link',{'id':identifier},mutation=True)
        elif c=='7' and not user['enabled']:
            if delete_user_wizard(user):return


@menu_section
def user_list_menu():
    while True:
        users=read_payload('users-list')
        if users is None:return
        selected=select_items('👥 Выберите пользователя',[{'id':u['id'],'label':('🟢 ' if u['enabled'] else '⚪ ')+u['name']+' · '+str(len(u['profiles']))+' подключений'} for u in users])
        if selected is None:return
        user_card_menu(selected)


@menu_section
def users_menu():
    role=json.loads(Path('/etc/dkbox2/management.json').read_text())
    if role.get('role')!='primary':
        print('Пользователи доступны на координаторе '+role.get('primary','не указана'));return
    from original_menu_bridge import users
    return users()



@menu_section
def history_menu(node=None):
    from report_cards import history
    return history(sys.modules[__name__],node)


@menu_section
def warp_menu(node=None):
    from warp_menu import view
    return view(sys.modules[__name__],node)

@menu_section
def cascades_menu():
    import cascade_menu
    return cascade_menu.view(sys.modules[__name__])

def console_section(section):
    from cluster_fence import access
    if section not in ('console-routes','console-cascades','console-priority'):raise ValueError('Неизвестный раздел')
    try:
        with access(coordinator=section=='console-cascades'):
            if routing_role().get('role')!='primary':raise ValueError('Роль изменилась')
            if section=='console-routes':routing_menu(picker=True)
            elif section=='console-priority':
                import warp_priority
                warp_priority.menu(sys.modules[__name__])
            else:cascades_menu()
    except MainMenu:return


@menu_section
def action_group(heading,description,actions,section=None):
    """Keep the original authorization boundary on each leaf action."""
    while True:
        title(heading,section=section)
        print(description)
        for i,(label,_) in enumerate(actions,1):menu(str(i)+'. '+label)
        menu('0. Назад · M. Главное меню')
        answer=prompt()
        if answer=='0':return
        if answer.isdigit() and 1<=int(answer)<=len(actions):
            run_action(actions[int(answer)-1][1])


def services_group():
    from service_install_menu import view
    services=[('📺 Lampac и встроенный TorrServer',lampac_menu)]
    if Path('/etc/dkbox2-torrserver/registry.json').is_file():
        services.append(('🎬 Отдельный TorrServer',standalone_ts_menu))
    if Path('/etc/dkbox2-mtproto/registry.json').is_file():
        services.append(('✈ Telegram MTProto',mtproto_menu))
    services.append(('📦 Установить сервисы',lambda:view(sys.modules[__name__])))
    action_group('📺 Сервисы · '+console.node_label(None),'Настройки и доступы на этом сервере.',services,section='services_hub')


def cluster_settings():
    from cluster_menu import view
    view(sys.modules[__name__])


def nodes_group():
    nodes=[]
    if routing_role().get('role')=='primary':
        nodes.extend([('🌍 Выбрать, добавить или удалить ноду',central_menu),
                      ('📬 Очередь и результаты команд',jobs_menu)])
    if Path('/etc/dkbox2/cluster-console.json').is_file():
        if not nodes:
            import cluster_menu
            nodes.append(('🌍 Открыть общую консоль · ноды и пользователи',lambda:cluster_menu.open_console(cluster_menu.settings())))
        nodes.append(('🔄 Координатор и копии подписок',cluster_settings))
    action_group('🌍 Ноды и управление','Для правил другого сервера откройте «Маршруты и обход VPN → Выбрать ноду».',nodes,section='nodes_hub')


def system_group():
    from runtime_update_menu import view
    action_group('🖥 Сервер · '+console.node_label(None),'Проверки, журнал, восстановление и обновления этой ноды.',[
        ('📊 Состояние и службы ноды',system_menu),('🩺 Проверить ноду',lambda:rpc('node-health')),
        ('🛠 Обслуживание служб и геобазы',maintenance_menu),
        ('📋 История операций',history_menu),('💾 Резервные копии и восстановление',backup_menu),
        ('⬆ Обновить DKBOX',lambda:view(sys.modules[__name__])),('⬆ Обновить Xray',core_menu)],section='system_hub')


def run_action(action):
    if action in (nodes_group,services_group,system_group):return action()
    if action is cluster_settings:return menu_section(action)()
    from cluster_fence import access
    with access(coordinator=action in (central_menu,cascades_menu,users_menu,jobs_menu)):action()


def home_actions(role):
    primary=role.get('role')=='primary'
    cluster=Path('/etc/dkbox2/cluster-console.json').is_file()
    actions=[]
    if primary:actions.append(('👥 Пользователи и подписки',users_menu))
    actions.append(('🔌 Подключения VLESS',vpn_menu))
    if primary:actions.append(('🔀 Каскады',cascades_menu))
    elif cluster:
        from cluster_menu import open_section
        actions.append(('🔀 Каскады',lambda:open_section('cascades')))
    actions.extend([('🧭 Маршруты и обход VPN',routing_menu),('☁ WARP',warp_menu),
                    ('🌐 DNS',dns_home_menu),('🛡 Защита · Guard',guard_menu),
                    ('📺 Сервисы и установка',services_group)])
    if primary or cluster:actions.append(('🌍 Ноды и управление',nodes_group))
    actions.append(('🖥 Сервер и обновления',system_group))
    return actions


def main(dns_menu,xray_menu):
    while True:
        role=routing_role()
        title(('Главное' if console.cursor_enabled() else '🧰 DKBOX 2.0')+' · '+console.node_label(role.get('node'))+' · '+('координатор' if role.get('role')=='primary' else 'нода'),root=True,section='main')
        actions=home_actions(role)
        menu('A. 🔐 Мои доступы')
        for index,(label,_) in enumerate(actions,1):menu(str(index)+'. '+label)
        menu('0. Выход · M. Главное меню')
        try:
            c=prompt()
            if c=='0':return
            if c.lower() in ('a','ф'):
                run_visible(['python3','/opt/dkbox2/scripts/owner_access.py']);continue
            if c.isdigit() and 1<=int(c)<=len(actions):
                label,action=actions[int(c)-1]
                with console.section_path(label):
                    run_action(action)
            else:print('Неизвестный пункт')
        except (MainMenu,RefreshSection):continue
        except (EOFError,KeyboardInterrupt):print('\nВыход');return
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:print('❌ Операция не завершена:',error)
