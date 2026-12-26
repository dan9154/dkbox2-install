"""Selected object cards instead of printing complete infrastructure dumps."""
from datetime import datetime
import re


def report(ui,title,lines):
    """Keep non-terminal output usable for scripts and recovery consoles."""
    if ui.console.cursor_enabled():
        text(ui,title,lines)
    else:
        for line in lines:ui.print(line)


def diagnostic(ui,action,data):
    """Show only the relevant fields. A successful RPC can report a failed check."""
    if not isinstance(data,dict):return False
    if action=='xray-dns-status' and 'sources' in data:
        title='🌐 DNS серверного Xray'
        lines=['Применяется на сервере. Настройки телефона и ОС задаются отдельно.']
        for i,row in enumerate(data['sources'],1):
            lines.append(str(i)+'. '+row['endpoint']+(' · путь скрыт' if row.get('path_hidden') else ''))
        if not data['sources']:lines.append('Список источников в Xray пуст.')
        def mode(value):
            if value is None:return 'по умолчанию'
            return 'включено' if value else 'выключено'
        disabled=data.get('fallback_disabled')
        lines+=['Резервирование · '+mode(None if disabled is None else not disabled),
                'Параллельные запросы · '+mode(data.get('parallel'))]
    elif action=='system-dns-status' and 'nameservers' in data:
        title='🖥 DNS операционной системы'
        lines=['Первым указан локальный DNS.' if data.get('own_first') else 'Локальный DNS не указан первым.',
               'Под управлением DKBOX · '+ui.console.scalar(data.get('managed'))]
        lines.extend(str(i)+'. '+host for i,host in enumerate(data['nameservers'],1))
        if not data['nameservers']:lines.append('⚠ Адреса DNS не найдены.')
        lines.append('Эти адреса использует сама нода. Для VPN-клиентов откройте «DNS подписок и мой доступ».')
    elif action=='node-identity' and 'node' in data:
        title='🌍 Нода '+data['node'].upper()
        lines=['Координатор · '+data['primary'].upper(),'IPv4 · '+data['ipv4'],
               'IPv6 · '+(', '.join(data['ipv6']) or 'нет адресов'),'Подключения · '+data['address']]
        if data.get('dns_host'):lines.append('DoT · '+data['dns_host'])
    elif action=='subscriber-dns-verify' and 'checks' in data:
        title='🔑 Проверка личного DNS-доступа'
        lines=['✅ Ключ опубликован в подписке' if data.get('published') else '⚠ Публикация ключа не подтверждена']
        for check in data['checks']:
            label=check['node'].upper()
            lines.append('✅ '+label+' · ключ совпадает' if check['verified_now'] else '⚠ '+label+' · ключ не подтверждён')
        lines.append('Проверено совпадение ключей. Ответ DNS проверяется отдельно.')
    elif action=='maintenance-status' and 'operations' in data:
        title='🛠 Последние операции со службами'
        labels={'verified':'✅ Проверено','running':'⚠ Итог пока неизвестен',
                'failed':'❌ Ошибка','failed_service_recovered':'⚠ Ошибка, служба восстановлена'}
        lines=[labels.get(row['state'],'⚠ Требуется проверка')+' · '+row['service']+' · '+row['created']
               for row in data['operations']]
        if not lines:lines.append('Службы через этот раздел ещё не меняли.')
    elif action in ('backup-create','backup-verify') and {'verified','files','bytes'}<=data.keys():
        title='💾 Резервная копия'
        lines=['✅ Архив проверен' if data['verified'] else '❌ Архив не прошёл проверку',
               f"Файлов · {data['files']} · {data['bytes']/1048576:.1f} МБ"]
        if data.get('id'):lines.append('Архив · '+data['id'])
    elif 'configuration_modified' in data and isinstance(data.get('checks'),list):
        title='🩺 Проверка ноды'
        checks=data['checks']
        passed=sum(bool(c['ok']) for c in checks)
        lines=[f'Успешно · {passed} из {len(checks)}','Проверено · '+data['checked_at']]
        for check in sorted(checks,key=lambda c:bool(c['ok'])):
            lines.append(('✅ ' if check['ok'] else '❌ ')+check['label']+' · '+str(check['elapsed_ms'])+' мс')
            details=check.get('details',{})
            for name,label in (('profiles','Профилей'),('active','Защита активна'),('persistent','Автозапуск'),
                               ('automatic_bans','Автоблокировки'),('local_doh','DoH'),('dot_tls','DoT')):
                if name in details:lines.append(label+' · '+ui.console.scalar(details[name]))
            if not check['ok']:
                lines.append('Источник · '+check['source']+' · проверьте журнал службы')
                if check.get('error_type'):lines.append('Ошибка · '+check['error_type'])
        lines.append('Это локальные проверки. Вход с устройства и переключение резерва проверяются отдельно.')
    else:return False
    report(ui,title,lines)
    return True

def browse(ui,value,heading='Подробности'):
    """Large diagnostic results open one record at a time; no recursive dump."""
    excluded=ui.console.HIDDEN|{'download_sha256','final_url','download_url'}
    if isinstance(value,dict):
        scalars=[(k,v) for k,v in value.items() if k not in excluded and not isinstance(v,(dict,list))]
        children=[(k,v) for k,v in value.items() if k not in excluded and isinstance(v,(dict,list))]
        lines=[ui.console.label(k)+': '+ui.console.scalar(v) for k,v in scalars]
        if not children:
            text(ui,heading,lines or ['Данных нет.']);return
        while True:
            selected=ui.select_items(heading,[{'id':str(i),'label':ui.console.label(k)+' · '+str(len(v))} for i,(k,v) in enumerate(children)],intro='\n'.join(lines))
            if selected is None:return
            key,child=children[int(selected)]
            browse(ui,child,ui.console.label(key))
    elif isinstance(value,list):
        def label(item,index):
            if not isinstance(item,dict):return ui.console.scalar(item)
            title=next((str(item[k]) for k in ('label','name','title','domain','tag','id') if item.get(k)), 'Запись '+str(index+1))
            if title==item.get('id') and re.fullmatch('[a-fA-F0-9]{24,}', title):
                title=f'Запись №{index+1} · …{title[-8:]}'
            state=item.get('state',item.get('status'))
            return title+(' · '+ui.console.scalar(state) if state is not None else '')
        while True:
            selected=ui.select_items(heading,[{'id':str(i),'label':label(item,i)} for i,item in enumerate(value)])
            if selected is None:return
            browse(ui,value[int(selected)],heading+' • '+str(int(selected)+1))
    else:text(ui,heading,[ui.console.scalar(value)])

def text(ui,heading,lines):
    import original_menu as original
    # Treat server labels as data, not terminal instructions.
    clean=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','', '\n'.join(str(line) for line in lines))
    clean=''.join(c for c in clean if c.isprintable() or c in '\n\t')
    from original_menu_bridge import TerminalUI
    try:TerminalUI().textbox(heading,clean)
    except original.MainMenu:raise ui.MainMenu()
    finally:ui.console.entered()

def xray(ui,kind,row):
    labels={'inbounds':'Вход Xray','outbounds':'Выход Xray','balancers':'AUTO-группа','dns':'Источник DNS'}
    lines=[]
    if kind=='inbounds':
        lines=['Имя: '+str(row['tag']),'Внутренний адрес: '+str(row['listen'])+':'+str(row['port']),
               'Протокол: '+str(row['protocol']),'Транспорт ядра: '+row['transport'],
               'Защита внутри ядра: '+row['security'],'Учётных записей: '+str(row['clients']),
               'Определение домена: '+('включено' if row['sniffing'] else 'выключено'),
               'Только для маршрутизации: '+('да' if row['route_only'] else 'нет')]
        if row['security']=='none':lines+=['','Это внутренний вход. Внешний TLS может завершаться в Nginx; его состояние проверяется отдельно.']
    elif kind=='outbounds':
        lines=['Имя: '+str(row['tag']),'Протокол: '+row['protocol'],'Транспорт: '+row['transport'],
               'Защита: '+row['security'],'Mux: '+('включён' if row['mux_enabled'] else 'выключен')]
        if row['mux_enabled']:lines.append('Параллельность: '+str(row['mux_concurrency']))
        lines+=['Назначение: '+str(p['address'])+':'+str(p['port']) for p in row['peers']]
        if row.get('domain_strategy'):lines.append('Выбор IP: '+row['domain_strategy'])
    elif kind=='balancers':
        lines=['Группа: '+str(row.get('tag')),'Выходы:']+['• '+str(v) for v in row.get('selector',[])]+['Резерв: '+str(row.get('fallbackTag','не указан'))]
    else:lines=['Адрес: '+row['endpoint']]+(['Личный путь скрыт в диагностике.'] if row.get('path_hidden') else [])
    text(ui,labels[kind],lines)

def routing(ui,node=None,search='',own=False):
    filters={'all':'Все условия','site':'По домену или GeoSite','ip':'По адресу или GeoIP',
             'block':'Блокировки','direct':'Выход с этой ноды','custom':'Только мои правила'}
    if own:filters.pop('custom')
    mode='all'
    while True:
        rows=ui.read_payload('routing-list',{'search':search},node)
        if rows is None:return
        import route_menu
        if own:rows=[r for r in rows if r['custom']]
        def matches(row):
            return {'all':True,'site':bool(row['domain']),'ip':bool(row['ip']),
                    'block':row['destination']=='block','direct':row['destination']=='direct',
                    'custom':row['custom']}[mode]
        rows=[r for r in rows if matches(r)]
        def label(row):
            values=row['domain'] or row['ip']
            match=route_menu.item_label(values[0]) if values else ', '.join(row['protocol'] or ['служебное условие'])
            if len(values)>1:match+=' +'+str(len(values)-1)
            prefix='' if own else '№'+str(row['index']+1)+' · '
            dest=row['destination']
            short={'direct':'выход с '+ui.console.node_label(node),'block':'⛔ запрет'}
            if len(match)>32:match=match[:30]+'…'
            return prefix+match+' → '+short.get(dest,ui.route_label(dest,node))
        actions={'N':'➕️ Добавить на этой ноде'} if own else {}
        actions['T']='🗂 Фильтр по условию или выходу'
        actions['F']='🔎 Поиск по всем условиям'
        if search or mode!='all':actions['C']='↩ Сбросить фильтры'
        picked=ui.select_items(('🖥 Мои правила · ' if own else '📋 Все правила · ')+ui.console.node_label(node),
            [{'id':str(r['index']),'label':label(r)} for r in rows],actions=actions,local_search=False,
            intro=filters[mode]+(' · '+search if search else '')+' · '+str(len(rows))+
                  ('\nМожно менять, копировать и удалять.' if own else '\nПервое совпадение определяет выход.'))
        if picked=='@T':
            mode=route_menu.choose(ui,'Какие правила показать?',filters) or mode
            continue
        if picked=='@N':
            route_menu.server(ui,node)
            continue
        if picked=='@C':
            search=''
            mode='all'
            continue
        if picked is None:return
        if picked=='@F':
            value=ui.prompt('Домен, IP или название · 0 назад: ')
            if value!='0':search=value.strip();mode='all'
            continue
        row=next(r for r in rows if str(r['index'])==picked)
        lines=['Позиция: '+str(row['index']+1),'Направление: '+ui.route_label(row['destination'],node),
               'Управление: '+('своё правило' if row['custom'] else 'служебное правило / правило каскада'),
               'Персональных условий: '+str(row['users'])]
        for key,label_ in [('domain','Домены'),('ip','Сети'),('protocol','Протоколы')]:
            if row[key]:lines+=['',label_+':']+['• '+route_menu.item_label(str(v)) for v in row[key]]
        if row.get('network'):lines.append('Транспорт: '+row['network'].upper())
        if row.get('port'):lines.append('Порты: '+str(row['port']))
        if not row['custom']:
            lines.append('Системное правило. Здесь доступен только просмотр.')
            text(ui,'🧭 Карточка правила',lines)
            continue
        if row['custom']:
            values=row['domain'] or row['ip']
            scope='Выбранный профиль' if row['users'] else 'Все прямые и каскады на ноде'
            if row['users']:
                info=ui.read_payload('routing-choices',node=node) or {}
                key=info.get('bindings',{}).get(row['id'])
                scope=info.get('profiles',{}).get(key,'Профиль не определён')
            intro=scope+'\n'+route_menu.describe(row) if len(values)==1 else scope+'\n'+label(row)
            if row.get('regional_exception'):
                intro='🔓 Исключение из блокировки РФ\n'+intro
                lines.insert(0,'🔓 Исключение из блокировки РФ')
            if len(values)==1:intro+='\n→ '+ui.route_label(row['destination'],node)
            picked=ui.select_items('🧭 Моё правило',[{'id':'edit','label':'✏ Изменить'},{'id':'copy','label':'📋 Создать копию с правкой'},{'id':'details','label':'🔎 Все условия'},{'id':'delete','label':'🗑 Удалить'}],intro=intro)
            if picked=='details':text(ui,'🧭 Условия правила',lines)
            if picked in ('edit','copy'):
                route_menu.server(ui,node,edit=row if picked=='edit' else None,copy_from=row if picked=='copy' else None)
                continue
            if picked=='delete':ui.rpc('routing-remove',{'id':row['id'].removeprefix('dkbox-custom-')},node,True)

def history(ui,node=None):
    while True:
        report=ui.send_request({'action':'history'},node)
        if not isinstance(report,dict) or not isinstance(report.get('operations'),list) or report.get('ok') is False:
            ui.show(report or {'ok':False,'output':'Ответ истории не получен'})
            ui.print('История операций недоступна. Пустой список не подтверждён.');return
        rows=report.get('operations',[])
        def date(row):return datetime.fromtimestamp(row['created']).astimezone().strftime('%d.%m %H:%M')
        picked=ui.select_items('📋 История операций',[{'id':r['id'],'label':date(r)+' · '+ui.console.ACTION_NAMES.get(r['action'],r['action'])+' · '+ui.console.scalar(r['state'])} for r in rows],actions={'R':'🔄 Обновить'})
        if picked is None:return
        if picked=='@R':continue
        row=next(r for r in rows if r['id']==picked)
        lines=['Операция: '+ui.console.ACTION_NAMES.get(row['action'],row['action']),
               'Время: '+date(row),'Состояние: '+ui.console.scalar(row['state']),'Номер: '+row['id']]
        result=row.get('result')
        if result is not None:
            lines.append('Подтверждённый результат: '+('успешно' if result.get('ok') else 'ошибка / отмена'))
        else:lines.append('Результат выполнения пока не записан.')
        text(ui,'📋 Карточка операции',lines)
        if result is not None:
            selected=ui.select_items('Результат операции',[{'id':'details','label':'🔎 Открыть подробности результата'}])
            if selected:ui.show(result,row['action'])
