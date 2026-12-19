"""Selected object cards instead of printing complete infrastructure dumps."""
from datetime import datetime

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
    import re
    clean=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','', '\n'.join(str(line) for line in lines))
    clean=''.join(c for c in clean if c.isprintable() or c in '\n\t')
    try:original.UI().textbox(heading,clean)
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

def routing(ui,node=None,search=''):
    while True:
        rows=ui.read_payload('routing-list',{'search':search},node)
        if rows is None:return
        def label(row):
            match=', '.join(row['domain'][:2] or row['ip'][:2] or row['protocol'] or ['служебное условие'])
            return str(row['index']+1)+'. '+match+' → '+ui.route_label(row['destination'],node)
        picked=ui.select_items('🧭 Правила маршрутизации',[{'id':str(r['index']),'label':label(r)} for r in rows],
                              actions={'F':'🔎 Найти домен / IP'},intro='Правила выполняются сверху вниз. Выберите правило для подробностей.')
        if picked is None:return
        if picked=='@F':
            search=ui.prompt('Домен, IP или название (0 — назад): ')
            if search=='0':search=''
            continue
        row=next(r for r in rows if str(r['index'])==picked)
        lines=['Позиция: '+str(row['index']+1),'Направление: '+ui.route_label(row['destination'],node),
               'Управление: '+('своё правило' if row['custom'] else 'служебное правило / правило каскада'),
               'Персональных условий: '+str(row['users'])]
        for key,label_ in [('domain','Домены'),('ip','Сети'),('protocol','Протоколы')]:
            if row[key]:lines+=['',label_+':']+['• '+str(v) for v in row[key]]
        if row.get('network'):lines.append('Транспорт: '+row['network'].upper())
        if row.get('port'):lines.append('Порты: '+str(row['port']))
        text(ui,'🧭 Карточка правила',lines)
        if row['custom']:
            picked=ui.select_items('Действия с правилом',[{'id':'edit','label':'✏ Изменить на месте'},{'id':'copy','label':'📋 Создать похожее для других адресов'},{'id':'delete','label':'🗑 Удалить это правило'}],intro=('Только выбранные учётные записи.' if row.get('users') else 'Правило всей ноды.')+' Изменение сохраняет позицию.')
            if picked in ('edit','copy') and (row.get('network') or row.get('port') or row.get('users') or row['destination'] not in ('direct','block') or row['id'].startswith('dkbox-custom-scope-')):
                import route_menu
                try:route_menu.server(ui,node,row if picked=='edit' else None)
                except ValueError as exc:ui.print('⚠ '+str(exc))
                continue
            if picked in ('edit','copy'):
                import secrets
                current=[v.removeprefix('domain:') for v in row['domain'] or row['ip']]
                ui.print('Сейчас · '+', '.join(current))
                raw=ui.prompt('Домены или сети через пробел · 0 назад'+(' · Enter оставить адреса' if picked=='edit' else '')+' → ').strip()
                if raw=='0' or (not raw and picked=='copy'):continue
                values=raw.replace(',',' ').split() if raw else current
                target=ui.select_items('Действие',[{'id':'direct','label':ui.route_label('direct',node)},{'id':'block','label':'⛔ Заблокировать'}])
                if target is None:continue
                identifier=row['id'].removeprefix('dkbox-custom-') if picked=='edit' else 'rule-'+secrets.token_hex(6)
                ui.rpc('routing-edit' if picked=='edit' else 'routing-add',dict(id=identifier,domains=values,target=target),node,True)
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
