"""Selection only. Route mutations still use the normal Xray and subscription previews."""
import secrets
from route_services import normalize
from route_menu import choose


def show_value(value):
    if value.startswith('full:'):
        return 'Точно · '+value[5:]
    return value if '/' in value else value+' и поддомены'


def scope(ui,values):
    values=list(dict.fromkeys(normalize(x) for x in values))
    if not values:
        return
    domains=[x for x in values if '/' not in x and not x.startswith('full:')]
    if not domains:
        return values
    mode=choose(ui,'Охват · '+', '.join(domains[:2]),{
        'exact':'Только '+domains[0] if len(domains)==1 else 'Только указанные имена',
        'tree':'Домен и все его поддомены' if len(domains)==1 else 'Все имена и их поддомены'})
    if mode:
        return [('full:'+x if x in domains and mode=='exact' else x) for x in values]


def sites(ui,name=None):
    import route_sites
    if not name:
        name=ui.prompt('Название сервиса · 0 назад: ').strip()
    if not name or name=='0':
        return
    route_sites.query_name(name)
    if ui.prompt('В Wikidata будет отправлено только «'+name+'». 1 — найти сайт · 0 назад: ')!='1':
        return
    data=ui.console.waiting_call(lambda:route_sites.lookup(name),'Ищу указанные сайты в Wikidata')
    if not data.get('items'):
        ui.print(data.get('error') or 'Сайт не найден. Можно указать домен вручную.')
        return
    warning='Проверьте адрес. В базе возможны ошибки и одноимённые сервисы. Показаны сайты, а не все серверы приложения.'
    if data['partial']:
        warning+=' Часть ответов недоступна.'
    host=ui.select_items('Сайты · Wikidata',[
        dict(id=r['host'],label=r['host']+' · '+r['label']+' · '+r['entity']) for r in data['items']],intro=warning)
    if host:
        return scope(ui,[host])


def activity(ui,node,query=None):
    if query is None:
        query=ui.prompt('Домен, IP или часть имени · Enter последние · 0 назад: ').strip()
    if query=='0':
        return
    duration=choose(ui,'За какой период показать подключения Xray',{'5':'5 минут','15':'15 минут','60':'Час'})
    if not duration:
        return
    minutes=int(duration)
    focus=None
    while True:
        params=dict(minutes=minutes,query=focus or query,related=bool(focus))
        data=ui.read_payload('routing-observed',params,node)
        if not data:
            return
        if data.get('error'):
            ui.print(data['error'])
            return
        title='Одновременно с '+focus if focus else 'Журнал ноды · '+(query or 'все')
        intro=data['source']+' · '+str(minutes)+' мин · подключений '+str(data['total'])
        if data['limited']:
            intro+=' · выборка ограничена 2000 записями или 2 МиБ файла'
        if focus:
            intro+='\nТо же подключение, ±20 секунд. Совпадение по времени не доказывает связь с приложением.'
        if not data['items']:
            if not data['total']:
                ui.print(intro+'\nНет доступных записей для этого поиска. Журналирование не менялось.')
                return
            ui.print(intro+'\n'+('Нет совпадений для этого подключения за выбранное время.' if focus else 'Подходящих подключений нет.'))
            if focus:
                focus=None
                ui.prompt('Enter — вернуться к результатам: ')
                continue
            return
        records=[dict(id=r['host'],label=r['host']+' · '+str(r['hits'])+' раз · '+r['last']+
                      ' · '+', '.join(r['ports'])) for r in data['items']]
        actions={'R':'Обновить','S':'Выбрать несколько адресов'}
        selected=ui.select_items(title,records,actions=actions,intro=intro)
        if selected=='@R':
            continue
        if selected=='@S':
            many=ui.select_items('Проверьте выбранные адреса',records,multiple=True,intro=intro)
            if many:
                return scope(ui,many)
            continue
        if not selected:
            if focus:
                focus=None
                continue
            return
        choices={'use':'Использовать адрес'}
        if not focus:
            choices['near']='Что ещё открывалось рядом по времени'
        pick=choose(ui,selected,choices)
        if pick=='use':
            return scope(ui,[selected])
        if pick=='near':
            focus=selected


def coordinator(ui):
    import cluster_menu
    if cluster_menu.CONFIG.is_file():
        cfg=cluster_menu.settings()
        primary=cluster_menu.local(cfg,'status')['state']['primary']
        if primary!=cfg['node']:
            ui.print('Библиотекой сервисов управляет '+primary.upper())
            if ui.prompt('1 — открыть консоль управления · 0 назад: ')=='1':
                cluster_menu.open_console(cfg)
            return False
    return True


def library(ui):
    return ui.read_payload('routing-services',{'op':'list'})


def save(ui,state,op,item=None):
    params=dict(op=op,expected=state['revision'])
    if op=='delete':
        params['id']=item['id']
    elif item:
        params['item']=item
    result=ui.rpc('routing-service-save',params,mutation=True,display=False)
    if result:
        ui.print('✅ Категории сохранены. Действующие правила не менялись.' if result.get('ok')
                 else 'Не удалось сохранить категории. Обновите список.')
    return bool(result and result.get('ok'))


def add_values(ui,node):
    source=choose(ui,'Добавить в категорию',{
        'manual':'Ввести домены, IP или сети','events':'Выбрать из журнала Xray','site':'Найти сайт по названию'})
    if source=='events':
        return activity(ui,node)
    if source=='site':
        return sites(ui)
    if source=='manual':
        raw=ui.prompt('Адреса через пробел или запятую · 0 назад: ').strip()
        if raw and raw!='0':
            return scope(ui,raw.replace(',',' ').split())


def append(ui,node,values=None):
    if not coordinator(ui):
        return
    state=library(ui)
    if not state:
        return
    which='new'
    if state['rows'] and values:
        which=choose(ui,'Куда сохранить',{'new':'Создать категорию',**{r['id']:r['name'] for r in state['rows']}})
    if not which:
        return
    if which=='new':
        name=ui.prompt('Название новой категории · 0 назад: ').strip()
        if name in ('','0'):
            return
        row=dict(name=name,id=secrets.token_hex(8),values=[])
    else:
        row=next(r for r in state['rows'] if r['id']==which)
    values=values or add_values(ui,node)
    if values:
        save(ui,state,'create' if which=='new' else 'edit',
             dict(row,values=list(dict.fromkeys(row['values']+values))))


def grouped(ui,values):
    domains=[v for v in values if '/' not in v]
    networks=[v for v in values if '/' in v]
    if domains and networks:
        pick=choose(ui,'Домены и IP применяются отдельными правилами',{
            'domains':'Только домены · '+str(len(domains)),
            'networks':'Только IP и сети · '+str(len(networks))+' · могут быть общими для других сайтов'})
        return {'domains':domains,'networks':networks}.get(pick)
    return values


def categories(ui,node):
    if not coordinator(ui):
        return
    while True:
        state=library(ui)
        if not state:
            return
        options={'new':'➕ Создать категорию'}
        if state['undo']:
            options['undo']='↩ Отменить последнее изменение библиотеки'
        options.update({r['id']:r['name']+' · адресов в списке '+str(len(r['values'])) for r in state['rows']})
        key=choose(ui,'Мои категории сервисов',options)
        if not key:
            return
        if key=='new':
            append(ui,node)
            continue
        if key=='undo':
            save(ui,state,'undo')
            continue
        row=next(r for r in state['rows'] if r['id']==key)
        values=row['values']
        actions={'route':'➕ Создать правило из этих адресов','show':'📋 Все адреса','add':'📥 Добавить адреса',
                 'remove':'Убрать адреса','rename':'Переименовать','delete':'Удалить категорию'}
        pick=ui.select_items(row['name'],[dict(id=k,label=v) for k,v in actions.items()],
                  intro='\n'.join(map(show_value,values[:4]))+'\nИзменения категории не меняют уже созданные правила.')
        if pick=='route':
            import route_menu
            route_menu.assign(ui,node,values,allow_save=False)
        elif pick=='show':
            from report_cards import text
            text(ui,row['name'],[show_value(x) for x in values])
        elif pick=='delete':
            save(ui,state,'delete',row)
        elif pick=='rename':
            name=ui.prompt('Новое имя · 0 назад: ').strip()
            if name and name!='0':
                save(ui,state,'edit',dict(row,name=name))
        elif pick=='add':
            extra=add_values(ui,node)
            if extra:
                save(ui,state,'edit',dict(row,values=list(dict.fromkeys(values+extra))))
        elif pick=='remove':
            remove=ui.select_items('Убрать из категории',[dict(id=v,label=show_value(v)) for v in values],multiple=True)
            if remove:
                keep=[v for v in values if v not in remove]
                if not keep:
                    ui.print('Для удаления всех адресов выберите «Удалить категорию».')
                else:
                    save(ui,state,'edit',dict(row,values=keep))
