"""Numbered record picker shared by every native menu.

Selection is an in-memory draft. Leaving a screen never submits it.
"""

def select(ui, heading, items, multiple=False, selected=(), actions=None, intro=None, *, local_search=True):
    if not items and not actions:
        ui.print('Нет доступных записей для выбора.')
        return None
    keys=[row['id'] for row in items]
    if len(set(keys))!=len(keys):raise ValueError('Повторяющиеся записи в списке')
    selected=set(selected)
    if not selected<=set(keys):raise ValueError('Назначенные записи отсутствуют в каталоге; сначала восстановите каталог.')
    query='';page=0;size=6
    while True:
        filtered=[row for row in items if query.casefold() in (row['label']+' '+str(row['id'])).casefold()]
        pages=max(1,(len(filtered)+size-1)//size);page=min(page,pages-1)
        visible=filtered[page*size:(page+1)*size]
        ui.title(heading)
        if intro:ui.print(intro)
        if multiple:ui.print('Выбрано: '+str(len(selected))+' · изменения ещё не сохранены')
        if pages>1:ui.print('Страница '+str(page+1)+' из '+str(pages))
        if query:ui.print('Поиск: '+query)
        if not filtered:ui.print('Совпадений нет.')
        choices=[('record',row['id'],('✅ ' if row['id'] in selected else '⬜ ' if multiple else '')+row['label']) for row in visible]
        if multiple:choices.append(('done',None,'💾 Сохранить выбор'))
        choices.extend(('action',key,label) for key,label in (actions or {}).items())
        if page+1<pages:choices.append(('next',None,'▶ Следующая страница'))
        if page:choices.append(('prev',None,'◀ Предыдущая страница'))
        if local_search and (len(items)>size or query):choices.append(('search',None,'🔎 Найти запись'))
        if query:choices.append(('reset',None,'↩ Показать все записи'))
        if multiple and selected:choices.append(('clear',None,'➖ Снять весь выбор'))
        for index,(_,_,label) in enumerate(choices,1):ui.menu(str(index)+'. '+label)
        ui.menu('0. Назад · M. Главное меню')
        answer=ui.prompt()
        if answer=='0':return None
        if not answer.isdigit() or not 1<=int(answer)<=len(choices):
            ui.print('Выберите номер показанного пункта.');continue
        action,key,_=choices[int(answer)-1]
        if action=='record':
            if not multiple:return key
            selected.symmetric_difference_update({key})
        elif action=='done':return [row['id'] for row in items if row['id'] in selected]
        elif action=='action':return '@'+key
        elif action=='next':page+=1
        elif action=='prev':page-=1
        elif action=='search':
            value=ui.prompt('Что найти (0 — назад): ')
            if value!='0':query=value;page=0
        elif action=='reset':query='';page=0
        elif action=='clear':
            if ui.yes_no('Снять весь выбор в черновике? 1 — да; 2 — нет: '):selected.clear()
