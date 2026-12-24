"""Numbered record picker shared by every native menu.

Selection is an in-memory draft. Leaving a screen never submits it.
"""

import operator_console as console
import shutil


def record_pages(rows, multiple, intro, actions, search):
    """Keep record rows together and leave room for the picker's own controls."""
    if not console.interactive():
        return [rows[n:n+6] for n in range(0,len(rows),6)] or [[]]
    width=console.option_width()
    controls=list((actions or {}).values())
    if multiple:controls+=['💾 Сохранить выбор','➖ Снять весь выбор']
    reserve=8+int(multiple)
    reserve+=sum(len(console.wrap(line)) for line in str(intro or '').splitlines())
    reserve+=sum(len(console.wrap(console.menu_label(line),width)) for line in controls)
    available=max(2,shutil.get_terminal_size((48,24)).lines-reserve)
    costs=[]
    for row in rows:
        label='⬜ '+row['label'] if multiple else console.menu_label(row['label'])
        costs.append(len(console.wrap(label,width)))
    if len(rows)<=6 and sum(costs)<=available:return [rows]
    available=max(2,available-3-int(search))
    pages=[[]]
    used=0
    for row,cost in zip(rows,costs):
        if pages[-1] and (used+cost>available or len(pages[-1])==6):
            pages.append([])
            used=0
        pages[-1].append(row)
        used+=cost
    return pages

def select(ui, heading, items, multiple=False, selected=(), actions=None, intro=None, *, local_search=True):
    if not items and not actions:
        ui.print('Нет доступных записей для выбора.')
        return None
    keys=[row['id'] for row in items]
    if len(set(keys))!=len(keys):raise ValueError('Повторяющиеся записи в списке')
    selected=set(selected)
    if not selected<=set(keys):raise ValueError('Назначенные записи отсутствуют в каталоге; сначала восстановите каталог.')
    continuous=console.cursor_enabled() and hasattr(ui,'record_option')
    previous=None
    query='';page=0;layout=None
    while True:
        current=(query,shutil.get_terminal_size((48,24)))
        if current!=layout:
            filtered=[row for row in items if console.match_words(query,row['label']+' '+str(row['id']))]
            groups=[filtered] if continuous else record_pages(filtered,multiple,intro,actions,local_search)
            layout=current
        pages=len(groups);page=min(page,pages-1)
        visible=groups[page]
        ui.title(heading)
        if intro:ui.print(intro)
        if multiple:ui.print('Выбрано '+str(len(selected))+' · выбор ещё не сохранён')
        if pages>1:ui.print('Страница '+str(page+1)+' из '+str(pages))
        if query:ui.print('Поиск · '+query+' · найдено '+str(len(filtered)))
        if not filtered:ui.print('Совпадений нет.')
        choices=[('record',row['id'],('✅ ' if row['id'] in selected else '⬜ ' if multiple else '')+row['label']) for row in visible]
        if multiple:choices.append(('done',None,'💾 Сохранить выбор'))
        choices.extend(('action',key,label) for key,label in (actions or {}).items())
        if page+1<pages:choices.append(('next',None,'▶ Следующая страница'))
        if page:choices.append(('prev',None,'◀ Предыдущая страница'))
        if local_search and (pages>1 or query):choices.append(('search',None,'🔎 Найти запись'))
        if query:choices.append(('reset',None,'↩ Показать все записи'))
        if multiple and selected:choices.append(('clear',None,'➖ Снять весь выбор'))
        if continuous:
            answer=console.cursor(heading,[(str(i),v) for i,(_,_,v) in enumerate(choices,1)],
                                  initial=previous,search=local_search,
                                  done=str(len(visible)+1) if multiple else None)
            console.entered()
            if answer=='M':raise ui.MainMenu()
            previous=answer
        else:
            for index,(_,_,label) in enumerate(choices,1):
                if hasattr(ui,'record_option'):ui.record_option(index,label)
                else:ui.menu(str(index)+'. '+console.clean_label(label))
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
            if value not in ('','0'):query=value;page=0
        elif action=='reset':query='';page=0
        elif action=='clear':
            if ui.yes_no('Снять весь выбор? 1 — да · 2 — нет: '):selected.clear()
