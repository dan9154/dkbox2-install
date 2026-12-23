"""Responsive terminal widgets. Uses Ubuntu's standard-library curses only.

No package download is required to display the installer. Plain mode is usable
with screen readers and terminals without cursor control.
"""
import getpass
import os
import shutil
import sys
import unicodedata


def clean(value):
    return ''.join(c for c in str(value) if ord(c)>=32 and ord(c)!=127 and not 0x80<=ord(c)<0xa0)


def cells(value):
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in ('W','F') else 1 for c in value)


def clip(value,width):
    out=''
    for c in clean(value):
        if cells(out+c)>max(0,width):break
        out+=c
    return out


def wrap(value,width):
    width=max(1,width);rows=[];line=''
    for word in clean(value).split(' '):
        if not word:continue
        if line and cells(line+' '+word)>width:rows.append(line);line=''
        while cells(word)>width:
            part=clip(word,width)
            if not part:part=word[0]
            rows.append(part);word=word[len(part):]
        if word:line=(line+' '+word).strip()
    if line or not rows:rows.append(line)
    return rows


class Cancel(Exception):pass


class Terminal:
    def __init__(self,screen=None):
        self.screen=screen;self.offset=0
        if screen is not None:
            import curses
            self.curses=curses;curses.curs_set(0);screen.keypad(True)
            if curses.has_colors():
                curses.start_color();curses.use_default_colors()
                curses.init_pair(1,curses.COLOR_CYAN,-1)
                curses.init_pair(2,curses.COLOR_BLACK,curses.COLOR_CYAN)
                curses.init_pair(3,curses.COLOR_YELLOW,-1)
    @property
    def size(self):
        if self.screen:return self.screen.getmaxyx()
        size=shutil.get_terminal_size((80,24));return size.lines,size.columns

    def draw(self,title,rows,footer='',selected=None,offset=None):
        h,w=self.size;width=max(1,w-4)
        if self.screen:
            s=self.screen;c=self.curses;s.erase()
            def put(y,text,attr=0):
                if 0<=y<h-1:
                    try:s.addstr(y,2 if w>4 else 0,clip(text,width),attr)
                    except c.error:pass
            put(0,'DKBOX 2.0  /  '+getattr(self,'section','Установка'),c.color_pair(1) if c.has_colors() else c.A_BOLD)
            put(1,title,c.A_BOLD)
            put(2,'─'*width)
            viewport=max(1,h-7)
            first,last=selected if isinstance(selected,tuple) else (selected,selected)
            start=max(0,offset if offset is not None else (last or 0)-viewport+1)
            if first is not None and first<start:start=first
            for i,text in enumerate(rows[start:start+viewport]):
                attr=(c.color_pair(2) if c.has_colors() else c.A_REVERSE) if first is not None and first<=start+i<=last else 0
                put(3+i,text.ljust(width) if attr else text,attr)
            if len(rows)>viewport:put(h-4,str(start+1)+'–'+str(min(len(rows),start+viewport))+' / '+str(len(rows)),c.A_DIM)
            for i,line in enumerate(wrap(footer,width)[:2]):put(h-3+i,line,c.color_pair(3) if c.has_colors() else 0)
            s.refresh()
        else:
            print('\n'+'─'*min(width,76));print('DKBOX 2.0 · '+clean(title))
            for row in rows:
                for line in wrap(row,width):print(line)
            if footer:print(footer)

    def key(self,timeout=None):
        if not self.screen:return input('> ').strip()
        c=self.curses;self.screen.timeout(-1 if timeout is None else timeout)
        try:k=self.screen.get_wch()
        except c.error:return ''
        table={c.KEY_UP:'up',c.KEY_DOWN:'down',c.KEY_LEFT:'left',c.KEY_RIGHT:'right',
               c.KEY_PPAGE:'pgup',c.KEY_NPAGE:'pgdn',c.KEY_RESIZE:'resize',c.KEY_BACKSPACE:'backspace',c.KEY_DC:'delete',c.KEY_HOME:'home',c.KEY_END:'end',c.KEY_ENTER:'enter'}
        if isinstance(k,int):return table.get(k,'')
        return {'\n':'enter','\r':'enter','\x1b':'esc','\x03':'cancel','\x7f':'backspace','\b':'backspace','\t':'tab'}.get(k,k)

    def installation(self,view,detail=False,offset=0):
        """Persistent foreground progress screen, compact on a phone."""
        footer='K доступы · P проверки · L журнал · D ошибки · Q выйти'
        if view['state']=='awaiting_external_acceptance':footer+=' · A приёмка'
        if view['state']=='accepted':footer+=' · M управление'
        if detail:
            self.draw('Журнал установки',view['events'] or ['Ожидание первого этапа'],footer+' · ↑↓ прокрутка',offset=offset)
            return
        if not self.screen:
            percent=str(round(view['percent'],1))+'%' if view['percent'] is not None else 'подготовка'
            self.draw('Установка · '+view['title'],[percent+' по этапам · '+str(view['done'])+'/'+str(view['total']),
                'Прошло: '+view['elapsed'],view['current'],*view.get('activity',[]),*view['messages']],footer)
            return
        s=self.screen;c=self.curses;h,w=self.size;s.erase()
        margin=2 if w<70 else max(4,(w-104)//2);width=max(1,w-2*margin)
        cyan=c.color_pair(1) if c.has_colors() else c.A_BOLD
        amber=c.color_pair(3) if c.has_colors() else c.A_BOLD
        def put(y,text,attr=0,center=False):
            if 0<=y<h-1:
                text=clip(text,width);x=max(margin,(w-cells(text))//2) if center else margin
                try:s.addstr(y,x,text,attr)
                except c.error:pass
        # Wordmark stays readable in a 40-column phone terminal; no giant art.
        y=1
        put(y,'[ DKBOX 2.0 ]',cyan,True);y+=1
        put(y,'УСТАНОВКА СЕРВЕРА',c.A_BOLD,True);y+=2
        if view.get('notice'):put(y,view['notice'],amber,True);y+=1
        put(y,view['title'],c.A_BOLD);y+=2
        label=f"{view['percent']:.1f}%" if view['percent'] is not None else '—'
        bar_width=max(1,width-cells(label)-2)
        filled=int(bar_width*(view['percent'] or 0)/100)
        put(y,'━'*filled+'─'*(bar_width-filled)+'  '+label,cyan);y+=1
        caption=str(view['done'])+' из '+str(view['total'])+' этапов · '+view['elapsed']
        for line in wrap(caption,width):put(y,line,c.A_DIM);y+=1
        y+=1
        lead='Последний этап: ' if view['state'] in ('failed','expired','interrupted','launch_failed') else 'Сейчас: '
        for line in wrap(lead+view['current'],width):put(y,line,c.A_BOLD);y+=1
        for message in view.get('activity',[]):
            for line in wrap(message,width):
                if y<h-5:put(y,line,cyan);y+=1
        if view['stage_time'] and h-y>6:put(y,'Этот этап: '+view['stage_time'],c.A_DIM);y+=1
        if view['following'] and not view['messages'] and h-y>7:
            for line in wrap('Далее: '+view['following'],width):put(y,line,c.A_DIM);y+=1
        # Acceptance/error notices take priority over optional next-stage detail.
        for message in view['messages']:
            for line in wrap(message,width):
                if y<h-4:put(y,line,amber);y+=1
        for i,line in enumerate(wrap(footer,width)[:2]):put(h-3+i,line,amber)
        s.refresh()

    def select(self,title,items,initial=0,help=''):
        index=max(0,min(initial,len(items)-1))
        if not self.screen:
            self.draw(title,[str(i+1)+'. '+label for i,(_,label) in enumerate(items)],help+' · Enter — выбранный: '+str(index+1)+'; 0 — назад')
            while True:
                value=self.key()
                if value=='0':return None
                if not value:return items[index][0]
                if value.isdigit() and 1<=int(value)<=len(items):return items[int(value)-1][0]
                print('Введите номер из списка.')
        while True:
            rows=[];selected=(0,0)
            for i,(_,label) in enumerate(items):
                parts=wrap(label,max(1,self.size[1]-8));first=len(rows)
                rows.extend([('› ' if i==index else '  ')+parts[0]]+['    '+p for p in parts[1:]])
                if i==index:selected=(first,len(rows)-1)
            self.draw(title,rows,'↑↓ выбор · Enter принять · Esc назад  '+help,selected=selected)
            k=self.key()
            if k in ('esc','cancel'):return None
            if k in ('up','k'):index=(index-1)%len(items)
            if k in ('down','j','tab'):index=(index+1)%len(items)
            if k in ('enter',' '):return items[index][0]

    def message(self,title,text):
        width=max(1,self.size[1]-4);rows=[]
        for line in text.splitlines():rows+=wrap(line,width)
        if not self.screen:self.draw(title,rows,'Enter — продолжить');self.key();return
        offset=0
        while True:
            self.draw(title,rows,'Enter — продолжить / закрыть · ↑↓ прокрутка',offset=offset)
            k=self.key()
            if k in ('enter','esc','cancel'):return
            if k=='down':offset=min(max(0,len(rows)-1),offset+1)
            if k=='up':offset=max(0,offset-1)

    def edit(self,field,value):
        if field.multiple:
            selected=set(value.split());index=0
            while True:
                items=[(key,('[✓] ' if key in selected else '[ ] ')+label) for key,label in field.choices]
                items+=[('_done','Сохранить выбор'),('_back','Назад без изменений')]
                choice=self.select(field.label,items,index,'Space / Enter — переключить')
                if choice in (None,'_back'):return value
                if choice=='_done':return ' '.join(key for key,_ in field.choices if key in selected)
                index=next(i for i,(key,_) in enumerate(items) if key==choice)
                if choice in selected:selected.remove(choice)
                else:selected.add(choice)
        if field.choices:
            keys=[key for key,_ in field.choices]
            selected=self.select(field.label,field.choices,keys.index(value) if value in keys else 0)
            return value if selected is None else selected
        if not self.screen:
            print(field.help)
            reader=getpass.getpass if field.secret else input
            answer=reader(field.label+(' [задано]' if field.secret and value else ' ['+value+']' if value else '')+': ')
            if answer=='/назад':return value
            return answer or value
        position=len(value)
        while True:
            width=max(1,self.size[1]-4)
            masked='•'*len(value) if field.secret else value
            cursor='▏';shown=masked[:position]+cursor+masked[position:]
            parts=wrap(shown,width);help_rows=wrap(field.help,width)
            # Keep the caret visible in long input, even on a phone.
            before=wrap(masked[:position]+cursor,width)
            start=max(0,len(before)-3)
            rows=help_rows[:3]+['']+parts[start:start+max(2,self.size[0]-12)]
            self.draw(field.label,rows,'Enter сохранить · Esc назад · ←→ курсор')
            k=self.key()
            if k=='enter':return value
            if k in ('esc','cancel'):return None
            if k=='left':position=max(0,position-1)
            elif k=='right':position=min(len(value),position+1)
            elif k=='home':position=0
            elif k=='end':position=len(value)
            elif k=='backspace' and position:value=value[:position-1]+value[position:];position-=1
            elif k=='delete':value=value[:position]+value[position+1:]
            elif len(k)==1 and ord(k)>=32 and len(value)<12000:value=value[:position]+k+value[position:];position+=1


def run_operator(callback):
    """Keep secret messages in curses. Share SSH navigation for choices."""
    import operator_console as console
    if not console.cursor_enabled():return run(callback,plain=True)

    class Operator:
        def select(self,title,items,initial=0,help=''):
            choices=[(str(i),v) for i,(_,v) in enumerate(items,1)]
            back=next((str(i) for i,(k,_) in enumerate(items,1) if k=='back'),None)
            answer=console.cursor(title,[(k,v) for k,v in choices if k!=back],help,
                                  initial='0' if back==str(initial+1) else str(initial+1),
                                  cancel=items[int(back)-1][1].lstrip('← ') if back else 'Назад')
            if answer=='M':raise Cancel()
            if answer=='0':return 'back' if back else None
            return items[int(answer)-1][0]

        def message(self,title,text):
            def show(ui):
                ui.section='Управление'
                ui.message(title,text)
            run(show)
    try:return callback(Operator())
    except Cancel:raise SystemExit(42)


def run(callback,plain=False):
    if plain or os.environ.get('TERM') in ('dumb','unknown') or sys.platform=='win32':return callback(Terminal())
    import curses
    try:curses.setupterm()
    except curses.error:return callback(Terminal())
    return curses.wrapper(lambda screen:callback(Terminal(screen)))
