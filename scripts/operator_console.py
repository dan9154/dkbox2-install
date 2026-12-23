"""Shared, dependency-free terminal presentation for the native DKBOX menu."""
import builtins
import json
import os
import re
import shutil
import sys
import unicodedata
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from contextlib import contextmanager
from itertools import chain

_output=False
_started=False

# The SSH console can also run under a pipe (automation / accessible mode).
# Decide before drawing, never replay a choice after a terminal error.
_context=[]


def cursor_enabled():
    return (os.name=='posix' and interactive() and os.getenv('TERM','dumb') not in ('','unknown','dumb')
            and os.getenv('DKBOX_MENU_MODE')!='numbers' and os.getenv('DKBOX_ASCII')!='1'
            and os.isatty(0) and os.isatty(1))


def _keys(fd):
    import codecs,select
    decoder=codecs.getincrementaldecoder('utf8')('replace')
    special={b'A':'up',b'B':'down',b'H':'home',b'F':'end',b'5~':'pgup',b'6~':'pgdn',
             b'1~':'home',b'4~':'end',b'C':'pgdn',b'D':'pgup'}
    while True:
        if not select.select([fd],[],[],.4)[0]:
            yield 'tick'
            continue
        ch=os.read(fd,1)
        if not ch:raise EOFError
        if ch==b'\x1b':
            if not select.select([fd],[],[],.12)[0]:
                yield 'esc'
                continue
            if os.read(fd,1) not in (b'[',b'O'):continue
            seq=b''
            while len(seq)<16 and select.select([fd],[],[],.12)[0]:
                x=os.read(fd,1)
                if not x:raise EOFError
                seq+=x
                if b'@'<=x<=b'~':break
            if seq in special:yield special[seq]
            continue
        for char in decoder.decode(ch):
            yield {'\r':'enter','\n':'enter','\t':'down','\x7f':'erase','\b':'erase',
                   '\x04':'esc'}.get(char,char)


def _screen_lines(text,width):
    # A URL in a menu must not wrap onto the next option or the footer.
    for line in str(text).splitlines():
        for part in wrap(clean_label(line),width):
            while cells(part)>width:
                n=width
                while cells(part[:n])>width:n-=1
                yield part[:n]
                part=part[n:]
            yield part


@contextmanager
def terminal_keys(inline=False):
    import termios,tty
    fd=sys.stdin.fileno()
    before=termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd,termios.TCSANOW)
        # Secret Lampac codes are printed directly to the terminal by a
        # separate process. Keep them above an inline selector, never read them.
        sys.stdout.write(('\n\n\033[2A' if inline else '\033[?1049h')+'\033[?25l')
        yield _keys(fd)
    finally:
        termios.tcsetattr(fd,termios.TCSADRAIN,before)
        sys.stdout.write('\033[0m\033[?25h'+('\033[J' if inline else '\033[?1049l'))
        sys.stdout.flush()


def cursor(title, items, info=None, *, cancel='Назад', initial=None, shortcuts=(), refresh=None,
           search=True, inline=False, summary=None):
    """Select a display key without dispatching it. Zero is always cancel."""
    with terminal_keys(inline) as keys:
        return _pick(title,items,'\n'.join(_context) if info is None else info,cancel,
                     initial,shortcuts,refresh,search,keys,inline,summary)


def read_screen(title,text):
    """Scrollable details. No temporary file or external pager."""
    with terminal_keys() as keys:
        return _read_screen(title,text,keys)


def _read_screen(title,text,keys,reloadable=False):
    size=None
    offset=0
    for key in chain(('init',),keys):
        if key in ('enter','esc','0','q','Q'):return '0'
        if key.upper() in ('M','М'):return 'M'
        if reloadable and key.upper() in ('R','К'):return 'R'
        new=shutil.get_terminal_size((48,24))
        if new!=size:
            size=new
            width=max(10,min(88,size.columns-4))
            titles=list(_screen_lines(title,width))[:max(1,min(3,size.lines-9))]
            height=max(1,size.lines-5-len(titles))
            rows=list(_screen_lines(text,width)) or ['Нет данных']
        elif key=='tick':continue
        last=max(0,len(rows)-height)
        if key=='home':offset=0
        elif key=='end':offset=last
        else:offset+=dict(up=-1,down=1,pgup=-height,pgdn=height).get(key,0)
        offset=max(0,min(last,offset))
        count=f'{offset+1}–{min(offset+height,len(rows))} / {len(rows)}'
        lines=[paint(KEY,'DKBOX 2.0  /  '+count),*(paint(TITLE,t) for t in titles),paint('0;36','─'*width)]
        lines.extend(paint(status_code(line) or TEXT,line) for line in rows[offset:offset+height])
        lines.extend(['']*(height+2+len(titles)-len(lines)))
        lines.extend([paint(WARNING,('↑↓ · ←→  ' if last else '')+'R Обновить') if reloadable else paint(WARNING,'↑↓ Строки · ←→ Страницы') if last else '',
                      paint(WARNING,'Enter/Esc Назад · M Главное')])
        sys.stdout.write('\033[H'+''.join('\033[2K '+s+'\r\n' for s in lines)+'\033[J')
        sys.stdout.flush()
    raise EOFError


def _pick(title,items,info,cancel,initial,shortcuts,refresh,search,keys,inline=False,summary=None):
    keys=iter(keys)
    items=[(k,clean_label(v)) for k,v in items]
    index=next((i for i,(k,_) in enumerate(items) if k==initial),len(items) if initial=='0' else 0)
    query=digits=''
    editing=False
    due=time.monotonic()+300
    offset=0
    size=None
    layout=None
    redraw=True
    for key in chain(('init',),keys):
        if refresh and time.monotonic()>=due:
            info=refresh()
            due=time.monotonic()+300
            redraw=True
        new=shutil.get_terminal_size((48,24))
        if new!=size:
            size=new
            width=max(10,min(88,size.columns-4))
            titles=list(_screen_lines(title,width))[:max(1,min(3,size.lines-9))]
            height=max(1,size.lines-5-len(titles))
            redraw=True
        if key=='tick' and not redraw:continue
        scroll_info=False
        if key=='esc':
            if editing or query or digits:
                query=digits=''
                editing=False
                index=0
            else:return '0'
        elif key=='erase':
            if digits:digits=digits[:-1]
            elif editing:query=query[:-1];index=0
        elif key=='enter':
            if editing:
                editing=False
                if matches:return choices[index][0]
            elif digits:
                if any(k==digits for k,_ in choices):return digits
                digits=''
            elif first>=offset+height:
                offset=first
            else:
                return choices[index][0]
        elif key in ('up','down','pgup','pgdn','home','end'):
            editing=False
            digits=''
            if key=='up' and index==0 and offset>0:
                offset=max(0,offset-height);scroll_info=True
            elif key=='down' and first>=offset+height:
                offset=min(first,offset+height);scroll_info=True
            elif key=='home':index=offset=0
            elif key=='end':index=len(choices)-1
            elif key in ('up','down'):index=(index+(1 if key=='down' else -1))%len(choices)
            else:
                direction=-1 if key=='pgup' else 1
                index=max(0,min(len(choices)-1,index+direction*max(1,height//2)))
        elif editing:
            if len(key)==1 and key.isprintable() and len(query)<64:query+=key;index=0
        elif key in '0123456789' and len(key)==1:
            if not digits and key=='0':index=len(choices)-1
            digits=(digits+key)[:6]
            index=next((i for i,(k,_) in enumerate(choices) if k==digits),index)
        elif key.upper() in ('M','М'):return 'M'
        elif summary and key.upper() in ('S','Ы','С'):
            while True:
                sys.stdout.write('\033[H\033[J'+paint(KEY,'⏳ Загружаю сводку…'))
                sys.stdout.flush()
                result=_read_screen('📊 Сводка · '+title,summary(),keys,reloadable=True)
                if result=='M':return 'M'
                if result!='R':break
            digits=''
        elif key.upper() in shortcuts:return key.upper()
        elif key in ('ф','Ф') and 'A' in shortcuts:return 'A'
        elif search and (key=='/' or (len(key)==1 and key.isalpha())):
            editing=True
            query='' if key=='/' else key
            digits=''
            index=0
        # Reflow only when the contents or terminal width change.
        signature=(query,width,info)
        if layout!=signature:
            matches=[(k,v) for k,v in items if match_words(query,v)] if query else items
            choices=matches+[('0','← '+cancel)]
            rows=[];positions=[]
            if not query:
                rows.extend((line,status_code(line) or TEXT) for line in _screen_lines(info,width))
            elif not matches:rows.append(('Ничего не найдено',WARNING))
            for k,label in choices:
                start=len(rows)
                prefix='  '+k+'. '
                color=menu_code(label)
                if color==TEXT:color='1;92'
                for j,line in enumerate(_screen_lines(menu_label(label).removeprefix('› '),max(5,width-len(prefix)))):
                    rows.append(((prefix if not j else ' '*len(prefix))+line,color))
                positions.append((start,len(rows)))
            layout=signature
        index=min(index,len(choices)-1)
        first,last=positions[index]
        if not scroll_info:
            offset=min(first,max(offset,last-height))
        offset=max(0,min(offset,len(rows)-height))
        def style(code,text):
            if code=='0;30;46':
                text+=max(0,width-cells(text))*' '
                if 'NO_COLOR' in os.environ:return '\033[7m'+text+'\033[0m'
            return paint(code,text)
        bar=f'{index+1}/{len(choices)}'
        if offset:bar+=' ↑'
        if offset+height<len(rows):bar+=' ↓'
        if first>=offset+height:bar='↓ к командам'
        legend='↑↓ Выбор · Enter · Esc '+cancel
        hints='M Главное'+(' · / Поиск' if search else '')+(' · S Сводка' if 'S' in shortcuts else '')+(' · R Обновить' if 'R' in shortcuts else '')
        if cells(hints)>width:
            hints='M Дом'+(' · S Сводка' if summary else '')+(' · R' if 'R' in shortcuts else '')+(' · / Поиск' if search else '')
        if digits:hints='Номер '+digits+(' · Enter' if choices[index][0]==digits else ' · нет такого пункта')
        if not digits and (query or editing):hints=('Поиск ' if editing else 'Найдено '+str(len(matches))+' · ')+query+' · Esc сброс'
        lines=[paint(KEY,'DKBOX 2.0  /  '+bar),*(paint(TITLE,t) for t in titles),paint('0;36','─'*width)]
        def row_at(i):
            line,code=rows[i]
            if i==first:line='›'+line[1:]
            return style('0;30;46' if first<=i<last else code,line)
        lines.extend(row_at(i) for i in range(offset,min(len(rows),offset+height)))
        lines.extend(['']*(height+2+len(titles)-len(lines)))
        lines.extend(paint(WARNING,next(_screen_lines(line,width),'')) for line in (legend,hints))
        if inline:
            short='↑↓ Enter · Esc · M'+(' · A Добавить' if 'A' in shortcuts else '')
            lines=[row_at(first),paint(WARNING,next(_screen_lines(hints if digits else short,width)))]
        sys.stdout.write(('' if inline else '\033[H')+''.join('\033[2K '+line+'\r\n' for line in lines)+('\033[2A' if inline else '\033[J'))
        sys.stdout.flush()
        redraw=False
    raise EOFError


def interactive():return sys.stdout.isatty() and sys.stdin.isatty()
def width():return max(24,min(48,shutil.get_terminal_size((48,24)).columns-2))
def option_width():return width()-4  # reserve the two-digit command and ". "


def match_words(query, label):
    """Match the words in any order, including common Russian service names."""
    aliases={'варп':'warp','днс':'dns','лампак':'lampac','гуард':'guard',
             'тс':'torrserver','торрсервер':'torrserver','впн':'vpn','ютуб':'youtube'}
    text=label.casefold().replace('ё','е')
    return all(word in text or aliases.get(word,word) in text
               for word in query.casefold().replace('ё','е').split())


def clean_label(value):
    """Treat a label from a node or operator as one inert line."""
    text=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',str(value))
    return ' '.join(''.join(c for c in text if c.isprintable() or c.isspace() or c in ('\u200d','\ufe0f')).split())


class ActionBrowser:
    """Page and search commands without changing their displayed keys."""
    def __init__(self, rows, enabled=True):
        self.rows=rows
        self.keys={k for kind,k,_ in rows if kind=='option'}
        self.enabled=enabled and len(self.keys)>5 and interactive()
        self.page=0
        self.query=''
        self.error=''
        self.visible=set()
        self.count=1

    def current(self):
        height=max(3,shutil.get_terminal_size((48,24)).lines-10-int(bool(self.query)))
        pages=action_pages(self.rows,self.query,height) if self.enabled else [self.rows]
        self.count=len(pages)
        self.page=min(self.page,self.count-1)
        rows=pages[self.page]
        self.visible={key for kind,key,_ in rows if kind=='option'}
        return rows

    def hints(self):
        if self.error:yield self.error
        if self.query:yield 'Поиск · '+self.query
        if not self.visible:yield 'Ничего не найдено. Введите другое слово.'
        if self.count>1:
            yield f'{self.page+1}/{self.count} · Enter '+('дальше' if self.page+1<self.count else 'в начало')+(' · - назад' if self.page else '')

    def navigate(self,raw):
        """True means redraw. A number outside the visible page cannot run."""
        self.error=''
        if raw=='0' and self.query:
            self.query=''
            self.page=0
        elif raw in ('-','−') and self.page:
            self.page-=1
        elif not raw and self.count>1:
            self.page=(self.page+1)%self.count
        elif raw.upper() in self.keys:
            self.error='Выберите пункт на этой странице.'
        elif any(ch.isalpha() for ch in raw) and all(ch.isprintable() for ch in raw):
            self.query=raw[:64]
            self.page=0
        else:
            self.error='Введите номер из списка или слово для поиска.'
        return True

    def draw(self,ui,rows,cancel):
        draw_options(ui,rows)
        for line in self.hints():
            code=WARNING if line==self.error or not self.visible else KEY
            for part in wrap(line):builtins.print(ui._paint(code,part))
        ui._navigation('Сбросить поиск' if self.query else cancel)


KEY='1;36'
TEXT='0;39'
TITLE='1;96'
POSITIVE='1;32'
WARNING='1;33'
DANGER='1;31'
MUTED='0;37'


def draw_options(ui,rows):
    for kind,shown,label in rows:
        if kind=='heading':
            for part in wrap('  '+label):builtins.print(ui._paint(TITLE,part))
            continue
        label=ui._menu_label(label)
        code=ui._menu_code(label)
        for index,line in enumerate(wrap(label,option_width())):
            prefix=f'{shown:>2}. ' if index==0 else '    '
            builtins.print(ui._paint(KEY,prefix)+ui._paint(code,line.rstrip()))


def action_pages(rows, query, height):
    """Preserve the visible action numbers and keep headings with their rows."""
    pages=[[]]
    used=0
    pending=[]
    for kind,key,label in rows:
        if kind=='heading':
            pending.append((kind,key,label))
            continue
        headings,pending=pending,[]
        if not match_words(query,label):continue
        cost=len(wrap(menu_label(label),option_width()))
        cost+=sum(len(wrap('  '+h[2])) for h in headings)
        if used and used+cost>height:
            pages.append([])
            used=0
        pages[-1].extend(headings)
        pages[-1].append((kind,key,label))
        used+=cost
    if not query:pages[-1].extend(pending)
    return pages

def original_ui():
    from original_menu_bridge import TerminalUI
    return TerminalUI()

def waiting_call(function,label='Получаю данные'):
    """Keep the authenticated terminal responsive-looking during bounded RPC.

    Never abandon an in-flight mutation or pretend cancellation rolled it back.
    Each owning handler retains its existing process/network timeout.
    """
    if not interactive():return function()
    start=time.monotonic()
    with ThreadPoolExecutor(max_workers=1) as executor:
        future=executor.submit(function)
        try:
            while True:
                try:return future.result(timeout=.25)
                except FutureTimeout:
                    if future.done():return future.result()
                    sys.stderr.write('\r'+paint('1;33',label+' · '+str(int(time.monotonic()-start))+' с…'));sys.stderr.flush()
                except KeyboardInterrupt:
                    if future.done():return future.result()
                    sys.stderr.write('\nЗапрос ещё выполняется. Дожидаюсь подтверждённого результата.\n');sys.stderr.flush()
        finally:
            sys.stderr.write('\r\033[2K');sys.stderr.flush()
def paint(code,text):return '\033['+code+'m'+text+'\033[0m' if sys.stdout.isatty() and 'NO_COLOR' not in os.environ and os.getenv('TERM')!='dumb' else text


def cells(text):
    total=0;join=False;regional=False;previous=0
    for ch in text:
        if ch=='\u200d':join=True;continue
        if ch=='\ufe0f':
            if previous==1:total+=1;previous=2
            continue
        if unicodedata.combining(ch) or unicodedata.category(ch) in ('Cf','Mn','Me'):continue
        if '\U0001f1e6'<=ch<='\U0001f1ff':
            if regional:regional=False;continue
            regional=True;size=2
        else:regional=False;size=2 if unicodedata.east_asian_width(ch) in ('W','F') else 1
        if not join:total+=size
        join=False;previous=size
    return total


def wrap(line,limit=None):
    limit=limit or width()
    # Preserve the alignment of pre-sized route tables.
    if ' │ ' in line and cells(line)<=limit:return [line.rstrip()]
    # Keep copyable URLs as a single logical line (terminal soft wrapping).
    if re.fullmatch(r'[a-z][a-z0-9+.-]*://\S+',line.strip(),re.I):return [line.strip()]
    indent=line[:len(line)-len(line.lstrip())];words=line.split();rows=[];current=indent
    for word in words:
        if current.strip() and cells(current+word)>limit:rows.append(current.rstrip());current='  '
        for ch in word:
            if cells(current+ch)>limit:rows.append(current);current='  '
            current+=ch
        current+=' '
    if current.strip():rows.append(current.rstrip())
    return rows or ['']


def output(*values,sep=' ',end='\n',**kwargs):
    global _output
    if kwargs.get('file') not in (None,sys.stdout):return builtins.print(*values,sep=sep,end=end,**kwargs)
    _output=True
    text=sep.join(map(str,values))
    ui=original_ui()
    for line in text.split('\n'):
        # Program output cannot introduce terminal controls; our own ANSI is
        # applied only after wrapping. Tabs are expanded, not interpreted.
        line=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',line)
        line=''.join(c for c in line.expandtabs(2) if c.isprintable() or c in ('\u200d','\ufe0f'))
        code=status_code(line)
        if cursor_enabled():_context.append(line)
        for part in wrap(line):
            builtins.print(ui._paint(code,part) if code else ui._styled_line(part),end=end,**kwargs)


# Shared menu rows: static submenus and numbered selectors use the same style.
MENU_ICONS=(
 (r'^угрозы|^запросы веб|перебор|^подсети|^действие над|^усиление|^разрешённые адреса','🛡️'),
 (r'^управля|^координатор|^владелец','🎛️'),(r'архив','💾'),
 (r'^автообновлен|^автоосвобожд|^сверить','🔄'),
 (r'^просмотр|^технические|^информация|^отладка','🔍'),
 (r'^обслужив|^подготовить|^завершить','🛠️'),(r'^порт ssh|^выбрать новый порт','🔐'),
 (r'^общий ·|cloudflare|^google|^quad9|^свои ноды','🌐'),
 (r'^день|дней$|^сутки|^час|^неделя|^календарный|^последни|^без сброса|^по числу дней','📅'),
 (r'^перенести|^передать|^tcp|^udp|^как у ноды|^свой режим','🔀'),
 (r'^ошибки|^предупреждения','📋'),(r'^убрать|^снять|^очистить','↩️'),
 (r'^назад','↩️'),(r'^выход$','🚪'),(r'главное меню|полное меню','🏠'),
 (r'^дальше|следующая страница','▶️'),(r'предыдущая страница','◀️'),
 (r'^удалить|полное удаление','🗑️'),(r'отозвать|запретить|заблокировать','⛔'),
 (r'^отключить|^выключить|^приостановить|^остановить','⏸️'),
 (r'восстанов|откат|^вернуть|^сбросить|^отменить|снять блок','↩️'),
 (r'^добавить|^создать|^выдать|^зарегистрировать','➕'),
 (r'перезапуст|перезапуск|перечит','🔄'),(r'^подтверд|^применить|^сохранить','💾'),
 (r'^провер|диагност|готовность|найти|поиск','🔎'),(r'^обновить|^обновлен','🔄'),
 (r'^состояние|^сводк|расход|статистик|^нагрузка','📊'),
 (r'^дата|^срок|^период','📅'),(r'тайм-аут|таймаут|интервал|время','⏱️'),
 (r'^изменить|^переименовать|^редактировать','✏️'),(r'настрой|параметр|^режим','⚙️'),
 (r'^(?:включить|запустить|продолжить)','▶️'),(r'^показать|^открыть|^подроб','🔍'),
 (r'^все |^список|^каталог','📋'),(r'^warp','☁️'),(r'^vpn','🔗'),
 (r'^ssh|авторизац','🔐'),(r'трафик|лимит|устройств','📱'),
 (r'истори|журнал|событи|результат','📋'),(r'резервн|копи','💾'),
 (r'guard|защит|блокиров|политик','🛡️'),(r'xray|вход|транспорт|подключен','🔗'),
 (r'каскад|маршрут|направ|выход','🔀'),(r'dns|doh|dot|домен|источник|списк','🌐'),
 (r'lampac|модул','📺'),(r'torrserver|торрент|кеш','🎞️'),(r'telegram','✉️'),
 (r'пользоват|назнач|доступ','👥'),(r'код|ключ|парол|ссылк','🔑'),
 (r'служб|систем|cpu|памят|диск|интерфейс','🖥️'),(r'нода|нодами|канал','🌍'),
 (r'сертификат|nginx','🔐'),(r'ядро|версия|установ','📦'),(r'задани|очеред','📬'),
 (r'warp','☁️'),(r'правил|категори','📐'),(r'координатор|управлен','🎛️'),
 (r'^(?:ipv[46]|auto)|→','🔀'),(r'приложен','📱'),(r'веб|адрес|геобаз','🌐'),
)

def status_code(label):
    """Only explicit status indicators, never substrings in host or user names."""
    text=label.lstrip()
    if text.startswith(('🚨','🔴','❌','[СБОЙ]','Ошибка:','Не удалось ','[!]')):return DANGER
    if text.startswith(('⚠','🟡','⏳','Важно:','[НАБЛЮДЕНИЕ]','[НЕ ВЫКЛ]')):return WARNING
    if text.startswith(('✅','🟢','✓','[ВКЛ]','[OK]')):return POSITIVE
    if text.startswith(('⬜','⚪','[ВЫКЛ]','[-]')):return MUTED


def menu_code(label):
    # First decide what the command does. A green icon must not make
    # "Удалить" look like a successful operation.
    if label.startswith(('⬜','⚪')):return status_code(label)
    verb=re.sub(r'^[^\w]+','',label).casefold()
    if re.match(r'(?:(?:doh|dot|vpn):\s*)?(?:удалить|полное удаление|очистить зависимости|завершить вывод|отозвать|заблокировать|запретить|остановить|отключить|выключить|приостановить|стереть)\b',verb):
        return DANGER
    if re.match(r'(?:проверить и )?(?:перезапустить|перезапуск|откатить|восстановить|применить|подтвердить|перенести|отменить|сбросить изменения)\b',verb):
        return WARNING
    return status_code(label) or TEXT


def menu_label(label):
    label=clean_label(label)
    if os.getenv('DKBOX_ASCII')=='1':
        from original_menu import UI
        return basic_symbols(UI._basic_symbols(label)).strip() or '-'
    if not label or not label[0].isalnum():return label or '—'
    text=label.casefold()
    icon=next((icon for pattern,icon in MENU_ICONS if re.search(pattern,text)),'›')
    return icon+' '+label


def basic_symbols(text):
    """Some emoji, including WARP's cloud, live below U+1F000."""
    return re.sub(r'[\u2600-\u27bf\u2b00-\u2bff]', '', text.replace('⬜','[ ]').replace('⛔','[!]'))


def menu_lines(text):
    for line in text.split('\n'):
        match=re.match(r'^(\s*(?:\d+|[A-Z])\.\s*)(.*)$',line)
        if match:
            label=match[2]
            # Navigation can share one line; decorate each actual option.
            label=re.sub(r'([·]\s*M\.\s*)(Главное меню)',r'\1🏠 \2',label)
            line=match[1]+menu_label(label)
        output(line)


def node_label(node):
    if not node:
        try:
            from pathlib import Path
            node=json.loads(Path('/etc/dkbox2/management.json').read_text())['node']
        except (OSError,ValueError,KeyError):return 'эта нода'
    from node_identity import label
    return label(node)


def mark_output():
    global _output
    _output=True


def entered():
    global _output
    _output=False
    _context.clear()


def heading(text,root=False,on_home=None):
    global _output,_started
    if interactive():
        if _started and _output:
            answer=builtins.input(paint('1;33','Enter — продолжить · M — главное: ')).strip().lower()
            _output=False
            if answer in ('m','м','menu','меню') and not root and on_home:on_home()
        builtins.print('\033[2J\033[H',end='')
    _started=True;_output=False
    _context.clear()
    original_ui()._plain_heading(text)


LABELS={
 'doh_order':'Порядок DoH','short_circuit':'Ответ из кеша','cache_negative':'Кеш ошибок','max_negative_ttl':'Отрицательный TTL, сек','max_positive_ttl':'Максимальный TTL, сек','size':'Размер','nameservers':'DNS-серверы','nss':'Порядок разрешения имён','managed':'Управляется DKBOX','own_first':'Свой DNS первым','symlink':'Ссылка resolv.conf','current_version':'Установленная версия','stages':'Подготовленные обновления','generated_at':'Время сводки','entries':'Записи','history':'История','incidents':'События','lists':'Списки','ssh':'SSH','guard_firewall':'Firewall','web_mode':'Режим веб-защиты','preflight_passed':'Готовность подтверждена','already_enforcing':'Защита уже применяется','limitation':'Ограничение','detail':'Подробности','trusted':'Доверенные адреса','manual_blocks':'Ручные блокировки','temporary_blocks':'Временные блокировки','scope':'Область действия','total_count':'Всего записей','target':'Адрес','expires_at':'Действует до','active_count':'Активных','pending':'Ожидающие операции',
 'enabled':'Включено','active':'Работает','service':'Служба','services':'Службы','users':'Пользователи','modules':'Модули',
 'installed':'Установлен','state':'Состояние','status':'Состояние','mode':'Режим','global_mode':'Общий режим','profile':'Профиль',
 'checked_at':'Проверено','created':'Создано','created_at':'Создано','completed':'Завершено','updated':'Обновлено','deadline':'Срок подтверждения',
 'id':'ID','name':'Название','label':'Название','node':'Нода','nodes':'Ноды','primary':'Главная','role':'Роль','owner':'Владелец',
 'profiles':'Подключения','local_profiles':'Доступные подключения','assignments':'Назначения','assignment_state':'Выдача каскада','assignment_count':'Выбрано пользователей','accounts':'Доступы',
 'cache_mb':'Кеш, МБ','cache_mib':'Кеш, МБ','cache_bytes':'Кеш, байт','CacheSize':'Кеш, байт','version':'Версия','binary':'Движок',
 'release':'Версия','running':'Работает','lampac_active':'Lampac работает','torrserver_active':'TorrServer работает',
 'cache_size_mb':'Кеш, МБ','disconnect_seconds':'Отключение, сек','online':'Онлайн-источники','adult':'Раздел 18+','torrserver':'TorrServer',
 'address':'Адрес','addresses':'Адреса','host':'Имя сервера','port':'Порт','domain':'Домен','domains':'Домены','ip':'IP','ipv4':'IPv4','ipv6':'IPv6',
 'sources':'Источники','source':'Источник','providers':'Провайдеры','servers':'Серверы','reserves':'Резервы','order':'Порядок','tag':'Имя',
 'dns':'DNS','server_dns':'DNS сервера','client_dns':'DNS подписки','system_dns':'Системный DNS','timeout_ms':'Таймаут, мс','endpoint':'Адрес',
 'allowlist':'Исключения','negative_cache':'Отрицательный кеш','ttl':'Время хранения, сек','negative_ttl':'Отрицательный кеш, сек',
 'ads_filter':'Рекламный фильтр','ru_selection':'Российские домены','log_level':'Уровень журнала','url':'Адрес','dial':'IP соединения',
 'rules':'Правила','rule':'Правило','events':'События','window_seconds':'Окно, сек','window':'Окно, сек','duration':'Срок, сек',
 'scope':'Область действия','protected':'Защищён','persistent':'Сохраняется после перезагрузки','automatic_bans':'Автоматические блокировки',
 'blocks':'Блокировки','exceptions':'Исключения','count':'Количество','total':'Всего','reason':'Причина','error_type':'Тип ошибки',
 'ok':'Проверка','healthy':'Проверка','verified':'Проверено','changed':'Изменения','applied':'Применено','deleted':'Удалено',
 'bytes':'Размер, байт','files':'Файлы','backup':'Резервная копия','backups':'Резервные копии','private_archive':'Закрытый архив',
 'operations':'Операции','operation':'Операция','action':'Действие','params':'Параметры','result':'Результат','output':'Результат',
 'transaction':'Операция','intent':'Назначение','peer':'Выходная нода','family':'Семейство IP','transport':'Транспорт',
 'direct':'Прямое соединение','cascade':'Каскад','managed':'Управляемые подключения','destinations':'Выходы','inbounds':'Входы','outbounds':'Выходы',
 'supports':'Возможности','warnings':'Предупреждения','message':'Сообщение','error':'Ошибка','details':'Подробности','checks':'Проверки',
 'configuration_modified':'Конфигурация изменена','vpn_restarted':'VPN перезапущен','stream_interrupted':'Просмотр прервётся',
 'requires_confirmation':'Требуется подтверждение','expires_in':'Действует, сек','plan_id':'Номер плана','stopped_at_check':'Остановка подтверждена',
 'path':'Файл','local':'Локально','remote':'Удалённо','automatic_resume':'Автопродолжение','configured':'Настроено','effective':'Фактически',
 'max_devices':'Устройств','expires':'Действует до','enabled_sources':'Включённые источники','routing_rules':'Правил маршрутизации',
 'last_check':'Последняя проверка','last_update':'Последнее обновление','elapsed_ms':'Время, мс','matched':'Совпадений','matches':'Совпадения',
 'rollback':'Восстановление','recovery_needed':'Требуется восстановление','description':'Описание','recommendation':'Рекомендация',
}
# Names returned by native read-only handlers are storage/API fields.  Keep the
# console vocabulary here so every card, preview and nested detail uses Russian.
LABELS.update({
 'actions':'Действия','activation':'Включение','active_bans':'Действующие блокировки','activity':'Активность',
 'age_hours':'Возраст данных, ч','analyzed':'Проверено записей','assigned_users':'Назначено пользователям',
 'auth_methods':'Способы входа','automatic_enabled':'Автоматически включено','backend':'Исполнитель',
 'balancers':'Группы выходов','ban_id':'Номер блокировки','ban_steps':'Ступени блокировки',
 'bantime':'Срок блокировки, с','blocking_permitted':'Блокировка разрешена','cache':'Кеш',
 'cascade_route_count':'Каскадных маршрутов','cidr':'Диапазон IP','client_policy':'Правила клиента',
 'clients':'Клиентов','closed':'Закрытый доступ','complete':'Завершено','confidence':'Уверенность',
 'configured_mode':'Заданный режим','configured_url':'Заданный адрес','confirmed_nodes':'Подтверждённые ноды',
 'custom':'Собственное правило','danger':'Опасность','days_30':'За 30 дней','days_7':'За 7 дней',
 'decision':'Решение','destination':'Назначение','direct_profiles':'Прямые подключения',
 'direction':'Направление','display_profiles':'Показываемые подключения','dns_host':'Имя DNS-сервера',
 'domain_strategy':'Выбор IP','duration_seconds':'Длительность, с','duration_source':'Источник срока',
 'editable':'Можно изменить','effect':'Действие правила','effective_mode':'Действующий режим',
 'enabled_at':'Включено с','enforcement':'Применение защиты','executor':'Исполнитель',
 'existing_guards_and_exceptions':'Ограничения и исключения','existing_subscription':'Действующая подписка',
 'experimental':'Испытательное','fail2ban_active':'Fail2Ban работает','fail2ban_available':'Fail2Ban доступен',
 'fail2ban_total':'Блокировок Fail2Ban','fallbackTag':'Резервный выход','fallback_disabled':'Резерв отключён',
 'file':'Файл','final_url':'Конечный адрес','findtime':'Окно наблюдения, с','first_seen':'Первое появление',
 'group':'Группа','groups':'Группы','guard':'Защита','http_statuses':'Ответы HTTP',
 'identities':'Доступы','inbound':'Вход','incident_id':'Номер события','incremental':'По ступеням',
 'independent_device':'Отдельное устройство','index':'Порядковый номер','inline':'Встроено',
 'installed_through_coordinator':'Установлено через координатор','interrupted_policy':'Правило прерывания',
 'kind':'Тип','lampac_accounts':'Доступы Lampac','last_seen':'Последнее появление',
 'legacy_fingerprints':'Прежние отпечатки','legacy_keys':'Прежние ключи','legacy_keys_changed':'Прежние ключи изменены',
 'level':'Уровень','license':'Лицензия','listen':'Адрес прослушивания','listener':'Приёмник','listeners':'Приёмники',
 'loaded_after_next_restart':'Загрузится после перезапуска','local_self_checks':'Локальные проверки',
 'log':'Журнал','managed_rules':'Управляемые правила','management':'Управление',
 'max_age_hours':'Допустимый возраст, ч','maxretry':'Попыток до блокировки','menu':'Меню',
 'module':'Модуль','mux_concurrency':'Параллельных потоков Mux','mux_enabled':'Mux включён',
 'mux_reason':'Причина ограничения Mux','mux_supported':'Mux поддерживается','needs_recovery':'Нужна проверка нод',
 'node_id':'Имя ноды','note':'Примечание','observe':'Наблюдение','off':'Выключено',
 'ordinary':'Обычный режим','origin':'Источник запроса','os_and_subscriptions_unchanged':'Система и подписки сохранены',
 'parallel':'Параллельные запросы','path_hidden':'Путь скрыт','paths':'Пути','peers':'Соседние ноды',
 'period_hours':'Период, ч','periods':'Периоды','ports':'Порты','preset':'Набор настроек',
 'preset_enabled_at':'Набор включён с','protection':'Защита','protocol':'Протокол',
 'publication_supported':'Публикация доступна','recommended_action':'Рекомендуемое действие',
 'remote_ip':'Удалённый IP','repeat_number':'Повторений','repeat_seconds':'Период повтора, с',
 'reputation':'Репутация','reputation_only':'Только репутация','reputation_sources':'Источники репутации',
 'requires_legacy_four_nodes':'Нужны прежние четыре ноды','resolved':'Разрешено','retired':'Выведено из работы',
 'route_only':'Только для маршрутизации','rule_id':'Номер правила','rule_name':'Название правила',
 'scenario':'Сценарий','scenarios':'Сценарии','schema_version':'Версия формата','scopes':'Области действия',
 'seconds':'Секунды','security':'Защита транспорта','selector':'Выбор выходов','severity':'Серьёзность',
 'site':'Имя сайта','sniffing':'Определение доменов','ssh_owner':'Владелец SSH','ssh_ports':'Порты SSH',
 'strategy':'Способ выбора','subscriber_dns':'Личные DNS-доступы','supported':'Доступно',
 'templates':'Шаблоны','timeout':'Таймаут','timestamp':'Время','title':'Заголовок',
 'today':'Сегодня','tracking_since':'Учёт с','truncated':'Список сокращён','type':'Тип',
 'unique_sources':'Уникальных источников','user':'Пользователь','usernames':'Имена пользователей',
 'variant':'Вариант','warning':'Предупреждение','web_executor':'Исполнитель веб-защиты',
 'xray_and_subscriptions_unchanged':'Xray и подписки сохранены','core_validated':'Конфигурация Xray проверена',
 'xray_restart_required':'Нужен перезапуск Xray','users_and_subscription_unchanged':'Пользователи и подписка сохранены',
 'after_sha256':'Контрольная сумма после','before_sha256':'Контрольная сумма до',
 'config_sha256':'Контрольная сумма конфигурации','content_sha256':'Контрольная сумма содержимого',
 'download_sha256':'Контрольная сумма загрузки','sha256':'Контрольная сумма SHA-256',
 'automated-client':'Автоматический клиент','public-web':'Публичный веб-доступ',
 'ssh-login-failure':'Ошибка входа по SSH','web-probe':'Проверка сайта','web-request':'Запрос к сайту',
 'block':'Блокировка',
 'created_mode':'Режим создания','geoip.dat':'Файл geoip.dat','geosite.dat':'Файл geosite.dat',
 'mlkem':'ML-KEM',
})
STATES={'completed':'завершено','queued':'в очереди','active':'работает','inactive':'остановлена','failed':'ошибка','not-found':'не установлена','enabled':'включён','disabled':'выключен',
 'applying':'применяется','rolling_back':'идёт откат','needs_recovery':'нужно восстановление',
 'create':'создание','remove':'удаление','delete':'удаление','adopt':'подключение к управлению',
 'cache':'настройка кеша','update':'изменение','restore':'восстановление','add':'добавление',
 'committed':'применено и проверено','prepared':'подготовлено','pending':'ожидает','running':'выполняется','succeeded':'выполнено',
 'cancelled':'отменено','rolled_back':'восстановлено прежнее состояние','recovery_needed':'требуется восстановление','uncertain':'результат не подтверждён',
 'assigned':'выдано выбранным пользователям','not_requested':'никому не назначать','needs_retry':'требуется повтор или проверка восстановления','awaiting_acceptance':'ожидает проверки с клиента','removed':'удалено','off':'выключен','on':'включён','observe':'наблюдение','enforce':'защита',
 'strict':'строгий','soft':'мягкий','learn':'обучение','inherit':'из профиля','block':'блокировать','primary':'главная','secondary':'дополнительная',
 'own':'собственный DNS','public':'публичные DNS','keep':'без изменения','info':'информация','warn':'предупреждения','error':'ошибки','debug':'отладка',
 'expired':'срок истёк','installing':'устанавливается','awaiting_external_acceptance':'ожидает внешней проверки','accepted':'принято','no_receipt':'нет журнала',
 'unknown':'неизвестно','ready':'готово','healthy':'исправно','unhealthy':'неисправно','present':'есть','missing':'отсутствует',
 'allow':'разрешить','deny':'запретить','blocked':'заблокировано','none':'нет','preserved':'сохранены',
}
HIDDEN={'token','secret','password','private_key','privateKey','publicKey','uuid','key','stamp','fingerprint','key_fingerprint','expected','before','after','backups_hashes','command','commands'}


ACTION_NAMES={
 'service-access-set':'Приостановить или вернуть личную услугу','service-access-status':'Проверить личную услугу',
 'backup-create':'Создать резервную копию','backup-restore-dns':'Восстановить DNS из копии',
 'users-create':'Создать пользователя','users-rename':'Изменить имя пользователя','users-assign':'Изменить назначения пользователя',
 'users-enable':'Включить пользователя','users-disable':'Отключить пользователя','users-delete':'Удалить отключённого пользователя','users-rotate-link':'Заменить ссылку подписки',
 'lampac-modules':'Изменить модули Lampac','lampac-access':'Изменить режим доступа Lampac',
 'lampac-account-create':'Создать код Lampac','lampac-account-expires':'Изменить срок кода Lampac','lampac-account-delete':'Отозвать код Lampac',
 'embedded-ts-cache':'Изменить кеш встроенного TorrServer','embedded-ts-restart':'Перезапустить Lampac и встроенный TorrServer',
 'standalone-ts-apply':'Изменить настройки TorrServer','standalone-ts-create':'Создать доступ TorrServer','standalone-ts-delete':'Отозвать доступ TorrServer','standalone-ts-drop':'Остановить выбранную загрузку',
 'dns-add':'Добавить исключение DNS','dns-remove':'Удалить исключение DNS','dns-cache':'Изменить кеш DNS','dns-rules-update':'Обновить списки DNS',
 'dns-upstream':'Изменить источник DNS','dns-add-source':'Добавить источник DNS','dns-remove-source':'Удалить источник DNS','dns-source-order':'Изменить порядок DNS',
 'dns-negative-cache':'Изменить кеш отрицательных ответов','dns-ads-filter':'Настроить фильтр рекламы','dns-ru-selection':'Настроить российские домены','dns-log-level':'Изменить журнал DNS',
 'xray-log-level':'Изменить журнал Xray','xray-sniffing':'Изменить определение доменов','xray-mux':'Изменить Mux','xray-dns-set':'Изменить DNS Xray','system-dns-set':'Изменить DNS системы',
 'client-route-list':'Правила устройства','client-route-plan':'Проверка правил устройства',
 'client-route-apply':'Изменение правил устройства','routing-diagnose':'Маршрут и журнал Xray','routing-observed':'Подключения Xray','routing-services':'Мои категории сервисов',
 'routing-service-save':'Правка категории сервисов','routing-geo':'Категории маршрутизации','routing-choices':'Доступные выходы и профили',
 'routing-add':'Добавить правило','routing-edit':'Изменить правило','routing-remove':'Удалить своё правило','youtube-set':'Изменить маршрут YouTube',
 'youtube-cascade-set':'Изменить YouTube для выбранного каскада',
 'guard-profile-set':'Изменить профиль Guard','guard-module-set':'Изменить модуль Guard','guard-source-set':'Изменить источник Guard','guard-lists-update':'Обновить списки Guard',
 'guard-ssh-apply':'Применить защиту SSH','guard-web-apply':'Применить веб-защиту','guard-exception-apply':'Изменить исключение Guard','guard-release-apply':'Снять блокировку',
 'guard-rule-create':'Создать выключенное правило','guard-rule-set':'Изменить правило Guard','guard-rule-delete':'Удалить своё правило',
 'connection-create':'Создать подключение','connection-remove':'Удалить подключение','relay-create':'Создать межсерверный каскад','relay-remove':'Удалить созданный каскад',
 'chain-create':'Создать каскад','chain-remove':'Удалить каскад','chain-accept':'Подтвердить изменение каскада','chain-recover':'Восстановить каскад',
 'relay-accept':'Подтвердить изменение каскада','relay-recover':'Восстановить каскад',
 'core-prepare':'Подготовить версию Xray','core-apply':'Применить версию Xray','core-accept':'Подтвердить версию Xray','core-rollback':'Вернуть прежнюю версию Xray',
 'maintenance-apply':'Выполнить обслуживание службы','config-recover':'Восстановить конфигурацию',
}
ACTION_NAMES.update({
 'services':'Службы','node-identity':'Нода','node-health':'Диагностика ноды',
 'install-status':'Ход установки','lampac-access-status':'Доступ Lampac',
 'lampac-accounts':'Коды Lampac','lampac-status':'Модули Lampac',
 'embedded-ts-status':'Встроенный TorrServer','standalone-ts-status':'Отдельный TorrServer',
 'mtproto-status':'Telegram-прокси','mtproto-ingress-status':'Вход Telegram-прокси',
 'guard-overview':'Сводка Guard','guard-status':'Состояние Guard',
 'guard-modules':'Модули Guard','guard-rules':'Правила Guard','guard-sources':'Списки Guard',
 'guard-blocks':'Блокировки Guard','guard-exceptions':'Исключения Guard',
 'guard-statistics':'Статистика Guard','guard-readiness':'Готовность Guard',
 'guard-rule-catalog':'Каталог правил Guard','backup-list':'Резервные копии',
 'xray-settings':'Настройки Xray','xray-check':'Проверка Xray',
 'connections-list':'Подключения и каскады','core-status':'Версия Xray',
 'xray-dns-status':'DNS Xray','system-dns-status':'Системный DNS',
 'dns-settings':'Настройки OxiDNS','dns-list':'Исключения DNS',
 'doh-devices':'Ключи устройств','dns-health-now':'Проверка DNS',
 'routing-list':'Правила маршрутизации','youtube-status':'Маршрут YouTube',
 'maintenance-status':'Обслуживание служб','config-history':'История конфигурации',
 'geodata-status':'Геобазы','subscriber-dns-status':'Личные DNS-доступы',
 'client-dns-status':'DNS подписок','client-dns-nodes':'DNS-ноды подписки',
 'users-list':'Пользователи','users-catalog':'Каталог подключений',
})


def scalar(value):
    if value is True:return 'да'
    if value is False:return 'нет'
    if value is None:return 'не указано'
    return STATES.get(str(value),str(value))


def label(key):
    """Display a known API field in Russian; keep user-provided identifiers as data."""
    if key in LABELS:return LABELS[key]
    if re.fullmatch(r'[1-5][0-9][0-9]',str(key)):return 'Код HTTP '+str(key)
    if key in ('ru','fi','de','nl'):return 'Нода '+key.upper()
    if key.endswith('.dat') or key.endswith('.service'):return 'Файл '+key
    return 'Дополнительные данные'


def tree(value,level=0):
    if level==0 and interactive() and (isinstance(value,list) and len(value)>6 or
            isinstance(value,dict) and any(isinstance(v,(dict,list)) for k,v in value.items() if k not in HIDDEN)):
        import management_ui as ui
        from report_cards import browse
        browse(ui,value)
        return
    prefix='  '*min(level,4)
    if isinstance(value,dict):
        visible=[(k,v) for k,v in value.items() if k not in HIDDEN]
        if not visible:output(prefix+'Нет отображаемых данных.');return
        for key,item in visible:
            name=label(key)
            if isinstance(item,(dict,list)):
                output(prefix+name+':')
                if not item:output(prefix+'  нет')
                else:tree(item,level+1)
            else:output(prefix+name+': '+scalar(item))
    elif isinstance(value,list):
        if not value:output('Список пуст.');return
        for index,item in enumerate(value[:20],1):
            if isinstance(item,(dict,list)):output(prefix+str(index)+'.');tree(item,level+1)
            else:output(prefix+'• '+scalar(item))
        if len(value)>20:output(prefix+'Показаны 20 из '+str(len(value))+'. Для точного поиска используйте фильтр раздела или поиск IP.')
    else:output(prefix+scalar(value))


def render(result,action=None):
    if isinstance(result,dict) and 'requires_confirmation' in result:
        output('📝 Предпросмотр · '+ACTION_NAMES.get(action or result.get('action'),'Изменение настроек'))
        if action in ('chain-accept','relay-accept','chain-recover','relay-recover','chain-remove','relay-remove'):
            if action.endswith('-remove'):
                output('Каскад · '+str(result.get('params',{}).get('id','—')))
                output('Возможен перезапуск Xray. После удаления проверьте подписку на устройстве.')
            elif action.endswith('-recover'):
                output('Ноды сверят состояние каскада. Незавершённое изменение может быть отменено.')
            else:
                output('Будет сохранено выбранное изменение. Подтверждайте только после проверки подключения и подписки.')
            output('Изменения ещё не применены.')
            return
        if action=='youtube-set':
            mode={'ru':'через входную RU','relay':'через конечную ноду'}.get(result.get('params',{}).get('mode'))
            if mode:
                output('Новый маршрут YouTube в каскадах: '+mode)
                output('Изменения ещё не применены.');return
        if action=='youtube-cascade-set':
            mode={'inherit':'как в общем режиме','ru':'через входную RU','relay':'через конечную ноду'}.get(result.get('params',{}).get('mode'))
            if mode:
                output('Только выбранный каскад · YouTube '+mode)
                output('Изменения ещё не применены.');return
        tree(result.get('params',{}));output('Изменения ещё не применены.');return
    if isinstance(result,dict) and 'output' in result:
        good=result.get('ok',False)
        raw=result.get('output','')
        try:value=json.loads(raw)
        except (ValueError,TypeError):value=raw
        if isinstance(value,dict) and {'completed','backup','service'}<=value.keys():
            output(('✅ Выполнено и проверено' if good and value['completed'] else '❌ Операция не прошла проверку')+' · '+value['service'])
            output('Операция: '+str(value.get('id','—'))+' · копия: '+str(value['backup']))
            if value.get('service_recovered'):output('Служба восстановлена с прежней неизменённой конфигурацией.')
            return
        if not good:
            output('❌ Проверка или операция не выполнена.')
            if isinstance(value,str) and value.startswith('Handler failed;'):
                output('Обработчик вернул ошибку. Проверьте журнал службы и состояние восстановления. Секреты из аварийного вывода скрыты.');return
            if isinstance(value,str) and value.isascii():
                output('Техническая причина есть в журнале ноды. Проверьте состояние восстановления перед повтором.');return
        if action=='services' and isinstance(value,str):
            for block in value.strip().split('\n\n'):
                fields=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
                state='not-found' if fields.get('LoadState')=='not-found' else fields.get('ActiveState','unknown')
                output(('🟢 ' if state=='active' else '⚪ ')+fields.get('Id','служба')+' · '+STATES.get(state,state))
                if fields.get('ExecMainStatus','0')!='0':output('  Код завершения: '+fields['ExecMainStatus'])
            return
        if isinstance(value,dict) and {'doh_order','sources','cache'}<=value.keys():
            output('Порядок DoH: '+' → '.join(value['doh_order']))
            for row in value['sources']:
                output('• '+row['tag']+' · '+row['protocol']+' · '+row['host'])
                output('  IP: '+row['dial']+' · таймаут: '+str(row['timeout']))
            output('Кеш:');tree(value['cache'],1)
            output('Журнал: '+scalar(value.get('log',{}).get('level','—')));return
        if isinstance(value,dict) and {'profiles','local_profiles'}<=value.keys():
            output('Подключений в каталоге: '+str(len(value['profiles'])))
            for row in value['profiles']:output('• '+row['title'])
            return
        if isinstance(value,dict) and {'sources','destinations','managed','publication_supported'}<=value.keys():
            output('Входы для новых подключений:')
            for row in value['sources']:output('• '+row['label']+' · '+row['transport']+(' · ML-KEM' if row['mlkem'] else ''))
            output('Доступные выходы: '+str(len(value['destinations'])))
            output('Создано мастером: '+str(len(value['managed']))+' · ожидает подтверждения: '+str(len(value['pending'])))
            if value['managed']:tree(value['managed'])
            return
        if action=='xray-check'  and good:output('✅ Конфигурация Xray прошла проверку.');return
        if isinstance(value,dict) and {'domain','rcode'}<=value.keys():
            output('Домен: '+str(value['domain']))
            codes={0:'NOERROR · запрос выполнен',2:'SERVFAIL · ошибка разрешения',3:'NXDOMAIN · домен не найден или заблокирован',5:'REFUSED · запрос отклонён'}
            output('Ответ DNS: '+codes.get(value['rcode'],str(value['rcode'])));return
        if isinstance(value,dict) and {'enabled','service','cache_mb','disconnect_seconds'}<=value.keys():
            output('🎞 Встроенный TorrServer: '+('включён' if value['enabled'] else 'выключен'))
            output('Lampac: '+('работает' if value['service'] else 'остановлен'))
            if value['enabled']:
                output('Кеш: '+str(value['cache_mb'])+' МБ · отключение: '+str(value['disconnect_seconds'])+' сек')
                output('Контроль доступа: '+('работает' if value.get('guard') else 'не работает'))
            else:output('Кеш недоступен: модуль TorrServer не включён в Lampac.')
            return
        if isinstance(value,dict) and {'enabled','users','service','modules'}<=value.keys():
            output('📺 Lampac · доступ')
            output('Служба: '+('работает' if value['service'] else 'остановлена'))
            output('Доступ: '+('по личным кодам' if value['enabled'] else 'открытая маскировка'))
            output('Кодов доступа: '+str(value['users']))
            output('Модули:')
            for name,enabled in value['modules'].items():output('  '+('🟢 ' if enabled else '⚪ ')+LABELS.get(name,name)+' · '+('включён' if enabled else 'выключен'))
            return
        if isinstance(value,list) and value and all(isinstance(u,dict) and 'profiles' in u and 'enabled' in u for u in value):
            for u in value:output(('🟢 ' if u['enabled'] else '⚪ ')+u['name']+' · подключений: '+str(len(u['profiles'])))
            return
        if isinstance(value,dict) and isinstance(value.get('modules'),list):
            for row in value['modules']:
                output(('🟢 ' if row.get('enabled',False) else '⚪ ')+str(row.get('label',row.get('title',row.get('id','Модуль')))))
                tree(row,1)
            return
        tree(value);return
    tree(result)
