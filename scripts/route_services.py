"""Named route templates. Saving a template never writes a running route."""
import json
import re
import sys
from pathlib import Path
from route_policy import addresses, digest

STORE=Path('/var/lib/dkbox2/users/route-services.json')
NAME=re.compile(r'[\wА-Яа-яЁё][\wА-Яа-яЁё .()+-]{0,62}')
ID=re.compile('[a-f0-9]{16}')


def normalize(value):
    if not isinstance(value,str) or not value.isascii() or value.startswith(('geosite:','geoip:')):
        raise ValueError('Нужен домен, IP-адрес или сеть')
    data=addresses([value],[])
    if 'domain' in data:
        return data['domain'][0].removeprefix('domain:')
    return data['ip'][0]


def valid_item(item):
    if (not isinstance(item,dict) or set(item)!={'id','name','values'}
            or not isinstance(item['id'],str) or not ID.fullmatch(item['id'])
            or not isinstance(item['name'],str) or not NAME.fullmatch(item['name'])
            or item['name']!=item['name'].strip() or not isinstance(item['values'],list)
            or not 1<=len(item['values'])<=100):
        raise ValueError('Проверьте имя и список адресов (1–100)')
    values=list(dict.fromkeys(normalize(v) for v in item['values']))
    if sum(len(v) for v in values)>16000:
        raise ValueError('Слишком длинный список адресов')
    return dict(item,values=values)


def validate(rows):
    if (not isinstance(rows,list) or len(rows)>128 or [valid_item(r) for r in rows]!=rows
            or len({r['id'] for r in rows})!=len(rows)
            or len({r['name'].casefold() for r in rows})!=len(rows)):
        raise ValueError('Имя уже занято или превышен лимит 128 категорий')


def change(state,params):
    rows=state['rows']
    validate(rows)
    rev=digest(state)
    if params['op']=='list':
        return dict(rows=rows,revision=rev,undo='previous' in state)
    if params['expected']!=rev:
        raise ValueError('Список изменился. Откройте категории заново')
    new=rows.copy()
    op=params['op']
    if op=='undo' and 'previous' in state:
        new=state['previous']
    elif op=='create':
        item=valid_item(params['item'])
        if any(r['id']==item['id'] for r in rows):
            raise ValueError('Категория уже существует')
        new.append(item)
    elif op in ('delete','edit'):
        identifier=params['id'] if op=='delete' else params['item']['id']
        i=next((i for i,r in enumerate(rows) if r['id']==identifier),None)
        if i is None:
            raise ValueError('Категория не найдена')
        if op=='delete':
            new.pop(i)
        else:
            new[i]=valid_item(params['item'])
    else:
        raise ValueError('Нет предыдущей версии')
    validate(new)
    if new==rows:
        raise ValueError('Состав категории не изменился')
    before=next((x for x in rows if x not in new),None)
    after=next((x for x in new if x not in rows),None)
    return dict(before=before,after=after),dict(rows=new,previous=rows)


def command(action,params):
    op=params.get('op')
    if action=='routing-services':
        if params!={'op':'list'}:
            raise ValueError('Недопустимый запрос')
    elif action=='routing-service-save':
        fields={'op','expected'}
        if op in ('create','edit'):
            fields.add('item')
            valid_item(params.get('item'))
        elif op=='delete':
            fields.add('id')
            if not isinstance(params.get('id'),str) or not ID.fullmatch(params['id']):
                raise ValueError('Проверьте категорию')
        elif op!='undo':
            raise ValueError('Недоступная операция')
        if (set(params)!=fields or not isinstance(params.get('expected'),str)
                or not re.fullmatch('[a-f0-9]{64}',params['expected']) or len(json.dumps(params))>24000):
            raise ValueError('Проверьте версию и состав категории')
    else:
        raise ValueError('Недоступная операция')
    return ['python3',str(Path(__file__).resolve()),action,json.dumps(params)],action=='routing-service-save'


def execute(path,params,write):
    from native_transaction import atomic
    if path.is_symlink():
        raise ValueError('Проверьте хранилище категорий')
    old=path.read_bytes() if path.exists() else None
    state=json.loads(old) if old is not None else {'rows':[]}
    if params['op']=='list':
        return change(state,params)
    preview,updated=change(state,params)
    if write:
        atomic(path,json.dumps(updated,ensure_ascii=False,separators=(',',':')).encode())
        try:
            if json.loads(path.read_bytes())!=updated:
                raise ValueError('Не удалось проверить запись категорий')
        except Exception:
            atomic(path,old if old is not None else b'{"rows":[]}')
            raise
        return {'saved':True,'count':len(updated['rows'])}
    return preview


if __name__=='__main__':
    import fcntl
    from cluster_fence import access
    action=sys.argv[1]
    params=json.loads(sys.argv[2])
    _,mutation=command(action,params)
    with access(coordinator=mutation and not sys.argv[3:]):
        if not mutation:
            print(json.dumps(execute(STORE,params,False)))
            sys.exit(0)
        if sys.argv[3:]==[]:
            STORE.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        from contextlib import nullcontext
        lockfile=STORE.parent/'.lock'
        handle=lockfile.open('a') if not sys.argv[3:] else nullcontext()
        with handle as lock:
            if lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
            try:
                result=execute(STORE,params,mutation and sys.argv[3:]==[])
            except ValueError as exc:
                if sys.argv[3:]!=['--preview']:
                    raise
                result={'error':str(exc)}
            print(json.dumps(result))
