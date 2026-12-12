"""Row-level retirement transactions: never replace a live SQLite database.

History is retained. An uncertain/running operation blocks retirement instead
of being marked cancelled. Callers hold the user registry lock before links.
"""
import json
from pathlib import Path
import sqlite3
import time


def snapshot(root, node):
    result={'node':node,'links':[],'jobs':[]}
    for name,table,key in [('operations.sqlite','user_service_links','links'),('jobs.sqlite','jobs','jobs')]:
        path=Path(root)/'var/lib/dkbox2/management'/name
        if not path.exists():continue
        with sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True) as db:
            db.row_factory=sqlite3.Row
            if not db.execute('select 1 from sqlite_master where name=?',(table,)).fetchone():continue
            rows=[dict(r) for r in db.execute('select * from '+table+' where node=?',(node,))]
            if key=='jobs':
                if any(r['state'] in ('running','unknown') for r in rows):
                    raise ValueError('Есть выполняющееся или неподтверждённое задание; сначала сверить удалённый результат')
                rows=[r for r in rows if r['state'] in ('prepared','queued')]
            result[key]=sorted(rows,key=lambda r:json.dumps(r,sort_keys=True))
    return result


def apply(root, plan, operation, *, services_stopped):
    if plan['links'] and not services_stopped:
        raise ValueError('Отзыв сервисных доступов требует подтверждённой остановки услуг уходящей ноды')
    node=plan['node']
    # Separate DBs have durable idempotent receipts, not an imaginary global
    # SQL transaction. A crash between databases resumes or compensates each.
    for name,key in [('jobs.sqlite','jobs'),('operations.sqlite','links')]:
        path=Path(root)/'var/lib/dkbox2/management'/name
        if not path.exists():
            if plan[key]:raise ValueError('Исчезла база управления')
            continue
        with sqlite3.connect(path,timeout=10) as db:
            db.row_factory=sqlite3.Row;db.execute('begin immediate')
            db.execute('create table if not exists node_retirement_rows(operation text primary key,node text,kind text,before_json text,state text)')
            old=db.execute('select * from node_retirement_rows where operation=?',(operation,)).fetchone()
            if old:
                if old['node']!=node or old['kind']!=key or json.loads(old['before_json'])!=plan[key]:raise ValueError('Конфликт операции удаления')
                if old['state']=='applied':continue
                raise ValueError('Операция строк уже отменена')
            table='jobs' if key=='jobs' else 'user_service_links'
            exists=db.execute('select 1 from sqlite_master where name=?',(table,)).fetchone()
            rows=[dict(r) for r in db.execute('select * from '+table+' where node=?',(node,))] if exists else []
            if key=='jobs':
                if any(r['state'] in ('running','unknown') for r in rows):raise ValueError('Задание уже начало выполняться')
                rows=[r for r in rows if r['state'] in ('prepared','queued')]
            if sorted(rows,key=lambda r:json.dumps(r,sort_keys=True))!=plan[key]:raise ValueError('Доступы или очередь изменились после предпросмотра')
            db.execute('insert into node_retirement_rows values(?,?,?,?,?)',(operation,node,key,json.dumps(plan[key]),'applied'))
            if key=='jobs' and exists:
                db.execute("update jobs set state='cancelled',result=? where node=? and state in ('prepared','queued')",(json.dumps({'reason':'node-retirement','operation':operation}),node))
            elif exists:
                db.execute('delete from user_service_links where node=?',(node,))


def rollback(root, operation):
    for name in ('operations.sqlite','jobs.sqlite'):
        path=Path(root)/'var/lib/dkbox2/management'/name
        if not path.exists():continue
        with sqlite3.connect(path,timeout=10) as db:
            db.row_factory=sqlite3.Row;db.execute('begin immediate')
            if not db.execute("select 1 from sqlite_master where name='node_retirement_rows'").fetchone():continue
            receipt=db.execute('select * from node_retirement_rows where operation=?',(operation,)).fetchone()
            if not receipt or receipt['state']=='rolled_back':continue
            rows=json.loads(receipt['before_json']);node=receipt['node']
            if receipt['kind']=='links':
                exists=db.execute("select 1 from sqlite_master where name='user_service_links'").fetchone()
                if exists and db.execute('select 1 from user_service_links where node=?',(node,)).fetchone():raise ValueError('Новые сервисные связи; откат остановлен')
                for row in rows:
                    db.execute('insert into user_service_links(user_id,node,kind,account,updated) values(?,?,?,?,?)',tuple(row[k] for k in ('user_id','node','kind','account','updated')))
            else:
                for row in rows:
                    current=db.execute('select state,result from jobs where id=?',(row['id'],)).fetchone()
                    if not current or current['state']!='cancelled' or json.loads(current['result']).get('operation')!=operation:raise ValueError('Очередь изменена; откат остановлен')
                    # Do not silently requeue an expired authorization token.
                    state=row['state'] if row['expires']>time.time() else 'expired'
                    db.execute('update jobs set state=?,result=? where id=?',(state,row['result'],row['id']))
            db.execute("update node_retirement_rows set state='rolled_back' where operation=?",(operation,))
