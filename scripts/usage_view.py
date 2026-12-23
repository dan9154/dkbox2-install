"""Per-account usage and optional warnings. Never changes VPN authorization."""
from contextlib import closing
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
import hashlib
from html import escape
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile

USERS = Path('/var/lib/dkbox2/users')
DB = Path('/var/lib/dkbox2-ingress-observation/history.db')
GB = 1_000_000_000
PERIODS = {'day':'День','week':'Неделя с понедельника','month':'Календарный месяц',
           'cycle':'По числу дней','once':'Без сброса'}
ERRORS = (OSError, sqlite3.Error, ValueError, TypeError, KeyError, OverflowError)


def key(identifier):
    return hashlib.sha256(identifier.encode()).hexdigest()


def validate(rule):
    if (rule['period'] not in PERIODS or type(rule['bytes']) is not int or
            not 0 < rule['bytes'] <= 10**17 or type(rule['days']) is not int or
            not 1 <= rule['days'] <= 3650):
        raise ValueError('Bad budget')
    date.fromisoformat(rule['start'])
    return rule


def window(rule, today):
    if not rule:
        return today.replace(day=1),None
    validate(rule)
    period=rule['period']
    origin=date.fromisoformat(rule['start'])
    if period=='once':
        return origin,None
    if period=='month':
        start=today.replace(day=1)
        return start,(start+timedelta(days=32)).replace(day=1)
    if period=='week':
        start=today-timedelta(days=today.weekday())
        return start,start+timedelta(days=7)
    if period=='day':
        return today,today+timedelta(days=1)
    width=rule['days']
    start=origin+timedelta(days=max(0,(today-origin).days//width)*width)
    return start,start+timedelta(days=width)


def today_utc():
    return datetime.now(timezone.utc).date()


def setting(identifier):
    path=USERS/'usage-warnings'/(key(identifier)+'.json')
    try:
        raw=json.loads(path.read_bytes())
        return validate(raw) if raw is not None else None
    except FileNotFoundError:
        return None


def save(user,rule,expected):
    import fcntl
    from cluster_fence import access
    uid=user['id']
    if rule is not None:
        validate(rule)
    with access(coordinator=True), (USERS/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if user.get('role')!='owner':
            records=json.loads((USERS/'registry.json').read_bytes())['users']
            if not any(row['id']==uid and row['name']==user['name'] and row['enabled'] for row in records):
                raise ValueError('Account changed')
        if setting(uid)!=expected:
            raise ValueError('Concurrent edit')
        folder=USERS/'usage-warnings'
        folder.mkdir(mode=0o700,exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=folder,delete=False) as f:
            f.write(json.dumps(rule).encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name,folder/(key(uid)+'.json'))


def report(identifier,rule,today):
    start,end=window(rule,today)
    with closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True,timeout=0.5)) as db:
        rows=db.execute("""SELECT day,up,down,first_at,last_at,gaps
                          FROM measured WHERE user_id=? AND day BETWEEN ? AND ? ORDER BY day""",
                        (key(identifier),start.isoformat(),today.isoformat())).fetchall()
    days={}
    last=gaps=0
    for day,up,down,a,b,missed in rows:
        last=max(last,b)
        gaps+=missed
        if a<b:
            days[day]=days.get(day,0)+up+down
    total=sum(days.values()) if days else None
    threshold=None
    if total is not None and rule:
        threshold=next((v for v in (100,95,80) if total*100>=rule['bytes']*v),None)
    return dict(start=start,end=end,total=total,threshold=threshold,days=days,last=last,gaps=gaps)


def fmt(n):
    for scale,unit in [(GB,'ГБ'),(10**6,'МБ'),(1000,'КБ')]:
        if n>=scale:return f'{n/scale:.2f} {unit}'
    return f'{n} Б'


def lines(data,rule):
    yield 'С '+data['start'].strftime('%d.%m.%Y')+' · UTC'
    total=data['total']
    if total is None:
        yield 'Пока нет полного интервала измерения.'
    else:
        yield 'Учтено за период · '+fmt(total)
        yield 'Последний замер · '+datetime.fromtimestamp(data['last'],timezone.utc).strftime('%d.%m %H:%M UTC')
    if rule:
        yield 'Порог · '+fmt(rule['bytes'])+' · '+PERIODS[rule['period']]
        if data['end']:yield 'Новый период · '+data['end'].strftime('%d.%m.%Y')
        if data['threshold']:yield f"⚠ Достигнуто {data['threshold']}% порога"
        if total is not None:yield 'До порога по замерам · '+fmt(max(0,rule['bytes']-total))
    if data['gaps']:yield 'Пропусков или границ замеров · '+str(data['gaps'])
    yield 'Архив замеров · частичный учёт входов.'


def authorized(identifier, assignments):
    """Do not show a previous subscriber's totals after login reuse or rekey."""
    plan=json.loads((DB.parent/'approved.json').read_bytes())['plan']
    if assignments is None:
        return identifier=='owner' and key('owner') in plan.values()
    return identifier!='owner' and any(plan.get(key(v))==key(identifier) for v in assignments.values())


def section(identifier, assignments):
    """Render a static report only in this user's private page variant."""
    try:
        package=package_lines(package_for(identifier))
        if package:return '<section class="slots"><h2>Пакет VPN</h2>'+''.join('<p>'+escape(line)+'</p>' for line in package)+'</section>'
        if not authorized(identifier,assignments):return ''
        rule=setting(identifier)
        data=report(identifier,rule,today_utc())
        if data['total'] is None and not rule:return ''
        text=''.join('<p>'+escape(line)+'</p>' for line in lines(data,rule))
        points=list(data['days'].items())[-31:]
        peak=max([1]+[n for _,n in points])
        chart=''.join(f'<p>{date.fromisoformat(day):%d.%m} <meter min="0" max="{peak}" value="{n}"></meter> {fmt(n)}</p>'
                      for day,n in points)
        if chart:chart='<details><summary>Расход по дням · до 31 дня</summary>'+chart+'</details>'
        return '<section class="slots"><h2>Расход трафика</h2>'+text+chart+'</section>'
    except ERRORS:
        return ''


APPS={'incy':'Incy','happ':'Happ','rawline':'Rawline','v2rayng':'v2rayNG','nextgateway':'NextGateway'}


def device_time(stamp):
    return datetime.fromtimestamp(stamp,timezone.utc).astimezone().strftime('%d.%m %H:%M:%S %Z')


def registration_note(db,subject,rows,dates,hints):
    """Client descriptions are evidence, not an identity or a basis for a ban."""
    if len(rows)<2:return []
    devices={d:t for _,t,d in rows}
    updates=sum(dates.get(d,0)>=stamp for d,stamp in devices.items())
    summary=f"Есть отметка о выдаче · {updates} из {len(rows)}"
    models={}
    if hints and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_last_label'").fetchone():
        for d,model,seen in db.execute(
                "SELECT device,model,seen FROM device_last_label WHERE subject=?",(subject,)):
            if (d in devices and d in hints and model and seen>=devices[d]
                    and dates.get(d,0)>=seen and hints[d].startswith(model+' · ')):
                models[d]=model.casefold()
    if len(set(models.values()))>1:
        return [summary,'Приложения сообщили разные модели. Вероятно, это разные устройства.']
    if len(models)==len(devices):
        return [summary,'Модели совпадают. Это могут быть разные устройства одной модели.']
    return [summary,'Число устройств пока неизвестно. Модели появятся, если приложения передадут их при обновлении.']


def grouped_apps(db,rule,active):
    """Names only from the same verified ledger and SQLite read transaction."""
    data=db.execute('SELECT ledger FROM device_ballots WHERE subject=?',(rule['subject'],)).fetchone()
    if not data:return {}
    names={}
    for row in json.loads(data[0]).get('Browsers',[]):
        clients=row['Clients']
        if row['Seat'] not in active or len(clients)!=3 or row['Seat'] not in clients:continue
        apps=[APPS[a] for a,value in zip(('incy','happ','rawline'),clients) if value]
        if len(apps)>1:names[row['Seat']]=' · '.join(apps)
    return names


def registration(user):
    import account_sync
    from cluster_menu import settings
    cfg=account_sync.policy()
    if not cfg or user.get('role')=='owner':
        return ['Число регистраций не ограничено.' if user.get('role')=='owner' else 'Лимиты регистраций на этой ноде не настроены.'],False
    records=json.loads((USERS/'registry.json').read_bytes())['users']
    u=next((row for row in records if row['id']==user['id']),None)
    if not u:return ['Учётная запись изменилась.'],False
    rule=cfg['links'].get(key(u['path']))
    if not rule or rule['mode']=='observe':return ['Число регистраций не ограничено.'],False
    c=settings()
    verified=c['node']==cfg['registrar']
    with closing(sqlite3.connect(Path(c['database']).as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
        db.execute('BEGIN')
        if cfg['registrar']=='@cluster':
            from subscription_replica_export import confirmed_cluster_snapshot
            verified=confirmed_cluster_snapshot(db,cfg,c['node'])
        rows=db.execute('SELECT agent,enrolled,device FROM enrolled_devices WHERE subject=? ORDER BY enrolled,device',
                        (rule['subject'],)).fetchall()
        timed=rule['mode']=='lease'
        grouped={}
        if timed:
            if not verified:return ['Срок мест проверяется у координатора.'],False
            from subscription_replica_export import active_lease_ids
            import time
            active=active_lease_ids(db,rule,int(time.time()))
            rows=[row for row in rows if row[2] in active]
            grouped=grouped_apps(db,rule,active)
        from device_receipts import last_dates,labels
        dates=last_dates(db,rule['subject'])
        hints=labels(db,rule['subject'])
        note=registration_note(db,rule['subject'],rows,dates,hints)
    limit=rule['limit']
    if verified:
        label=f"Регистрации · занято {len(rows)} из {limit} · свободно {max(0,limit-len(rows))}"
    else:
        label=f"Регистрации · в копии {len(rows)} из {limit} · возможна задержка"
    output=[label]
    if timed:output.append(f"Автоосвобождение · через {rule['idle_days']} сут. без обновления")
    else:output.append('Автоосвобождение выключено. Чтобы включить, выберите «Настроить лимиты» → «Автоосвобождение».')
    for i,(app,stamp,device) in enumerate(rows[:3],1):
        display=grouped.get(device,APPS.get(app,'Другое'))
        output.append(f"📱 №{i} · {display} · "+hints.get(device,'модель пока неизвестна'))
        output.append('   Добавлено · '+device_time(stamp))
        if device in dates and (not timed or dates[device]>=stamp):
            output.append('   Подписка выдана · '+device_time(dates[device]))
    if len(rows)>3:output.append(f'Ещё мест · {len(rows)-3}')
    output.extend(note)
    if verified and len(rows)>=limit:
        output.append('⛔ Все места заняты. Для отдельного устройства нужно свободное место.')
    if rows:
        output.append('Повтор с тем же идентификатором занимает одно место. Лимит не отключает уже скачанный профиль.')
    return output,bool(not timed and rows and verified and cfg['registrar']=='@cluster')


def check_registration(ui,user):
    from cluster_menu import settings
    from device_receipts import check_snapshot,changed_places
    from subprocess import SubprocessError
    from time import monotonic

    def snapshot():
        rows=json.loads((USERS/'registry.json').read_bytes())['users']
        selected=[r for r in rows if r['id']==user['id'] and r['name']==user['name'] and r['enabled']]
        if len(selected)!=1:
            raise ValueError('User changed')
        ui.print('Сверяю выдачи на всех нодах…')
        return check_snapshot(settings(),key(selected[0]['path']))

    ui.title('📲 Проверка по обновлению · '+user['name'])
    ui.print('Откройте уже добавленную подписку на первом устройстве. Пока не обновляйте.')
    ui.print('Проверяем выдачу по HWID. На каждый шаг есть 5 минут. Фоновые обновления тоже учитываются.')
    ui.print('Не добавляйте подписку заново. Новый HWID может занять свободное место.')
    try:
        if ui.prompt('Enter — начать · 0 — назад ').strip():return
        previous=None
        for step in (1,2):
            before=snapshot()
            started=monotonic()
            ui.print('Места в порядке регистрации')
            for n,(_,app,at) in enumerate(before['rows'],1):
                ui.print(f"  №{n} · {APPS.get(app,'Другое')} · "+device_time(at))
            while True:
                ui.print(f'Обновите подписку только на устройстве №{step}. Дождитесь успеха в приложении.')
                if ui.prompt('Enter — проверить · 0 — назад ').strip():return
                if monotonic()-started>300:raise ValueError('Expired')
                matches=changed_places(before,snapshot())
                if len(matches)==1:
                    n,at=matches[0]
                    ui.print(f'📥 Обновилось место №{n} · '+device_time(at))
                    break
                if matches:
                    ui.print('Обновились несколько мест. Возможно автообновление. Повторите проверку позже.')
                    return
                ui.print('Новой выдачи по HWID не видно. Проверьте подписку и обновите ещё раз.')
            if previous is not None:
                if previous[0]['scope']!=before['scope']:raise ValueError('Registrations changed')
                if previous[1]==n:
                    ui.print('Оба раза обновилось одно место. Второе место не проверено.')
                else:
                    ui.print('В двух проверках обновились разные места.')
                break
            previous=(before,n)
            ui.print('Фоновое обновление тоже учитывается. Для уверенности повторите проверку.')
            if ui.prompt('1 — проверить второе устройство · Enter — закончить ')!='1':return
    except ui.CancelForm:
        return
    except ERRORS+(SubprocessError,AttributeError,IndexError):
        ui.print('Нет полной сверки или изменились регистрации. Проверьте связь с нодами и начните заново.')
    ui.print('Проверка показывает выдачу подписки. Число физических устройств и VPN-сеансов по ней не определить.')
    try:ui.prompt('Enter — назад ')
    except ui.CancelForm:return


IP_REPORT=Path('/run/dkbox2-ip-seats/summary.json')


def latest(rule):
    import time
    from device_limits import ip_limit
    data=json.loads(IP_REPORT.read_bytes())
    row=data['subjects'][rule['subject']]
    if not 0<=time.time()-data['time']<=45 or row['limit']!=ip_limit(rule) or row.get('budget')!=rule.get('budget'):
        raise ValueError('Stale counters')
    return row


def package_lines(rule):
    budget=rule.get('budget') if rule else None
    if not budget:return []
    first,end=window(budget,today_utc())
    result=['Пакет VPN · '+fmt(budget['bytes'])]
    if end:result.append('Следующий сброс · '+end.strftime('%d.%m.%Y')+' UTC')
    else:result.append('Пакет без сброса')
    try:row=latest(rule)
    except ERRORS:row={}
    used=row.get('used')
    if used is None:
        result.append('Нет полной сверки пакета. Ограничение не подтверждено.')
        return result
    result.append('Учтено · '+fmt(used)+' · осталось '+fmt(max(0,budget['bytes']-used)))
    threshold=next((x for x in (100,95,80) if used*100>=budget['bytes']*x),None)
    if threshold:result.append(f'⚠ Израсходовано {threshold}% пакета или больше')
    if row.get('paused'):result.append('Новые подключения VPN приостановлены')
    else:result.append('При 100% — '+('запрет новых подключений' if budget['stop'] else 'предупреждение'))
    return result


def ip_decision(row,over):
    lines=[]
    if row['excess']:
        lines.append(f"Новые подключения ограничены · адресов {row['excess']}")
    check=row.get('checking',{})
    for family,title in (('ipv4','IPv4'),('ipv6','IPv6')):
        if family in check:
            lines.append(f"Проверяем {title} · {check[family]} из {check['grace']} с на момент замера")
    if over and not lines:
        lines.append('Превышение без запрета · нужны 90 с подтверждённых замеров')
    return ''.join('\n'+line for line in lines)


def ip_status(user):
    import account_sync
    from device_limits import selected,ip_limit
    if user.get('role')=='owner':return 'Одновременные IP · без ограничения'
    try:
        cfg=account_sync.policy()
        rule=cfg['links'].get(selected(user)) if cfg else None
        if not ip_limit(rule):return 'Одновременные IP · без ограничения'
        row=latest(rule)
        if not row.get('covered',True):return 'Лимит IPv4 · нет полного охвата входов'
        if rule.get('ip_dual'):
            if not row.get('ip_dual'):return 'IPv6 · ждём подтверждения от службы лимитов'
            msg=f"IPv4 · {row['addresses4']} из {row['limit']} · сети IPv6 · {row['networks6']} из {row['limit']}"
            return msg+ip_decision(row,max(row['addresses4'],row['networks6'])>row['limit'])
        if row['dual']:
            if 'addresses4' not in row or 'networks6' not in row:
                return f"Активных IP · {row['active']} · есть IPv6, только наблюдение"
            if not row.get('independent_ipv4'):
                return f"IPv4 · {row['addresses4']} · сети IPv6 · {row['networks6']} · только наблюдение для обоих"
            msg=f"IPv4 · {row['addresses4']} из {row['limit']} · сети IPv6 · {row['networks6']} · только наблюдение IPv6"
            return msg+ip_decision(row,row['addresses4']>row['limit'])
        msg=f"Активных IPv4 · {row['active']} · лимит {row['limit']}"
        return msg+ip_decision(row,row['active']>row['limit'])
    except ERRORS:
        return 'Одновременные IP · нет свежего подтверждения'


def package_for(uid):
    import account_sync
    if uid=='owner':return None
    cfg=account_sync.policy()
    if not cfg:return None
    records=json.loads((USERS/'registry.json').read_bytes())['users']
    return next((cfg['links'].get(key(r['path'])) for r in records if r['id']==uid and r['enabled']),None)


def menu(ui,user):
    uid='owner' if user.get('role')=='owner' else user['id']
    while True:
        ui.title('📊 Устройства и расход · '+user['name'])
        try:
            summary,can_check=registration(user)
            for row in summary:ui.print(row)
        except ERRORS:
            can_check=False
            ui.print('Не удалось прочитать регистрации.')
        ui.print(ip_status(user))
        try:
            for line in package_lines(package_for(uid)):ui.print(line)
        except ERRORS:ui.print('Не удалось сверить пакет трафика.')
        import usage_coverage
        groups=None
        try:
            groups,at=usage_coverage.inspect(uid)
            stamp=datetime.fromtimestamp(at,timezone.utc).strftime('%H:%M UTC')
            total=sum(map(len,groups))
            ui.print(f'Расход учитывается для {len(groups[0])} из {total} вариантов · {stamp}')
            if groups[1]:
                ui.print('⚠ Для части подключений нет свежих замеров или привязки к счётчику. Расход может быть неполным.')
        except usage_coverage.ERRORS:
            ui.print('Для списка подключений нужна свежая сверка всех нод.')
        data=current=None
        try:
            assignments=None
            if user.get('role')!='owner':
                rows=json.loads((USERS/'registry.json').read_bytes())['users']
                assignments=next((r['assignments'] for r in rows if r['id']==uid and r['enabled']),{})
            if authorized(uid,assignments):
                current=setting(uid)
                data=report(uid,current,today_utc())
                for row in lines(data,current):ui.print(row)
            else:
                ui.print('Нет сверенного соответствия входов на этой ноде. Расход не показан.')
        except ERRORS:
            ui.print('Не удалось прочитать историю расхода на этой ноде.')
        edit_places=user.get('role')!='owner'
        ui.menu('6. ⚙️ Настроить лимиты · устройства, IP и трафик' if edit_places else '6. 🔄 Последняя выдача подписки в Incy')
        if data is not None:
            ui.menu('1. 📈 Расход по дням\n2. 🔔 Задать порог расхода без блокировки')
            if current:ui.menu('3. Убрать отдельный порог расхода')
        if groups:ui.menu('4. 📋 Какие подключения учитываются')
        if can_check:ui.menu('5. 📲 Определить место по обновлению подписки')
        ui.menu('0. Назад')
        choice=ui.prompt()
        if choice=='6':
            import device_limits
            device_limits.menu(ui,user)
            continue
        if choice=='5' and can_check:
            check_registration(ui,user)
            continue
        if choice=='0':return
        if choice=='4' and groups:
            usage_coverage.show(ui,groups)
            continue
        if data is None:continue
        if choice=='1':
            points=list(data['days'].items())
            if not points:
                ui.print('Пока нет измеренных дней за этот период.')
                ui.prompt('Enter — назад ')
            else:
                peak=max(1,max(v for _,v in points))
                ui.select_items('Расход по дням · UTC',[dict(id=d,label=f"{d}  "+'▰'*round(v*10/peak)+' '+fmt(v)) for d,v in reversed(points)])
            continue
        if choice=='2':
            period=ui.select_items('За какой период считать расход для предупреждений?',[
                dict(id=k,label=v) for k,v in PERIODS.items()])
            if not period:continue
            try:
                days=ui.field('Длина периода в днях от сегодня, 1–3650') if period=='cycle' else '1'
                amount=ui.field('Порог в ГБ, например 50 или 2,5').replace(',','.')
                if not re.fullmatch(r'[0-9]{1,4}',days) or not re.fullmatch(r'[0-9]{1,8}(\.[0-9]{1,3})?',amount):
                    raise ValueError()
                rule=validate(dict(period=period,bytes=int(Decimal(amount)*GB),days=int(days),start=today_utc().isoformat()))
            except ui.CancelForm:continue
            except ValueError:
                ui.print('Проверьте размер пакета и число дней.')
                ui.prompt('Enter — повторить ')
                continue
            ui.print(PERIODS[period]+(' · '+days+' дн.' if period=='cycle' else '')+' · '+fmt(rule['bytes']))
            ui.print('Порог появится в карточке и после публикации на странице подписки. Это не меняет лимит трафика и не отключает VPN.')
        elif choice=='3' and current:
            ui.print('Отключить предупреждения? История сохранится.')
            rule=None
        else:continue
        if ui.prompt('1 — подтвердить · Enter — назад ')!='1':continue
        try:
            save(dict(user,id=uid),rule,current)
            ui.print('Настройки предупреждений сохранены.')
        except ERRORS:
            ui.print('Запись не подтверждена. Проверьте карточку и состояние управления.')
        ui.prompt('Enter — продолжить ')
