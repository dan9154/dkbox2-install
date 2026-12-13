"""Local Guard media events and service-scoped manual release."""
import datetime
import os
import time
from media_auth_guard import DB, LABELS, Store


def summary():
    if not DB.exists():return 'Lampac / TorrServer: защита входа ещё не установлена.'
    try:
        value=Store().report(time.time())
        counts=value['totals']
        return ('Защита входа Lampac / TS: блокировок сейчас '+str(len(value['blocks']))+
                ' · ошибок входа '+str(counts.get('failed_login',0)+counts.get('blocked',0))+
                ' · срабатываний '+str(counts.get('blocked',0))+' (за всё время учёта).')
    except Exception:return 'Защита входа Lampac / TS: состояние недоступно.'


def view(ui):
    if os.name!='posix' or os.geteuid()!=0:raise PermissionError('Требуется локальный root')
    if not DB.exists():
        ui.message('Защита Lampac / TS','Пока не установлена. Команда установки: python3 /opt/dkbox2/scripts/install-media-auth-guard.py --apply');return
    while True:
        store=Store();r=store.report(time.time())
        choice=ui.select('🛡 Защита входа Lampac / TS', [('events','События входа и блокировок'),('release','Снять блокировку'),('back','← Назад')],help=summary())
        if choice in (None,'back'):return
        if choice=='events':
            kinds={'blocked':'временная блокировка','failed_login':'неверный доступ','operator_release':'снято оператором'}
            rows=[datetime.datetime.fromtimestamp(e['at']).strftime('%d.%m %H:%M:%S')+' · '+LABELS[e['service']]+' · '+e['ip']+' · '+kinds[e['kind']] for e in r['events']]
            ui.message('Последние события', '\n'.join(rows) or 'Ошибок входа не зарегистрировано.')
        else:
            choice=ui.select('Действующие блокировки',[(str(i),LABELS[b['service']]+' · '+b['ip']+' · ещё '+str(max(0,int(b['until']-time.time())))+' с') for i,b in enumerate(r['blocks'])]+[('back','← Назад')])
            if choice in (None,'back'):continue
            b=r['blocks'][int(choice)]
            if ui.select('Снять блокировку '+b['ip']+' только для '+LABELS[b['service']], [('back','← Оставить'),('yes','Снять блокировку')])=='yes':
                store.release(b['service'],b['ip'],time.time());ui.message('Готово','Блокировка снята. VPN, DNS и другие сервисы не менялись.')


if __name__=='__main__':
    from setup_terminal import run
    run(view)
