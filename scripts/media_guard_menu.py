"""Local Guard media events and service-scoped manual release."""
import datetime
import json
import os
from pathlib import Path
import time
from media_auth_guard import DB, LABELS, Store,THRESHOLD,WINDOW,BAN_SECONDS


def coverage():
    text='\n'.join(p.read_text() for p in Path('/etc/nginx/conf.d').glob('*.conf'))
    protected=[label for service,label in LABELS.items() if 'set $dkbox_media_service '+service+';' in text]
    lampac=Path('/opt/lampac/init.conf')
    opened=lampac.exists() and not json.loads(lampac.read_text()).get('accsdb',{}).get('enable',False)
    return ('Защищены: '+', '.join(protected)+'.' if protected else 'Закрытые медиасервисы пока не опубликованы.')+(' Lampac открыт: проверка пароля не нужна.' if opened else '')


def summary():
    if not DB.exists():return 'Lampac / TorrServer: защита входа ещё не установлена.'
    try:
        value=Store().report(time.time())
        counts=value['totals']
        return ('Защита входа Lampac / TS: блокировок сейчас '+str(len(value['blocks']))+
                ' · ошибок входа '+str(counts.get('failed_login',0)+counts.get('blocked',0))+
                ' · срабатываний '+str(counts.get('blocked',0))+' (за всё время учёта).\n'+coverage()+
                '\n3 разных неверных доступа за 5 минут → 30 минут / сутки / 7 / 30 дней. Повтор одного кода не считается новой попыткой. История повторений — 90 дней.')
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
    from setup_terminal import run_operator
    run_operator(view)
