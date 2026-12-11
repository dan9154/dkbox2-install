"""Fleet overview and per-source history without raw JSON output."""
from link_monitor import LABELS, stamp


def view(ui,node=None):
    while True:
        ui.title('🌐 Межсерверные пути · TCP / HTTPS :443')
        if node:
            data=ui.read_payload('link-monitor-json',node=node)
            fleet={'nodes':[{'node':node,'reachable':data is not None,'data':data}]}
        else:fleet=ui.read_payload('link-monitor-fleet')
        if not fleet:return
        ui.print('История 7 дней · измерения каждые ~30 с · это не тест видео/VLESS')
        for source in fleet['nodes']:
            name=source['node'].upper()
            if not source['reachable']:
                ui.print('⚪ '+name+': нет связи с монитором, пути неизвестны');continue
            for r in source['data']['targets']:
                ui.print(f"{name} → {r['target'].upper()}: {LABELS.get(r['state'],r['state'])}")
                ui.print(f"  TCP {r.get('tcp_ms','—')} мс · TLS {r.get('tls_ms','—')} мс · {r['age_seconds']} с назад · ошибок за сутки {r.get('failed_24h',0)}/{r.get('samples_24h',0)}")
            if not source['data']['targets']:ui.print(name+': цели мониторинга ещё не настроены')
        ui.menu('1. 🔄 Обновить сводку\n2. 📋 История отказов и восстановления по ноде\n0. Назад · M. Главное меню')
        choice=ui.prompt()
        if choice=='0':return
        if choice=='2':
            chosen=ui.select_items('Исходная нода',[{'id':n['node'],'label':n['node'].upper()} for n in fleet['nodes']])
            if not chosen:continue
            source=next(n for n in fleet['nodes'] if n['node']==chosen)
            if not source['reachable']:ui.print('Нет связи; история недоступна');continue
            for e in source['data']['events']:
                ui.print(f"{stamp(e['ts'])} · {chosen.upper()} → {e['target'].upper()}")
                ui.print(LABELS.get(e['previous'],e['previous'])+' → '+LABELS.get(e['state'],e['state']))
            if not source['data']['events']:ui.print('Изменений состояния пока нет')
            ui.prompt('Enter — вернуться к сводке · M — главное: ')
