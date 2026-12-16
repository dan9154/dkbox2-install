"""Compact fleet view and per-node detail in the operator terminal."""
from link_monitor import LABELS, stamp


def overview(ui, fleet):
    good=total=missing=0
    lines=[]
    for src in fleet['nodes']:
        name=src['node'].upper()
        if not src['reachable']:
            lines.append('⚪ '+name+' · нет связи с монитором')
            missing+=1
            continue
        rows=src['data']['targets']
        if not rows:
            lines.append('⚪ '+name+' · нет целей')
            missing+=1
            continue
        ok=sum(r['state']=='ok' for r in rows)
        good+=ok
        total+=len(rows)
        age=max((r['age_seconds'] for r in rows if r['age_seconds'] is not None),default=None)
        freshness=f'до {age} с' if age is not None else 'ожидание замера'
        failed=sum(r.get('failed_24h',0) for r in rows)
        lines.append(('🟢 ' if ok==len(rows) else '⚠️ ')+f'{name}  {ok}/{len(rows)} · {freshness} · ошибок замера за 24 ч {failed}')
        for r in rows:
            if r['state']!='ok':
                lines.append('  → '+r['target'].upper()+' · '+LABELS.get(r['state'],'нет данных'))
    ui.print(f'Доступно {good} из {total} путей' + (f' · нод без данных {missing}' if missing else ''))
    for line in lines:ui.print(line)


def view(ui,node=None):
    while True:
        ui.title('🌐 Межсерверные пути · TCP и HTTPS на 443')
        if node:
            data=ui.read_payload('link-monitor-json',node=node)
            fleet={'nodes':[{'node':node,'reachable':data is not None,'data':data}]}
        else:fleet=ui.read_payload('link-monitor-fleet')
        if not fleet:return
        overview(ui,fleet)
        ui.print('Замер каждые ~30 с · история 7 дней · без проверки VPN')
        sync=not node and len(fleet['nodes'])>1
        ui.menu('1. 🔄 Обновить сводку\n2. 📋 История отказов и восстановления\n3. ⏱ Задержки и ошибки по направлениям\n'+
                ('4. 🔧 Сверить и обновить адреса всех нод\n' if sync else '')+'0. Назад · M. Главное меню')
        choice=ui.prompt()
        if choice=='0':return
        if choice=='4' and sync:
            if ui.prompt('Обновить только цели мониторинга? 1 — да, Enter — назад: ')=='1':
                from link_monitor_fleet import sync_menu
                sync_menu(ui)
        if choice not in ('2','3'):continue
        chosen=node or ui.select_items('Откуда проверяем',[{'id':n['node'],'label':n['node'].upper()} for n in fleet['nodes']])
        if not chosen:continue
        source=next(n for n in fleet['nodes'] if n['node']==chosen)
        ui.title('🌐 '+chosen.upper()+(' · история' if choice=='2' else ' · направления'))
        if not source['reachable']:ui.print('Нет связи с монитором')
        elif choice=='2':
            for e in source['data']['events']:
                ui.print(f"{stamp(e['ts'])} · {chosen.upper()} → {e['target'].upper()}")
                ui.print(LABELS.get(e['previous'],e['previous'])+' → '+LABELS.get(e['state'],e['state']))
            if not source['data']['events']:ui.print('Изменений состояния пока нет')
        else:
            for r in source['data']['targets']:
                ui.print(r['target'].upper()+' · '+LABELS.get(r['state'],'нет данных'))
                if r['state'] not in ('unknown','stale'):
                    ui.print(f"  TCP {r.get('tcp_ms') or '—'} · TCP+TLS {r.get('tls_ms') or '—'} мс · HTTP {r.get('http') or '—'}")
                if r['age_seconds'] is not None:
                    ui.print(f"  {r['age_seconds']} с назад · ошибок за сутки {r['failed_24h']}/{r['samples_24h']}")
            if not source['data']['targets']:ui.print('Нет целей')
        ui.prompt('Enter — к сводке · M — главное: ')
