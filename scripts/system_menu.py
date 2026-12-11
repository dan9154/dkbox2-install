"""System cards use the same constrained channel on local and remote nodes."""
def size(value):
    if value is None:return 'не измерено'
    for unit in ('Б','КиБ','МиБ','ГиБ','ТиБ'):
        if abs(value)<1024 or unit=='ТиБ':return f'{value:.1f} {unit}'
        value/=1024


def view(ui,section,node=None):
    while True:
        try:
            if not snapshot(ui,section,node):return
        except ui.RefreshSection:
            continue


def snapshot(ui,section,node=None):
    from report_cards import text
    result=ui.read_payload('system-info',{'section':section},node)
    if result is None:return
    provenance=['Измерено: '+result['checked_at'],'Источник: '+result['source']]
    if not result['available']:
        ui.print('\n'.join(provenance))
        ui.print('❌ Проверка не завершена: '+result.get('error','нет результата')+'. Прежние данные не выдаются за свежие.');return
    data=result['data']
    if section=='resources':
        cpu='не измерен' if data['cpu_percent'] is None else str(data['cpu_percent'])+' %'
        text(ui,'🖥 CPU и память · '+ui.console.node_label(node),[
            'CPU: '+cpu+' · ядер '+str(data['cpu_count']), 'Интервал: '+str(data['sample_seconds'])+' с',
            'Нагрузка 1 / 5 / 15 мин: '+' / '.join(str(v) for v in data['load']),
            'RAM: '+size(data['memory_used'])+' / '+size(data['memory_total']),
            'Доступно памяти: '+size(data['memory_available']),
            'Swap: '+size(data['swap_total'])+' · свободно '+size(data['swap_free']),
            'Работает: '+str(round(data['uptime_seconds']/3600,1))+' ч','Ядро ОС: '+data['kernel'],*provenance])
    elif section=='nginx':
        ui.print('✅ Конфигурация Nginx прошла проверку. Служба не перезапускалась.');ui.print('\n'.join(provenance))
    else:
        key={'disks':'disks','network':'interfaces','certificates':'certificates'}[section];rows=data[key]
        def label(row):
            if section=='disks':return row['mount']+' · '+size(row['used'])+' / '+size(row['total'])
            if section=='network':return row['name']+' · ↓ '+size(row['rx_bytes_per_second'])+'/с · ↑ '+size(row['tx_bytes_per_second'])+'/с'
            return row['name']+' · '+('осталось '+str(row['days_left'])+' дн.' if row['available'] else 'ошибка чтения')
        while True:
            selected=ui.select_items({'disks':'💽 Файловые системы','network':'🌐 Интерфейсы','certificates':'🔒 Сертификаты'}[section],
                                     [{'id':str(i),'label':label(r)} for i,r in enumerate(rows)],
                                     actions={'refresh':'🔄 Новый замер'},intro='\n'.join(provenance+['Выберите запись для подробностей. R — новый замер.']))
            if selected is None:return
            if selected=='@refresh':return True
            row=rows[int(selected)]
            if section=='disks':lines=['Точка: '+row['mount'],'Устройство: '+row['device'],'Файловая система: '+row['filesystem'],
                                      'Занято: '+size(row['used']),'Доступно: '+size(row['available']),'Всего: '+size(row['total'])]
            elif section=='network':lines=['Интерфейс: '+row['name'],'Состояние: '+row['state'],'MTU: '+str(row['mtu']),
                                          'Приём: '+size(row['rx_bytes_per_second'])+'/с · всего '+size(row['rx_bytes']),
                                          'Отправка: '+size(row['tx_bytes_per_second'])+'/с · всего '+size(row['tx_bytes']),
                                          'Интервал: '+str(data['sample_seconds'])+' с','Адреса:']+row['addresses']
            else:lines=['Имя: '+row['name']]+(['Домены: '+', '.join(row['domains']),'До: '+row['expires_at'],data['scope']] if row['available'] else ['Ошибка: '+row['error']])
            text(ui,label(row),lines+provenance)
