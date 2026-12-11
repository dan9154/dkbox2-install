#!/usr/bin/env python3
"""Bounded read-only Guard views for the signed DKBOX node channel."""
import argparse
import datetime
import ipaddress
import json
import subprocess

SECTIONS = {'events', 'blocks', 'rules', 'offenders', 'release-plan', 'exceptions', 'summary'}
COMMAND = '/usr/local/bin/dkbox-guard'

def validate_request(value):
    if not isinstance(value, dict) or set(value)-{'section', 'page', 'hours', 'address'}:
        raise ValueError('неверные параметры просмотра Guard')
    section=value.get('section');page=value.get('page',1);hours=value.get('hours',24)
    if section not in SECTIONS or isinstance(page,bool) or not isinstance(page,int) or not 1<=page<=100:
        raise ValueError('неверный раздел или страница Guard')
    if isinstance(hours,bool) or not isinstance(hours,int) or not 1<=hours<=720:
        raise ValueError('период Guard должен быть от 1 до 720 часов')
    address=value.get('address','')
    if not isinstance(address,str):raise ValueError('неверный IP')
    if address:address=str(ipaddress.ip_address(address))
    if address and section not in {'events','offenders','release-plan'}:raise ValueError('фильтр IP здесь не поддерживается')
    if section == 'release-plan' and (not address or page != 1):
        raise ValueError('Для плана нужен один точный IP и первая страница')
    return {'section':section,'page':page,'hours':hours,'address':address}

def clean(value, limit=220):
    return ''.join(c for c in str(value) if c.isprintable())[:limit]

def call(args):
    result=subprocess.run([COMMAND,*args],capture_output=True,text=True,timeout=30,check=False)
    if result.returncode:raise RuntimeError('Guard не смог подготовить отчёт; проверьте диагностику на ноде')
    value=json.loads(result.stdout)
    if not isinstance(value,dict):raise ValueError('неверный отчёт Guard')
    return value

def view(request):
    request=validate_request(request);section=request['section'];page=request['page'];size=7
    address=request['address'];rows=[];complete=True;source_time=None
    if section == 'summary':
        data = call(['security', '--summary', '--hours', str(request['hours'])])
        summary = {k: data.get(k) for k in ('generated_at', 'hours', 'global_mode', 'rule_modes',
                   'counts', 'activity', 'new_bans', 'history_complete', 'collector',
                   'cache_age_seconds', 'cache_stale', 'refresh_pending', 'statistics_error')}
        summary['configured_rules'] = [{k: row.get(k) for k in
            ('id', 'name', 'template', 'scope', 'mode', 'events', 'window_seconds', 'seconds', 'repeat_seconds', 'executor', 'retired', 'ban_steps', 'duration_source') if k != 'ban_steps' or k in row}
            for row in (data.get('configured_rules') or [])]
        blocks = data.get('blocks') or {}
        summary['blocks'] = {k: blocks.get(k) for k in ('total', 'complete')}
        summary['block_scopes'] = {scope: sum(any(s in names for s in row.get('scopes', []))
            for row in blocks.get('entries', [])) for scope, names in [('ssh', {'ssh'}), ('web', {'web', 'web-only'})]}
        for key in ('ssh_runtime', 'web_runtime'):
            source = data.get(key) or {}
            summary[key] = {k: source.get(k) for k in ('state', 'checked_at', 'age_seconds')}
            summary[key]['result'] = {k: v for k, v in (source.get('result') or {}).items()
                if k in {'state', 'verified', 'reason', 'method', 'checked_at', 'automatic', 'interval_seconds'}}
        return {'section': section, 'page': page, 'hours': request['hours'], 'complete': True,
                'generated_at': data.get('generated_at'), 'items': [], 'summary': summary, 'read_only': True}
    if section == 'release-plan':
        data = call(['blocks', '--plan-release', address])
        target = str(ipaddress.ip_network(data['target']))
        expected = ipaddress.ip_network(address + '/' + str(ipaddress.ip_address(address).max_prefixlen))
        if ipaddress.ip_network(target) != expected or data.get('operation') != 'release-exact-ban':
            raise ValueError('План не соответствует выбранному адресу')
        sources = data.get('sources')
        if not isinstance(sources, list) or not sources or len(sources) > 16:
            raise ValueError('Не удалось подтвердить исполнителей блокировки')
        # Whitelist fields; never forward raw commands or arbitrary executor metadata.
        fields = {'Адрес': target, 'Сейчас': 'точный бан найден на выбранной ноде',
                  'После снятия': clean(data.get('after', 'результат неизвестен')),
                  'Другие правила': 'сохраняются' if data.get('other_rules_preserved') is True else 'не подтверждено',
                  'Безопасное применение': 'поддерживается локально' if data.get('can_apply_safely') is True else 'недоступно',
                  'Ограничение': clean(data.get('limitation') or 'нет'),
                  'Остальные блокировки': clean(', '.join(str(x) for x in data.get('overlapping', []))) or 'пересечений не найдено',
                  'Совместимость': 'Точный откат проверен с Fail2Ban 1.0.2; совместимость проверяется до снятия.',
                  'Важно': 'Это только план. Блокировка не снята; для снятия нужно отдельное подтверждение.'}
        for i, source in enumerate(sources, 1):
            if not isinstance(source, dict):
                raise ValueError('Неверные сведения об исполнителе')
            scopes = {'ssh': 'только SSH', 'web-only': 'только веб',
                      'all-inbound': 'все входящие службы'}
            names = {'sshd': 'защита SSH', 'dkbox-nginx-scanner': 'защита веба'}
            fields[f'Ограничение {i}'] = clean(' • '.join((
                str(source.get('origin') or 'исполнитель неизвестен'),
                names.get(source.get('module'), str(source.get('module') or 'правило неизвестно')),
                scopes.get(source.get('scope'), 'область не подтверждена'),
                'до ' + str(source.get('expires_at') or 'неизвестного срока'))))
            fields[f'Причина {i}'] = clean(source.get('reason') or 'не сохранена исполнителем')
        return {'section': section, 'page': 1, 'pages': 1, 'total': 1, 'complete': True,
                'generated_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'source_updated_at': None, 'items': [{'title': 'План снятия • ' + target, 'fields': fields}],
                'read_only': True, 'target': target, 'plan_id': data.get('plan_id'),
                'can_prepare': (data.get('can_apply_safely') is True and data.get('other_rules_preserved') is True
                                and all(source.get('expires_at') for source in sources))}
    if section == 'exceptions':
        data = call(['exceptions'])
        source = [(a, 'пользовательское') for a in data.get('editable', [])]
        source += [(a, 'служебное — не удаляется') for a in data.get('management', [])]
        total = len(source)
        rows = [{'title': clean(a), 'fields': {'Исключение': label}} for a, label in source]
    elif section=='events':
        args=['events','--hours',str(request['hours']),'--limit','700']
        if address:args+=['--address',address]
        data=call(args);source=data.get('events',[]);total=int(data.get('total',len(source)))
        source_time=data.get('generated_at');complete=not data.get('truncated',False)
        for e in source:
            observation=e.get('observation') or {}
            rows.append({'title':clean(e.get('remote_ip','?'))+' • '+clean(e.get('service','?'),40),
                'fields':{'Время':clean(e.get('timestamp','?')),
                          'Что произошло':clean(observation.get('title') or e.get('reason','неизвестно')),
                          'Результат входа':clean(e.get('outcome','неизвестно')),
                          'Метод входа':clean(e.get('auth_method','неизвестно')),
                          'HTTP-статус':clean(e.get('http_status','неизвестно')),
                          'Внешние списки':clean(', '.join(str(m.get('id','?')) for m in e.get('reputation_matches',[]) if isinstance(m,dict))) or 'отметок нет'}})
    elif section=='blocks':
        data=call(['blocks']);source=data.get('entries',[]);total=len(source);complete=data.get('complete') is True
        for e in source:
            sources=e.get('sources') or []
            rows.append({'title':clean(e.get('target','?')),
                         'web_owners':[{'id':clean(r['rule_id'],64),'name':clean(r.get('rule_name') or r['rule_id'],80)}
                                       for r in sources if r.get('origin')=='managed-web-rule' and r.get('rule_id')],
                         'fields':{'Ограничено':clean(', '.join(e.get('scopes',[]))),
                                   'Исполнители':clean(', '.join(str(r.get('origin','?')) for r in sources)),
                                   'До':clean(', '.join(str(r.get('expires_at') or 'срок не подтверждён') for r in sources))}})
    elif section=='rules':
        data=call(['rules']);source=[r for r in data.get('rules',[]) if not r.get('retired') and not (data.get('ssh_owner')=='fail2ban' and r['id']=='ssh-usernames')];total=len(source)
        for e in source:
            owner='Fail2Ban' if e.get('executor')=='fail2ban' or (data.get('ssh_owner')=='fail2ban' and e['id']=='ssh-login-failure') else 'Guard'
            rows.append({'title':clean(e.get('name') or e['id']), 'fields':{'Исполнитель':owner,
                'Тип события':clean(e.get('template') or e['id']),
                'Режим правила':clean(e.get('mode','unknown')),'Общий режим':clean(data.get('global_mode','unknown')),
                'Событий':clean(e.get('events','?')),'Промежуток, минут':clean((e.get('window_seconds') or 0)//60),
                'Срок бана':('задаётся в веб-защите Fail2Ban' if e.get('scope')=='web' else clean((e.get('seconds') or 0)//3600)+' ч.')}})
    else:
        args=['offenders','--page',str(page),'--limit','7']
        if address:args+=['--ip',address]
        data=call(args);total=int(data.get('total',0));source_time=data.get('updated_at')
        for e in data.get('items',[]):
            rows.append({'title':clean(e['remote_ip']), 'fields':{'Службы':clean(', '.join(e.get('services',[]))),
                'Срабатываний':clean(e.get('decisions',0)),'Последнее':clean(e.get('last_seen','?')),
                'Правила':clean(', '.join(e.get('rules',[]))),
                'Внешние отметки':clean(', '.join(e.get('reputation_sources',[]))) or 'нет',
                'Важно':'Локальная история; текущий бан проверяется отдельно'}})
        return {'section':section,'page':data.get('page',page),'pages':data.get('pages',1),'total':total,
                'complete':source_time is not None,'generated_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'source_updated_at':source_time,'items':rows,'read_only':True}
    pages=max(1,(len(rows)+size-1)//size);page=min(page,pages)
    return {'section':section,'page':page,'pages':pages,'total':total,'complete':complete,
            'generated_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'source_updated_at':source_time,'items':rows[(page-1)*size:page*size],'read_only':True}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--section',required=True,choices=sorted(SECTIONS));parser.add_argument('--page',type=int,default=1)
    parser.add_argument('--hours',type=int,default=24);parser.add_argument('--address',default='')
    result=view(vars(parser.parse_args()))
    encoded=json.dumps(result,ensure_ascii=False)
    if len(encoded)>12000:raise ValueError('слишком большой отчёт Guard')
    print(encoded)

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired):
        raise SystemExit('Не удалось прочитать Guard. Проверьте обновление и диагностику на выбранной ноде.')
