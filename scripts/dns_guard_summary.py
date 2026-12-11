"""Read-only DNS observations for the Guard terminal summary.

Guard does not own DNS enforcement. Show only IPs matching Guard lists, never query names or keys.
"""

import datetime
import json
import pathlib
import re


HEALTH = pathlib.Path('/var/lib/dkbox2-dns/health.json')
OBSERVATION = pathlib.Path('/var/lib/dkbox2-dns/guard-observer.json')
MAX_AGE_SECONDS = 180
MOSCOW = datetime.timezone(datetime.timedelta(hours=3))
METRIC = re.compile(r'^([a-z_]+)\{plugin_tag="([a-z0-9_-]+)"(?:,name="[a-z0-9_-]+")?\} ([0-9]+(?:\.[0-9]+)?)$')


def observation_lines(path, now):
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        checked = datetime.datetime.fromisoformat(data['checked_at'].replace('Z', '+00:00'))
        if checked.tzinfo is None or not 0 <= (now - checked).total_seconds() <= MAX_AGE_SECONDS:
            raise ValueError('Stale observation')
        counts = data['counts']
        lines = ['Guard DNS: наблюдение · за последние 24 часа с запуска учёта.']
        lines.append('DoH: запросов ' + str(counts['requests']) + ', неверный доступ ' +
                     str(counts['denied_key']) + ', лимит ' + str(counts['rate_limited']) +
                     ', прочие ошибки 4xx ' + str(counts['other_4xx']) +
                     ', ошибки сервера ' + str(counts['server_errors']))
        if data.get('list_status') == 'ready':
            lines.append('IP из списков Guard: угрозы ' + str(counts['threat_ip']) +
                         ', госсети ' + str(counts['government_ip']) +
                         ', свои запреты ' + str(counts['manual_deny_ip']) + ' · только учёт')
            if counts.get('list_unclassified'):
                lines.append('Не классифицировано при недоступности списков: ' + str(counts['list_unclassified']))
        else:
            lines.append('Списки Guard недоступны; совпадения IP неизвестны.')
        if data.get('sync_status') == 'error':
            lines.append('Обновление IP-списков DoT не прошло; данные DoT могут быть устаревшими.')
        if data.get('dot', {}).get('status') == 'ready':
            dot = data['dot']
            lines.append('DoT по IP-спискам за 24 часа: угрозы ' + str(dot['counts'].get('threat', 0)) +
                         ', госсети ' + str(dot['counts'].get('government', 0)) +
                         ', свои запреты ' + str(dot['counts'].get('manual', 0)) + ' · только учёт')
        else:
            lines.append('DoT: совпадения IP по спискам пока недоступны.')
        for label, sources, unit in (('DoH', data.get('doh_sources', []), 'обращений'),
                                     ('DoT', data.get('dot', {}).get('sources', []), 'запросов')):
            if sources:
                lines.append(label + ' · IP из списков (топ 5):')
                for row in sources[:5]:
                    lines.append('  ' + row['ip'] + ' · ' + str(row.get('requests', row.get('queries', 0))) +
                                 ' ' + unit + ' · ' + ', '.join(row['lists']))
        return lines
    except (OSError, ValueError, KeyError, TypeError):
        return ['Guard DNS: свежих данных наблюдения нет.']


def summary(path=HEALTH, now=None, observation=OBSERVATION):
    lines = ['🌐 DNS · отдельный монитор']
    current = now or datetime.datetime.now(datetime.timezone.utc)
    observed = observation_lines(observation, current)
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        checked = datetime.datetime.fromisoformat(data['checked_at'].replace('Z', '+00:00'))
        if checked.tzinfo is None:
            raise ValueError('DNS check has no timezone')
    except (OSError, ValueError, KeyError, TypeError):
        return '\n'.join(lines + ['Данные проверки недоступны.'] + observed)
    age = (current - checked).total_seconds()
    stamp = checked.astimezone(MOSCOW).strftime('%d.%m %H:%M МСК')
    if not 0 <= age <= MAX_AGE_SECONDS:
        return '\n'.join(lines + ['Проверка устарела · ' + stamp,
            'Текущее состояние DNS неизвестно.'] + observed)
    if data.get('ok') is not True:
        return '\n'.join(lines + ['Ошибка проверки · ' + stamp,
            'DoH/DoT не подтверждены. Причина: ' + str(data.get('error_type') or 'неизвестна')] + observed)
    lines.append('Проверено ' + stamp + ' · локально: DoH ' +
                 ('работает' if data.get('local_doh') else 'ошибка') + ', DoT ' +
                 ('работает' if data.get('dot_tls') else 'ошибка'))
    metrics = {}
    for raw in data.get('counters', []):
        match = METRIC.fullmatch(raw)
        if match:
            name, tag, value = match.groups()
            metrics[name, tag] = float(value)
    if metrics:
        errors = sum(value for (name, _), value in metrics.items() if name == 'forward_error_total')
        timeouts = sum(value for (name, _), value in metrics.items() if name == 'forward_timeout_total')
        per_ip = metrics.get(('ratelimit_rejected_total', 'dot_rate'))
        global_limit = metrics.get(('ratelimit_rejected_total', 'dot_global'))
        lines.append('Счётчики с запуска DNS: ошибки источников ' + str(int(errors)) +
                     ', тайм-ауты ' + str(int(timeouts)))
        if per_ip is not None and global_limit is not None:
            lines.append('DoT отклонено лимитом: по IP ' + str(int(per_ip)) +
                         ', общий предел ' + str(int(global_limit)))
        ads = metrics.get(('query_total', 'observe_ads'))
        ru = metrics.get(('query_total', 'observe_ru'))
        if ads is not None and ru is not None:
            lines.append('DNS-списки с запуска OxiDNS: реклама ' + str(int(ads)) +
                         ', RU-домены ' + str(int(ru)) + '.')
        else:
            lines.append('Счётчики совпадений DNS-списков ещё не подключены.')
    else:
        lines.append('Счётчики DNS недоступны.')
    lines.extend(observed)
    lines.append('Существующая веб/IP-защита Guard может затронуть DoH; отдельный учёт не создаёт банов.')
    lines.append('Это локальная проверка, не доступность DNS с телефона.')
    return '\n'.join(lines)
