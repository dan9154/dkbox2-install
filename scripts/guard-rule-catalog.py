#!/usr/bin/env python3
"""Read the installed Guard's supported templates; never edit its policy."""
import importlib.util
import json
from pathlib import Path

TITLES={
 'web-probe':'Попытки сканирования сайта','exchange-probe':'Поиск уязвимостей Exchange',
 'ssh-login-failure':'Ошибки входа SSH','ssh-threat-slow':'Медленные SSH-атаки из списков угроз',
 'ssh-usernames':'Перебор имён SSH','ssh-usernames-fast-threat':'Быстрый перебор SSH из списков угроз',
 'ssh-usernames-fast':'Быстрый перебор SSH','exploit-attempt':'Попытки эксплуатации веб-уязвимостей',
 'web-threat':'Веб-запросы из списков угроз','web-list-access':'Доступ к сайту из отслеживаемых списков',
 'ssh-threat-day':'SSH-угрозы за сутки','ssh-failures-day':'Ошибки SSH за сутки',
 'ssh-usernames-day':'Перебор SSH за сутки','ssh-usernames-threat':'Перебор SSH из списков угроз',
 'web-slow-day':'Медленное сканирование сайта за сутки','web-threat-day':'Веб-угрозы за сутки',
}


def catalog(engine):
    return {'templates':[{'id':r['id'],'label':TITLES.get(r['id'],r['id']),
                         'events':r['events'],'window':r['window_seconds'],
                         'scope':'ssh' if r['id'].startswith('ssh-') else 'web'} for r in engine.STRICT_TRIAL_RULES['rules']],
            'created_mode':'off','source':'installed Guard engine'}


if __name__=='__main__':
    spec=importlib.util.spec_from_file_location('installed_guard_rule_catalog',Path('/usr/local/lib/dkbox-guard/dkbox-guard.py'))
    engine=importlib.util.module_from_spec(spec);spec.loader.exec_module(engine)
    print(json.dumps(catalog(engine),ensure_ascii=False))
