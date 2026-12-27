"""Bounded installer telemetry. Labels are fixed; no commands, URLs or secrets."""
import json
import os
from pathlib import Path
import tempfile
import time
LABELS={'waiting-packages':'Ждём завершения обновлений Ubuntu',
 'waiting-lampac':'Ждём ответа Lampac', 'waiting-https':'Ждём ответа сайта по HTTPS',
 'waiting-services':'Ждём запуска служб', 'stable-services':'Проверяем Lampac и HTTPS',
 'packages-index':'Обновление индекса пакетов', 'packages':'Установка системных пакетов',
 'poster-retry':'Повтор загрузки постера Lampac', 'warp-retry':'Повтор проверки WARP без новой регистрации',
 'youtube-retry':'YouTube API вернул 403 · через минуту повторим проверку WARP',
 'auto-retry':'Повтор проверки выхода WARP AUTO',
 'lampac':'Lampac и .NET', 'cover':'Настройка Lampac', 'tls':'Получение HTTPS-сертификата',
 'xray':'Подготовка Xray', 'geodata':'Загрузка и проверка списков', 'policy':'Маршрутизация и подписка',
 'health':'Проверка служб', 'download':'Загрузка компонента', 'download-retry':'Повтор загрузки',
 'download-done':'Загрузка завершена', 'download-failed':'Загрузка не завершена'}

def fresh_retry(kind,attempt,delay):
    """Wait inside a live stage only. Never replay a command or extend its deadline."""
    import install_safety
    script={'poster-retry':'configure-lampac-posters.py','warp-retry':'install-warp-native.py',
            'youtube-retry':'install-warp-native.py','auto-retry':'install-warp-native.py'}[kind]
    def allowed(wait):
        state=install_safety.active()
        return bool(state and state['deadline']>time.time()+wait+30 and
                    any(s['script']==script and s['state']=='running' for s in state['stages']))
    if not allowed(delay):return False
    emit(kind,attempt=attempt)
    print('fresh-retry',kind,attempt,flush=True)
    time.sleep(delay)
    return allowed(0)

def emit(kind, **values):
    name=os.environ.get('DKBOX_INSTALL_PROGRESS')
    if not name or kind not in LABELS:return
    path=Path(name)
    record={'kind':kind,'at':time.time()}
    for key in ('bytes','rate','attempt','completed','total'):
        value=values.get(key)
        if type(value) in (float,int) and 0<=value<10**13:record[key]=value
    # Keep bootstrap stage completion while a nested downloader reports bytes.
    try:
        old=json.loads(path.read_text())
        for k in ('completed','total'):
            if k not in record and k in old:record[k]=old[k]
    except (OSError,ValueError):pass
    fd,tmp=tempfile.mkstemp(prefix='.progress-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:json.dump(record,f)
        os.chmod(tmp,0o600);os.replace(tmp,path)
    finally:Path(tmp).unlink(missing_ok=True)

def read(path):
    try:
        if path.is_symlink() or path.stat().st_size>2048:return None
        value=json.loads(path.read_text())
        if value.get('kind') not in LABELS:return None
        result={'kind':value['kind']}
        for k in ('at','bytes','rate','attempt','completed','total'):
            n=value.get(k)
            if type(n) in (int,float) and 0<=n<10**13:result[k]=n
        return result
    except (OSError,ValueError,TypeError):return None
