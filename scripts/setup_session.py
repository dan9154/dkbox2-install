"""Private installer session; durable systemd execution and safe read-only views."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
SESSION=Path('/var/lib/dkbox2/setup')
UNIT='dkbox2-fresh-setup'
RECEIPT=Path('/var/lib/dkbox2/install/transaction.json')
STAGE_NAMES={
 'install_readiness.py':'Готовность Lampac и HTTPS',
 'bootstrap-fi.py':'Базовые пакеты, Xray, Lampac и сертификат',
 'bootstrap-acme-continuation.py':'Продолжение после HTTPS: Xray и списки',
 'bootstrap-policy-continuation.py':'Продолжение: проверка Xray и подписки',
 'configure-fresh-transports.py':'Подключения и транспорты',
 'install-management.py':'Меню управления',
 'ssh_routes_manager.py':'Прямой доступ по SSH к своим серверам',
 'configure-web-realip.py':'Определение исходного IP',
 'install-native-web-guard.py':'Защита веб-сервисов',
 'configure-fresh-lampac.py':'Личные доступы Lampac',
 'install-media-auth-guard.py':'Защита входа Lampac и TorrServer',
 'install-dns-local.py':'OxiDNS, DoH и DoT',
 'configure-lampac-posters.py':'Постеры Lampac',
 'manage-system-dns.py':'DNS операционной системы',
 'manage-xray-dns.py':'DNS Xray',
 'install-background-budget.py':'Ограничение фоновой нагрузки',
 'configure-fresh-subscriptions.py':'Подписка и DNS владельца',
 'configure-fresh-guard.py':'Политика Guard',
 'install-guard-dns-local.py':'Наблюдение Guard за DNS',
 'install-warp-native.py':'WARP без назначения трафика',
 'configure-fresh-mtproto.py':'Telegram-прокси',
 'configure-fresh-torrserver.py':'Отдельный TorrServer',
 'configure-fresh-website.py':'Отдельный обычный сайт',
 'install-cluster.py':'Подготовленный кластер управления',
 'subscription_dns_bootstrap.py':'Проверка реплик и резервирование DNS подписок',
 'cluster_election.py':'Подготовка автоматической смены координатора',
 'orbit_authority.py':'Независимый DNS подписок',
 'subscription_https.py':'Общий HTTPS подписок',
}
STATES={'pending':'Ожидает','running':'Выполняется','complete':'Выполнено','failed':'Ошибка',
 'installing':'Установка','awaiting_external_acceptance':'Нужны внешние проверки',
 'accepted':'Проверки подтверждены','expired':'Приёмка не завершена: VPN остановлен',
 'no_receipt':'Подготовка','launching':'Запуск службы','launch_failed':'Не удалось запустить','interrupted':'Процесс прерван'}


def private_write(path, data):
    path=Path(path)
    if path.is_symlink():raise ValueError('Небезопасный путь файла')
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    if path.parent.is_symlink():raise ValueError('Небезопасный каталог')
    path.parent.chmod(0o700)
    fd,tmp=tempfile.mkstemp(prefix='.setup-',dir=path.parent)
    try:
        os.chmod(tmp,0o600)
        with os.fdopen(fd,'w',encoding='utf-8') as f:f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def save_draft(values, folder=SESSION):
    # Credentials are deliberately not persisted while navigating forms.
    private_write(Path(folder)/'draft.json',json.dumps({k:v for k,v in values.items() if k!='cf_token'},ensure_ascii=False))


def load_draft(folder=SESSION):
    p=Path(folder)/'draft.json'
    if not p.exists():return {}
    if p.is_symlink() or p.stat().st_mode & 0o077:raise ValueError('Черновик должен быть приватным файлом')
    data=json.loads(p.read_text(encoding='utf-8'))
    if not isinstance(data,dict) or any(not isinstance(k,str) or not isinstance(v,str) for k,v in data.items()):raise ValueError('Повреждён черновик')
    data.pop('cf_token',None)
    return data


def detect():
    result={'platform':platform.system(),'machine':platform.machine(),'ipv4':[],'ipv6':[],
            'memory_mib':None,'management_ip':os.environ.get('SSH_CONNECTION','').split(' ')[0]}
    if platform.system()!='Linux':return result
    result['os']=platform.freedesktop_os_release().get('PRETTY_NAME','Linux')
    mem=Path('/proc/meminfo').read_text()
    result['memory_mib']=int(next(l.split()[1] for l in mem.splitlines() if l.startswith('MemTotal:')))//1024
    try:
        data=json.loads(subprocess.check_output(['ip','-j','addr','show','scope','global'],timeout=5))
        for row in data:
            for a in row.get('addr_info',[]):
                # iproute2 may include an empty object after real addresses.
                # Unknown families and incomplete records are not IPv6 addresses.
                if not isinstance(a,dict):continue
                family=a.get('family');local=a.get('local')
                if family not in ('inet','inet6') or not isinstance(local,str):continue
                try:address=ipaddress.ip_address(local)
                except ValueError:continue
                if address.version != (4 if family=='inet' else 6):continue
                key='ipv4' if family=='inet' else 'ipv6'
                if local not in result[key]:result[key].append(local)
    except (OSError,ValueError,subprocess.SubprocessError):result['network_error']='Не удалось прочитать интерфейсы'
    return result


def plan(node,args,check_host=False):
    with tempfile.TemporaryDirectory(prefix='dkbox-setup-plan-') as tmp:
        config=Path(tmp)/'node.json';private_write(config,json.dumps(node))
        command=[sys.executable,str(ROOT/'scripts/install-native.py'),'fresh','--config',str(config),*args]
        if check_host:command.append('--check-host')
        p=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',timeout=30)
        if p.returncode:
            # Do not echo arbitrary subprocess output/credentials into a terminal.
            detail=p.stderr.strip().splitlines()[-1] if p.stderr.strip() else 'План не прошёл проверку'
            raise ValueError(detail[:400])
        rows=[json.loads(line) for line in p.stdout.splitlines() if line.startswith('{')]
        commands=rows[0]['commands']
        return [{'script':Path(c[1]).name,'label':STAGE_NAMES.get(Path(c[1]).name,Path(c[1]).name)} for c in commands]


def dns_check(node, resolver=socket.getaddrinfo):
    result=[]
    for host in dict.fromkeys(node[k] for k in ('site','address','dns_host','torrserver_site','telegram_site','telegram_address') if node.get(k)):
        try:
            ips={r[4][0] for r in resolver(host,443,socket.AF_INET,socket.SOCK_STREAM)}
            ok=ips=={node['ipv4']}
            result.append({'host':host,'ok':ok,'message':'Указывает на эту VPS' if ok else 'IPv4 не совпадает с VPS; исправьте A-запись'})
        except OSError:result.append({'host':host,'ok':False,'message':'Имя не разрешается; создайте A-запись'})
    return result


def start(node,args,values,folder=SESSION):
    if platform.system()!='Linux' or os.geteuid()!=0 or ROOT!=Path('/opt/dkbox2'):
        raise ValueError('Установка выполняется только от root на новой Linux VPS из /opt/dkbox2')
    if RECEIPT.exists():raise ValueError('Установка уже зарегистрирована. Откройте её состояние; повтор запрещён.')
    folder=Path(folder)
    folder.mkdir(parents=True,exist_ok=True,mode=0o700)
    if folder.is_symlink():raise ValueError('Небезопасный каталог установки')
    import fcntl
    with (folder/'launch.lock').open('a') as lock:
        os.chmod(folder/'launch.lock',0o600);fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if (folder/'launched.json').exists():raise ValueError('Запуск уже зарегистрирован. Повтор установки заблокирован.')
        plan(node,args,True)
        if values.get('dns_prepare')!='cloudflare' and not all(r['ok'] for r in dns_check(node)):
            raise ValueError('Исправьте DNS-записи перед установкой')
        private_write(folder/'node.json',json.dumps(node))
        command=[sys.executable,str(ROOT/'scripts/install-native.py'),'fresh','--config',str(folder/'node.json'),*args,'--apply']
        token_path=folder/'cloudflare-token'
        if values.get('dns_prepare')=='cloudflare':
            token=values.get('cf_token','')
            if not token:raise ValueError('Повторно введите Cloudflare token')
            private_write(token_path,token);command+=['--cloudflare-token-file',str(token_path)]
        private_write(folder/'request.json',json.dumps({'command':command,'created':time.time()}))
        private_write(folder/'launched.json',json.dumps({'state':'launching','created':time.time()}))
        env=['--setenv=SSH_CONNECTION='+os.environ['SSH_CONNECTION']] if os.environ.get('SSH_CONNECTION') else []
        try:
            launched=subprocess.run(['systemd-run','--unit='+UNIT,'--service-type=exec',
                # Ubuntu needrestart can batch-restart this transient worker
                # mid-install. A second worker cannot resume its transaction.
                '--property=RefuseManualStop=yes','--property=UMask=0077','--property=StandardOutput=null','--property=StandardError=null',*env,
                sys.executable,str(ROOT/'scripts/setup_session.py'),'worker'],capture_output=True,timeout=20)
        except subprocess.TimeoutExpired:
            # The service might already have started. Keep its credentials and
            # launch marker; reconnecting observes it, never launches a duplicate.
            raise ValueError('Ответ systemd задержался. Запуск мог состояться; откройте состояние установки.') from None
        except OSError:
            token_path.unlink(missing_ok=True)
            private_write(folder/'launched.json',json.dumps({'state':'launch_failed','created':time.time()}))
            raise ValueError('Не удалось вызвать systemd. Состояние сохранено, автоматического повтора нет.') from None
        state='running' if launched.returncode==0 else 'launch_failed'
        private_write(folder/'launched.json',json.dumps({'state':state,'created':time.time()}))
        if launched.returncode:token_path.unlink(missing_ok=True);raise ValueError('systemd не подтвердил запуск. Состояние сохранено, автоматического повтора нет.')


def worker():
    request=json.loads((SESSION/'request.json').read_text())
    # Only a locally generated fixed installer command is permitted.
    cmd=request['command']
    if cmd[:4]!=[sys.executable,str(ROOT/'scripts/install-native.py'),'fresh','--config'] or cmd[4]!=str(SESSION/'node.json'):
        raise ValueError('Неверный запрос установки')
    logfile=SESSION/'installer.log'
    fd=os.open(logfile,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    try:
        with os.fdopen(fd,'wb') as log:
            p=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
        result={'exit_code':p.returncode,'finished':time.time()}
        if p.returncode==0:
            try:result['updater']=enrol_updater()
            except Exception:result['updater']='failed'
        private_write(SESSION/'result.json',json.dumps(result))
    finally:(SESSION/'cloudflare-token').unlink(missing_ok=True)


def enrol_updater():
    package=SESSION/'distribution'
    if not package.exists():return 'not_packaged'
    import re
    repository=(package/'repository').read_text().strip()
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repository):raise ValueError('Неверный источник обновлений')
    subprocess.run([sys.executable,str(ROOT/'scripts/install-runtime-updater.py')],check=True,capture_output=True,timeout=60)
    source=Path('/etc/dkbox2-update/source.json')
    if not source.exists():private_write(source,json.dumps({'repository':repository}))
    p=subprocess.run([sys.executable,str(ROOT/'scripts/runtime_update.py'),'enrol','--package',str(package),'--allow-local-baseline'],
        check=True,capture_output=True,timeout=120)
    private_write(SESSION/'updater-registration.json',p.stdout.decode())
    return 'registered'


def status():
    import install_safety
    value=install_safety.status()
    if value['state']=='no_receipt' and (SESSION/'launched.json').exists():
        value['state']=json.loads((SESSION/'launched.json').read_text())['state']
    if (SESSION/'result.json').exists():
        result=json.loads((SESSION/'result.json').read_text());value['exit_code']=result['exit_code']
        value['updater']=result.get('updater')
        if result['exit_code'] and value['state'] not in ('accepted','expired'):value['state']='failed'
    elif value['state'] in ('running','launching','installing') and platform.system()=='Linux':
        try:
            code=subprocess.run(['systemctl','is-active','--quiet',UNIT],capture_output=True,timeout=5).returncode
        except (subprocess.TimeoutExpired,OSError):
            code=None
        # A delayed manager or a transport error does not prove a stopped worker.
        launch=SESSION/'launched.json'
        if code not in (0,3,4):
            value['worker_status_unknown']=True
        elif code and launch.exists() and time.time()-launch.stat().st_mtime>15:
            if (SESSION/'result.json').exists():return status()
            value['state']='interrupted'
    from install_progress import read
    if value['state']=='installing':value['activity']=read(RECEIPT.parent/'progress.json')
    if any(s.get('script')=='install-warp-native.py' and s.get('state')=='complete'
           for s in value.get('stages',[])):
        try:
            event=json.loads((RECEIPT.parent.parent/'warp-install.json').read_bytes())
            if event.get('state')=='waiting_for_youtube':
                value['warp_waiting']=True
        except (OSError,ValueError,AttributeError):pass
    return value


def safe_events(value):
    """The public-facing journal contains structured events, never raw outputs."""
    rows=[]
    for s in value.get('stages',[]):
        stamp=time.strftime('%H:%M:%S',time.localtime(s['updated'])) if s.get('updated') else '--:--:--'
        rows.append(stamp+'  '+STATES.get(s['state'],s['state'])+' · '+STAGE_NAMES.get(s['script'],s['script']))
        if s.get('exit_code'):rows.append('Код ошибки: '+str(s['exit_code'])+' · подробности в приватном журнале этапа')
    return rows


def progress_data(value, now=None):
    """Only measured stage progress; never invent an ETA or export raw logs."""
    now=time.time() if now is None else now
    stages=value.get('stages',[]);state=value['state']
    complete=sum(s['state']=='complete' for s in stages)
    total=len(stages)
    def duration(seconds):
        seconds=max(0,int(seconds));hours,seconds=divmod(seconds,3600);minutes,seconds=divmod(seconds,60)
        return (str(hours)+' ч ' if hours else '')+str(minutes)+' мин '+str(seconds).zfill(2)+' с'
    end=value.get('finished',now)
    elapsed=duration(end-value['started']) if value.get('started') else 'подготовка'
    target=next((s for s in stages if s['state']=='failed'),None) if state in ('failed','expired') else None
    target=target or next((s for s in stages if s['state']=='running'),None)
    current=STAGE_NAMES.get(target['script'],'Установочный этап') if target else STATES.get(state,'Ожидание состояния')
    stage_time=duration(now-target['updated']) if target and target['state']=='running' and target.get('updated') and state not in ('failed','expired','interrupted') else ''
    following=next((STAGE_NAMES.get(s['script'],'Установочный этап') for s in stages if s['state']=='pending'),None)
    activity=[];fraction=0
    a=value.get('activity')
    if state=='installing' and a:
        from install_progress import LABELS
        activity.append(LABELS.get(a.get('kind'),'Подэтап'))
        if a.get('kind')=='stable-services':
            activity.append(f"Успешно подряд · {int(a.get('completed',0))} из 3 · интервал 5 с")
        if a.get('kind') in ('poster-retry','warp-retry','auto-retry','youtube-retry'):
            limit=6 if a['kind']=='poster-retry' else 2
            activity.append(f"Попытка {int(a.get('attempt',1))}/{limit} · предыдущие этапы сохранены")
        if a.get('total') and 0<=a.get('completed',0)<a['total']:fraction=a.get('completed',0)/a['total']
        if 'bytes' in a:activity.append(f"Получено {a['bytes']/1048576:.1f} МиБ · {a.get('rate',0)/1024:.0f} КиБ/с · попытка {int(a.get('attempt',1))}/3")
        if a.get('at') and now-a['at']>10:activity.append('Обновлено '+duration(now-a['at'])+' назад; ожидается ответ процесса')
    messages=[]
    if value.get('warp_waiting'):
        messages.append('При установке YouTube отклонил WARP. AUTO закрыт до успешной проверки. Статус в меню WARP.')
    if value.get('worker_status_unknown'):
        messages.append('Статус службы пока недоступен. Показан последний записанный этап. Не запускайте установку повторно.')
    if state=='awaiting_external_acceptance':
        left=max(0,int(min(value['deadline'],value['finished']+value.get('acceptance_seconds',900))-now))
        messages.append('До подтверждения: '+duration(left)+'. Проверьте VPN, HTTPS и новый вход SSH. Затем A — подтвердить. Без приёмки VPN остановится.')
    elif state=='accepted':messages.append('Проверки подтверждены. M — открыть управление DKBOX.')
    elif state in ('failed','expired','interrupted','launch_failed'):
        messages.append('Процесс остановлен; время больше не увеличивается. D — причина ошибки. Повтор чистой установки запрещён.')
    if value.get('updater')=='failed':messages.append('Обновлятор: регистрация не завершена; нужна проверка.')
    if value.get('updater')=='not_packaged':messages.append('Комплект без подписанного выпуска: обновлятор подключается отдельно.')
    title='Ошибка установки — процесс остановлен' if target and target['state']=='failed' else STATES.get(state,'Ожидание состояния')
    return {'state':state,'title':title,'done':complete,'total':total,
        'percent':100*(complete+fraction)/total if total else None,'activity':activity,'elapsed':elapsed,'current':current,'stage_time':stage_time,
        'following':following,'messages':messages,'events':safe_events(value)}


def diagnostics(value):
    """Classify the last private error; never display raw config/log payloads."""
    rows=[]
    rules=[('Fresh readiness failed: waiting-packages','Обновления Ubuntu не завершились вовремя. Проверьте состояние apt и dpkg.'),
           ('Fresh readiness failed: waiting-lampac','Lampac не отвечает на ноде. Проверьте службу lampac и порт 9118.'),
           ('Fresh readiness failed: waiting-https','Сайт не вернул HTTP 200. Проверьте HTTPS, сертификат и nginx.'),
           ('Fresh readiness failed','Не удалось подтвердить три стабильных ответа Lampac и HTTPS. Проверьте журнал служб.'),
           ('NXDOMAIN','DNS-имя не существует. Проверьте записи у провайдера.'),
           ('Local Lampac checks must not redirect','Lampac вернул перенаправление вместо постера. Проверьте доступность каталога изображений.'),
           ('Lampac did not return a complete','Постер Lampac загружен не полностью. Проверьте соединение с каталогом изображений.'),
           ('DNS does not point','DNS не указывает исключительно на эту новую VPS.'),
           ('Unexpected DNS','DNS-адрес отличается от ожидаемого адреса VPS.'),
           ('certbot','Не завершён этап сертификата. Проверьте DNS, доступность порта 80 и ограничения центра сертификации.'),
           ('Connection refused','Удалённый сервис отклонил соединение.'),
           ('timed out','Ожидание сети или сервиса закончилось по тайм-ауту.'),
           ('No space left','На VPS закончилось место.'),
           ('Permission denied','Недостаточно прав для выполнения этапа.'),
           ('Port unavailable','Порт занят другой службой.'),
           ('Could not resolve','Не удалось разрешить имя сервера.'),
           ('Cloudflare','Проверьте права Cloudflare token и соответствие доменов вашим зонам.')]
    logs=RECEIPT.parent/'logs'
    for index,s in enumerate(value.get('stages',[])):
        if s['state']!='failed':continue
        rows.append('Этап: '+STAGE_NAMES.get(s['script'],'Установка'))
        if s.get('exit_code') is not None:rows.append('Код завершения: '+str(s['exit_code']))
        if s['script'] not in STAGE_NAMES:continue
        path=logs/(str(index).zfill(2)+'-'+s['script']+'.log')
        if not path.is_file() or path.is_symlink():continue
        with path.open('rb') as f:f.seek(max(0,path.stat().st_size-8192));tail=f.read(8192).decode('utf-8','replace')
        matches=[message for needle,message in rules if needle.lower() in tail.lower()]
        if s['script']=='install-warp-native.py' and '"state": "incomplete"' in tail:
            matches.insert(0,'Не все выходы WARP прошли проверку. Автоматическая установка остановлена.')
            for code in (403,429):
                if f'"youtube_api_denied": {code}' in tail:
                    matches.insert(0,f'Туннель WARP отвечает, но YouTube API вернул HTTP {code}. Этот выход не прошёл проверку. Регистрация сохранена.')
                    break
        rows+=matches[:3]
    if value.get('state')=='expired':
        reason='Установка остановлена после ошибки этапа.' if any(s.get('state')=='failed' for s in value.get('stages',[])) else 'Приёмка закрыта по сроку или после перезагрузки.'
        rows.insert(0,reason+' Защита запрещает запуск новых VPN, адаптера подписок и выбранных TS/Telegram; это не подтверждает поломку этих сервисов.')
    if not rows:rows.append('Подробная причина пока не определена. Откройте журнал этапов.')
    rows+=['Настройки и резервные копии сохранены. Повторная чистая установка поверх частичного результата запрещена.',
           'Полные технические журналы доступны root в /var/lib/dkbox2/install/logs и /var/lib/dkbox2/setup/installer.log. Они могут содержать доступы и не выводятся в общий экран.']
    return '\n'.join(rows)


def accept(telegram=False,torrserver=False):
    command=[sys.executable,str(ROOT/'scripts/accept-native-install.py'),'accept','--external-tested']
    if telegram:command.append('--telegram-tested')
    if torrserver:command.append('--torrserver-tested')
    p=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',timeout=300)
    if p.returncode:
        line=p.stderr.strip().splitlines()[-1] if p.stderr.strip() else 'Приёмка не подтверждена'
        raise ValueError(line[:400])
    return json.loads(p.stdout)


if __name__=='__main__':
    if sys.argv[1:]==['worker']:worker()
    else:raise SystemExit('Недопустимый режим')


def current_dns():
    """Only resolver IPs, not arbitrary machine configuration or domain searches."""
    try:
        servers=[]
        for line in Path('/etc/resolv.conf').read_text().splitlines():
            parts=line.split()
            if len(parts)>=2 and parts[0]=='nameserver':servers.append(str(ipaddress.ip_address(parts[1])))
        text=', '.join(servers) or 'не задан'
        if any(ipaddress.ip_address(x).is_loopback for x in servers):
            r=subprocess.run(['resolvectl','dns'],capture_output=True,text=True,timeout=3)
            upstream=[]
            for line in r.stdout.splitlines():
                for token in line.partition(':')[2].split():
                    try:ip=str(ipaddress.ip_address(token))
                    except ValueError:continue
                    if ip not in upstream:upstream.append(ip)
            text+=' → '+(', '.join(upstream) or 'upstream не определён')
        return text
    except (OSError,ValueError,subprocess.SubprocessError):return 'не удалось прочитать'
