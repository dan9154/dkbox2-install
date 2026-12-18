"""Complete interactive flow over native installation, not a second installer."""
import json
import os
from pathlib import Path
import sys
import time
import setup_model as model
import setup_session as session
from setup_terminal import run, wrap, Cancel


def materialize(values,fields):
    # Update suggested hosts when the node/zone changes, but retain manual edits.
    for f in fields:
        auto='_auto_'+f.key
        if f.key in ('site','address','dns_host','torrserver_site','telegram_site','telegram_address','vpn_zone'):
            if f.key not in values or values.get(f.key)==values.get(auto):values[f.key]=f.default
            values[auto]=f.default
        elif f.key not in values:values[f.key]=f.default


def form(ui,values,apply=False):
    page=0;selected=0
    while True:
        pages=model.steps(values);page=min(page,len(pages)-1)
        title,fields=pages[page];materialize(values,fields)
        items=[]
        for f in fields:
            value=values[f.key]
            label='введён' if f.secret and value else dict(f.choices).get(value,value) or 'не задано'
            if f.key=='country_code' and value=='AUTO':label='Автоматически'+(' · '+values['_detected_country'] if values.get('_country_ip')==values.get('ipv4') and values.get('_detected_country') else '')
            if f.multiple:label=', '.join(dict(f.choices)[k] for k in value.split() if k in dict(f.choices)) or 'только метаданные'
            items.append((f.key,f.label+': '+label))
        items += [('next','Далее →' if page<len(pages)-1 else 'Проверить и показать план →'),('back','← Назад'),('exit','Сохранить выбор и выйти' if apply else 'Выйти')]
        selected=min(selected,len(items)-1)
        if title=='DNS и защита':items.insert(len(fields),('dns_info','ℹ Основной DNS, резервы и текущие настройки'))
        choice=ui.select(str(page+1)+'/'+str(len(pages))+' · '+title,items,selected)
        if choice=='dns_info':ui.message('Как будет работать DNS',model.dns_summary(values));continue
        if choice in (None,'back'):
            if page:page-=1;selected=0;continue
            choice='exit'
        if choice=='exit':
            if ui.select('Выход из мастера',[('continue','Продолжить настройку'),('exit','Выйти без установки')])=='exit':
                if apply:session.save_draft(values)
                raise Cancel
            continue
        if choice=='next':
            try:
                for f in fields:values[f.key]=model.validate_field(f,values[f.key])
            except ValueError as e:ui.message('Проверьте поле',model.explain(e));continue
            if title=='Нода' and values.get('country_code')=='AUTO' and values.get('_country_ip')!=values['ipv4']:
                ui.draw('Страна ноды',['Определяю страну по публичному IP; ожидание не более 4 секунд…'])
                from node_identity import lookup,flag
                values['_detected_country']=lookup(values['ipv4']);values['_country_ip']=values['ipv4']
                ui.message('Страна ноды',flag(values['_detected_country'])+' '+(values['_detected_country'] or 'Не удалось определить. Можно исправить поле «Страна и флаг».'))
            if apply:session.save_draft(values)
            if page<len(pages)-1:page+=1;selected=0;continue
            try:node,args=model.configuration(values)
            except ValueError as e:ui.message('Проверьте настройки',model.explain(e));continue
            result=review(ui,values,node,args,apply)
            if result:return node,args
            selected=0;continue
        selected=next(i for i,item in enumerate(items) if item[0]==choice)
        f=next(f for f in fields if f.key==choice)
        edited=ui.edit(f,values[f.key])
        if edited is not None:
            try:values[f.key]=model.validate_field(f,edited)
            except ValueError as e:ui.message('Значение не сохранено',model.explain(e));continue
            if apply:session.save_draft(values)


def review(ui,values,node,args,apply):
    ui.draw('Проверка плана',['Проверяю параметры существующим установщиком…'])
    try:stages=session.plan(node,args)
    except (ValueError,OSError) as e:ui.message('План не прошёл проверку',model.explain(e));return False
    text='\n'.join(k+': '+v for k,v in model.summary(node,args))
    text+='\n\n'+model.dns_summary(values)
    text+='\n\nЭтапы:\n'+'\n'.join(str(i+1)+'. '+s['label'] for i,s in enumerate(stages))
    text+='\n\nСуществующие ноды и подписки не меняются. '+('Включены проверка реплик, переключение DNS и возврат.' if '--subscription-failover-plan' in args else 'Будет применён подготовленный локальный план кластера. Общее DNS-переключение — отдельный этап.' if '--cluster-plan' in args else 'Новая нода ещё не присоединена к управлению.')
    ui.message('План установки',text)
    while True:
        actions=[('back','← Изменить настройки'),('dns','Проверить DNS-записи'),('plan','Посмотреть план ещё раз')]
        if apply:actions.append(('start','Установить на этой новой VPS'))
        else:actions.append(('finish','Завершить предпросмотр без установки'))
        action=ui.select('План проверен · '+node['node'],actions)
        if action in (None,'back'):return False
        if action=='plan':ui.message('План установки',text)
        if action=='dns':
            ui.draw('Проверка DNS',['Запрашиваю A-записи…'])
            if values.get('dns_prepare')=='cloudflare':
                try:
                    from cloudflare_dns import Client,plan
                    result=plan(Client(values['cf_token']),node)
                    ui.message('Предпросмотр Cloudflare','\n'.join(r['name']+' → '+r['ip']+' · '+('создать' if r['action']=='create' else 'оставить') for r in result))
                except Exception:ui.message('Cloudflare','Не удалось проверить записи. Проверьте права токена и свои зоны. Токен не выводится.')
            else:ui.message('DNS-записи','\n'.join(r['host']+' — '+r['message'] for r in session.dns_check(node)))
        if action=='finish':return True
        if action=='start':
            choice=ui.select('Подтверждение установки',[
                ('no','← Вернуться, ничего не менять'),('yes','Да, установить на '+node['ipv4'])],help='Создание служб и сертификатов на новой VPS.')
            if choice!='yes':continue
            ui.draw('Проверка VPS',['Проверка ресурсов, портов и защиты существующей установки…'])
            try:session.start(node,args,values)
            except Exception as e:ui.message('Установка не запущена',model.explain(e));continue
            if status_view(ui)=='menu':values['_open_management']='yes'
            return True


def status_view(ui):
    detail=False;offset=0
    while True:
        try:value=session.status()
        except Exception as e:ui.message('Не удалось прочитать состояние',model.explain(e));return
        state=value['state'];stages=value.get('stages',[])
        view=session.progress_data(value)
        rows=view['events']
        ui.installation(view,detail,offset)
        key=ui.key(timeout=750) if ui.screen else ui.key()
        if key.lower() in ('k','л'):
            from owner_access import show
            try:show(ui)
            except (OSError,ValueError,KeyError,TypeError):
                ui.message('Доступы не прочитаны','Не удалось сверить сохранённые доступы. Проверьте диагностику; чужие или случайные коды не подставляются.')
        if key.lower() in ('p','з'):
            ui.message('Как проверить установку',
                '1. K — доступы владельца. Выберите сервис: там адрес, пароль или личная ссылка.\n\n'
                '2. VPN: добавьте подписку в клиент телефона, включите профиль, откройте сайты и проверьте внешний IP. Сам пинг недостаточен.\n\n'
                '3. Lampac: войдите по своей ссылке, откройте каталог, несколько постеров и онлайн-модуль.\n\n'
                '4. Встроенный и отдельный TorrServer проверяются отдельно: вход, воспроизведение разрешённого материала, перемотка.\n\n'
                '5. Telegram: подключитесь по ссылке, проверьте сообщения и небольшой файл.\n\n'
                '6. Откройте второй SSH-сеанс прежним ключом. Затем A — отметьте выполненные проверки.\n\n'
                'Если сервис остановлен или есть ошибка, не подтверждайте приёмку. Доступы сохраняются; диагностика — D.')
        if key.lower() in ('m','ь') and state=='accepted':return 'menu'
        if key.lower() in ('q','й','esc','cancel','0'):
            ui.message('Выход из наблюдения','Установка не отменена. Её выполняет отдельная служба. Вернуться: dkbox2-setup или python3 /opt/dkbox2/scripts/setup-native.py --status. Срок внешней приёмки продолжает действовать.')
            return
        if key.lower() in ('l','д'):detail=not detail;offset=0
        if key.lower() in ('d','в'):ui.message('Диагностика установки',session.diagnostics(value))
        if key=='down':offset=min(max(0,len(rows)-1),offset+1)
        if key=='up':offset=max(0,offset-1)
        if key=='pgdn':offset=min(max(0,len(rows)-1),offset+max(1,ui.size[0]-8))
        if key=='pgup':offset=max(0,offset-max(1,ui.size[0]-8))
        if key.lower() in ('a','ф'):
            if state!='awaiting_external_acceptance':ui.message('Приёмка недоступна','Сначала должны успешно завершиться все этапы.');continue
            required=['VPN: сайты открываются, внешний IP соответствует новой ноде',
                      'HTTPS и Lampac: вход, каталог и постеры работают', 'Прежний ключ работает в новом SSH-сеансе']
            if any(s['script']=='configure-fresh-lampac.py' for s in stages):
                try:
                    from owner_access import cards
                    if any(name=='Встроенный TorrServer Lampac' for name,_ in cards()[1]):
                        required.append('Встроенный TorrServer: воспроизведение и перемотка работают')
                except (OSError,ValueError,KeyError):
                    ui.message('Доступы не прочитаны','Нельзя подтвердить проверки без сверки выбранных сервисов.');continue
            if any(s['script']=='configure-fresh-mtproto.py' for s in stages):required.append('Telegram: сообщения и файл загружаются через новый прокси')
            if any(s['script']=='configure-fresh-torrserver.py' for s in stages):required.append('Отдельный TorrServer: вход, воспроизведение и перемотка работают')
            confirmed=True
            for label in required:
                if ui.select('Подтверждение проверки', [('no','← Ещё не проверено / есть ошибка'),('yes','✓ '+label)])!='yes':
                    confirmed=False;break
            if confirmed:
                try:
                    ui.draw('Приёмка',['Проверяю конфигурации, службы и новую SSH-сессию…'])
                    session.accept(any(s['script']=='configure-fresh-mtproto.py' for s in stages),any(s['script']=='configure-fresh-torrserver.py' for s in stages))
                    ui.message('Установка принята','Локальные проверки пройдены, внешние подтверждены вами. Управление сервисами и пользователями: dkbox2. Присоединение дополнительной ноды — отдельный следующий шаг.')
                except Exception as e:ui.message('Приёмка не подтверждена',model.explain(e))


def main(apply=False,plain=False,status=False):
    def flow(ui):
        if (apply or status) and (os.name!='posix' or os.geteuid()!=0 or session.ROOT!=Path('/opt/dkbox2')):
            ui.message('Нужна новая VPS','Применение доступно от root из /opt/dkbox2 на Linux. Без --apply можно посмотреть мастер локально.');return
        if status or (apply and (session.RECEIPT.exists() or (session.SESSION/'launched.json').exists())):
            return status_view(ui)
        facts=session.detect()
        info=['Проверяемая VPS: '+facts.get('os',facts['platform'])+' / '+facts['machine'],
            'RAM: '+str(facts['memory_mib'] or 'не определено')+' МиБ',
            'IPv4: '+(', '.join(facts['ipv4']) or 'не определён'),
            'IPv6: '+(', '.join(facts['ipv6']) or 'не обнаружен'),
            'Наличие IPv6 ещё не подтверждает доступность внешнего маршрута.',
            'Для этой версии нужны свои домены. Сертификат на IP и автоматическое присоединение к кластеру пока не завершены.',
            'Режим: '+('установка после предпросмотра и подтверждения' if apply else 'предпросмотр, без изменений VPS')]
        ui.message('Перед началом','\n'.join(info))
        values={'_ipv4':facts['ipv4'][0] if len(facts['ipv4'])==1 else '', '_management_ip':facts['management_ip'], '_system_dns':session.current_dns()}
        if apply:
            draft=session.load_draft()
            if draft and ui.select('Сохранённый выбор',[('resume','Продолжить заполнение'),('new','Начать настройки заново')])=='resume':values.update(draft)
        try:
            form(ui,values,apply)
            if values.pop('_open_management',None)=='yes':return 'menu'
        except Cancel:return
    result=run(flow,plain)
    if result=='menu':
        import subprocess
        subprocess.run(['/usr/local/bin/dkbox2'],check=True)
    return result
