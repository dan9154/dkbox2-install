"""Optional service installation wizard, local and through the primary node."""
import json
from service_install import SERVICES
FIELDS={'dns':[('dns_host','Имя DoH/DoT')],'torrserver':[('torrserver_site','Имя сайта TorrServer')],'mtproto':[('telegram_site','Имя сайта маскировки Telegram'),('telegram_address','Имя подключения Telegram')]}
STATES={'queued':'⏳ В очереди','running':'🔧 Установка','ready':'🟢 Проверено','failed':'🔴 Требуется исправление','launch_failed':'🔴 Не удалось запустить','awaiting_acceptance':'🟠 Ожидается ваша проверка'}
STATES.update(interrupted='🔴 Установка прервана',rolled_back='↩️ Публикация отменена')
def view(ui,node=None):
 while True:
  data=ui.read_payload('service-install-list',node=node)
  if data is None:return
  ui.title('📦 Установка дополнительных сервисов')
  ui.print('Выбрана нода: '+str(node or 'текущая')+'. Установленные сервисы не переустанавливаются.')
  rows=[{'id':r['id'],'label':r['label']+(' · уже установлен' if r['installed'] else ' · установить')} for r in data['services']]
  rows.append({'id':'history','label':'📋 Ход установки и результаты'})
  choice=ui.select_items('Сервис',rows)
  if choice is None:return
  if choice=='history':
   if not data['operations']:ui.print('Установок через этот мастер ещё не было.');ui.prompt('Enter — назад: ');continue
   ident=ui.select_items('Последние установки',[{'id':r['id'],'label':SERVICES[r['service']]+' · '+STATES.get(r['state'],r['state'])} for r in data['operations']])
   if not ident:continue
   row=next(r for r in data['operations'] if r['id']==ident)
   ui.print(STATES.get(row['state'],row['state']))
   if row.get('stage'):ui.print('Последний этап: '+row['stage'])
   if row.get('error'):ui.print(row['error'])
   if row.get('external_acceptance') and row['state']=='awaiting_acceptance':
    ui.print(row['external_acceptance']);ui.menu('1. VPN и Telegram проверены — подтвердить публикацию\n0. Назад')
    if ui.prompt()=='1':ui.rpc('service-install-accept',{'operation':ident},node=node,mutation=True)
   else:ui.prompt('Enter — назад: ')
   continue
  row=next(r for r in data['services'] if r['id']==choice)
  if row['installed']:
   ui.print('Сервис уже установлен. Открываю его управление.')
   actions={'warp':ui.warp_menu,'dns':ui.dns_home_menu,'lampac':ui.lampac_menu,'embedded-ts':ui.lampac_menu,'torrserver':ui.standalone_ts_menu,'mtproto':ui.mtproto_menu,'guard':ui.guard_menu}
   actions[choice](node);continue
  opts={}
  for key,label in FIELDS.get(choice,[]):
   value=ui.prompt(label+' (без https://; 0 — отмена): ').strip().lower()
   if value=='0':break
   opts[key]=value
  else:
   if choice=='lampac':
    access=ui.select_items('Доступ к Lampac',[{'id':'closed','label':'🔒 Закрытый — личные коды'},{'id':'open','label':'🌐 Открытая маскировка — без медиамодулей'}])
    if access is None:continue
    opts['access']=access
   plan=ui.read_payload('service-install-plan',{'service':choice,'options':opts},node=node)
   if not plan:continue
   ui.title('Установка: '+plan['label']);ui.print(plan['warning'])
   for stage in plan['stages']:ui.print('• '+stage)
   ui.menu('1. Продолжить установку\n0. Назад без изменений')
   if ui.prompt()!='1':continue
   result=ui.rpc('service-install-start',{'service':choice,'options':opts,'expected':plan['expected']},node=node,mutation=True,display=False)
   if result and result.get('ok'):ui.print('⏳ Задание принято. Ход и результат — «Ход установки и результаты».')
   elif result:ui.print('⚠ Запуск не подтверждён. Проверьте историю операций.')
   ui.prompt('Enter — назад: ')
