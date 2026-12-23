#!/usr/bin/env python3
"""Native DKBOX operator console, without 3x-ui."""
import json,pathlib,subprocess,os
from management_ui import prompt, rpc, title, run_visible, menu_section, main as native_main, menu
import operator_console as console
print=console.output
ROOT=pathlib.Path('/opt/dkbox2')
DNS='/opt/dkbox2/scripts/dns-allow.py'
def call(*args):
 p=run_visible(['python3',DNS,*args],text=True)
 if p.returncode:print('Операция завершилась ошибкой; состояние восстановления смотрите в журнале.')
def status():
 service=subprocess.run(['systemctl','is-active','dkbox2-dns'],capture_output=True,text=True).stdout.strip()
 timer=subprocess.run(['systemctl','is-active','dkbox2-dns-rules.timer'],capture_output=True,text=True).stdout.strip()
 p=pathlib.Path('/var/lib/dkbox2-dns/health.json')
 try:
  h=json.loads(p.read_text());print('DNS:',service,'| Списки:',timer,'| Последняя проверка:',h.get('checked_at'),'|',('OK' if h.get('ok') else 'ОШИБКА'))
 except (OSError,ValueError):print('Состояние DNS неизвестно; проверь журнал службы.')
def sources():
 rpc('dns-settings')
@menu_section
def dns_menu():
 while True:
  title('🌐 DNS · состояние и проверки',section='dns_menu')
  menu('1. Состояние и время последнего измерения\n2. Проверить домен сейчас\n3. Список исключений\n4. Добавить исключение\n5. Удалить исключение\n6. Источники и правила\n7. Обновить списки сейчас\n8. Проверить DoH и DoT сейчас\n0. Назад · M. Главное меню')
  choice=prompt()
  if choice=='0':return
  if choice=='1':status()
  elif choice=='2':rpc('dns-test',{'domain':prompt('Домен: ')})
  elif choice=='3':rpc('dns-list')
  elif choice=='4':rpc('dns-add',{'domain':prompt('Домен: ')},mutation=True)
  elif choice=='5':rpc('dns-remove',{'domain':prompt('Домен: ')},mutation=True)
  elif choice=='6':sources()
  elif choice=='7':rpc('dns-rules-update',mutation=True)
  elif choice=='8':rpc('dns-health-now')
  else:print('Неизвестный пункт')
def xray_menu():
 cfg=pathlib.Path('/etc/dkbox-xray/server.json')
 data=json.loads(cfg.read_text())
 for item in data.get('inbounds',[]):
  stream=item.get('streamSettings',{})
  print(item.get('tag'),item.get('port'),item.get('protocol'),stream.get('network','tcp'),stream.get('security','none'))
 menu('1. Проверить конфигурацию  2. Журнал Xray  0. Назад')
 choice=prompt()
 if choice=='1':
  p=subprocess.run(['/usr/local/lib/dkbox-xray/xray','run','-test','-c',str(cfg)],env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current'),capture_output=True,text=True)
  print('Конфигурация прошла проверку' if p.returncode==0 else p.stderr)
 elif choice=='2':subprocess.run(['journalctl','-u','dkbox-xray','-n','60','--no-pager'])

if __name__=='__main__':
 import sys
 if sys.argv[1:] in (['console-routes'],['console-cascades'],['console-priority']) and os.getenv('SSH_ORIGINAL_COMMAND')=='console':
  from management_ui import console_section
  console_section(sys.argv[1])
 else:native_main(dns_menu,xray_menu)
