"""Primary coordinator for adopting an existing two-node cascade in place."""
import json,time,uuid,ipaddress
import chain_management as chains
import warp_profiles
import warp_chain_model

def plan(entry,profile,exit):
 warp_profiles.identifier(profile)
 if entry==exit or not {entry,exit}<=set(chains.inventory()['nodes']):raise ValueError('Выберите разные зарегистрированные ноды')
 info=chains.entry_call(entry,{'action':'existing-plan','profile':profile})
 remote=chains.relay_call(exit,{'action':'inventory'})
 known={str(ipaddress.ip_address(a)) for a in [remote['ipv4'],*remote['ipv6']]}
 if not set(info['addresses'])<=known:raise ValueError('Выбранная выходная нода не соответствует адресам этого каскада')
 chains.relay_call(exit,{'action':'clone-plan','uuid':info['relay_uuid']})
 return {**info,'entry':entry,'exit':exit,'scope':'UUID клиентов, подписки и назначения сохраняются. Создаётся отдельный межсерверный доступ только этого каскада. Xray обеих нод будет перезапущен; требуется проверка и подтверждение.'}

def resolve(entry,profile):
 info=chains.entry_call(entry,{'action':'existing-plan','profile':profile})
 matches=[]
 for node in chains.inventory()['nodes']:
  if node==entry:continue
  remote=chains.relay_call(node,{'action':'inventory'})
  known={str(ipaddress.ip_address(a)) for a in [remote['ipv4'],*remote['ipv6']]}
  if set(info['addresses']) and set(info['addresses'])<=known:matches.append(node)
 if len(matches)!=1:raise ValueError('Не удалось однозначно определить выход по действующей конфигурации. Изменения запрещены.')
 return plan(entry,profile,matches[0])

def adopt(entry,profile,exit,expected,choices=None,reserve=False):
 with chains.relays.locked():
  if chains.pending() or chains.relays.pending():raise ValueError('Сначала завершите предыдущую операцию')
  p=plan(entry,profile,exit)
  if p['expected']!=expected:raise ValueError('Повторите предпросмотр каскада')
  selected=warp_chain_model.choices(choices,[entry,exit]) if choices is not None else {n:{'traffic':'off','family':'node'} for n in (entry,exit)}
  if type(reserve) is not bool:raise ValueError('Некорректный резерв')
  if reserve and (selected[entry]['traffic']!='youtube' or selected[exit]['traffic'] not in ('youtube','all')):raise ValueError('Резерв: YouTube на входе и WARP YouTube/весь трафик на выходе; выделенный каскад')
  existing=[chains.read(x.parent.name) for x in chains.BASE.glob('*/state.json')]
  if any(s.get('intent')=='adopt' and s['nodes'][0]==entry and s.get('profile')==profile and s['state']!='rolled_back' for s in existing):raise ValueError('Каскад уже подключён к управлению ступенями')
  token=uuid.uuid4().hex;lease=uuid.uuid4().hex;nodes=[entry,exit]
  chains.BASE.mkdir(parents=True,exist_ok=True,mode=0o700);chains.folder(token).mkdir(mode=0o700)
  state={'operation':token,'intent':'adopt','name':profile,'profile':profile,'nodes':nodes,'leases':[lease],
         'spec':{'warp':selected},'state':'preparing','deadline':time.time()+480}
  chains.save(token,state)
  try:
   chains.relay_call(exit,{'action':'clone','operation':lease,'entry':entry,'uuid':p['relay_uuid']})
   reply=chains.relay_call(exit,{'action':'offer','operation':lease});offer=reply['offer']
   if offer['exit']!=exit or offer['operation']!=lease or offer['previous_uuid']!=p['relay_uuid']:raise ValueError('Выход не подтвердил выделенный доступ')
   chains.relay_call(exit,{'action':'configure','operation':lease,'choice':selected[exit],'next':None,'family':'v4'})
   if time.time()+330>=reply['deadline']:raise ValueError('Недостаточно времени на проверку; операция отменена')
   prepared=chains.entry_call(entry,{'action':'existing-prepare','operation':token,'profile':profile,'offer':offer,'expected':expected,**({'choice':selected[entry]} if choices is not None else {}),**({'reserve':True} if reserve else {})})
   chains.entry_call(entry,{'action':'existing-activate','operation':token})
   status=chains.entry_call(entry,{'action':'existing-status','operation':token})
   state.update(state='awaiting_acceptance',deadline=status['deadline']);chains.save(token,state)
  except BaseException:
   try:chains.recover(token)
   except Exception:pass
   raise
  return {**chains.public(state),'external_test_required':True,'existing_users_unchanged':True}

if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('action',choices=['plan','resolve','adopt']);p.add_argument('--entry',required=True);p.add_argument('--profile',required=True);p.add_argument('--exit');p.add_argument('--choices');p.add_argument('--reserve',action='store_true');p.add_argument('--expected');a=p.parse_args()
 if a.action=='adopt':
  from importlib.util import spec_from_file_location,module_from_spec
  from pathlib import Path
  s=spec_from_file_location('chain_cli',Path(__file__).with_name('manage-chains.py'));m=module_from_spec(s);s.loader.exec_module(m);m.require_recovery_timer()
 print(json.dumps(resolve(a.entry,a.profile) if a.action=='resolve' else plan(a.entry,a.profile,a.exit) if a.action=='plan' else adopt(a.entry,a.profile,a.exit,a.expected,json.loads(a.choices) if a.choices else None,a.reserve),ensure_ascii=False))
