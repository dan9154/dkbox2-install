"""Bounded native management RPC: explicit commands, previews, durable audit.

No shell execution and no caller-selected executables or filesystem paths.
Mutating handlers retain their existing backup/validation/rollback contracts.
"""
import hashlib
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import time

ROOT=Path('/opt/dkbox2/scripts')
DB=Path('/var/lib/dkbox2/management/operations.sqlite')
SERVICES=('dkbox-xray','dkbox2-dns','lampac','nginx','dkbox2-subscription',
          'dkbox-guard-firewall','dkbox-guard-collect','dkbox-guard-collect.timer',
          'dkbox-guard-audit.timer','dkbox-guard-update.timer','dkbox2-guard-dns-observer.timer',
          'dkbox2-media-guard','fail2ban','dkbox2-mtproto','dkbox2-torrserver','dkbox2-torrserver-guard')


def command(action, params):
    if not isinstance(action,str):raise ValueError('Action must be a string')
    if not isinstance(params,dict):raise ValueError('Parameters must be an object')
    def fields(*names):
        if set(params)!=set(names):raise ValueError('Unexpected or missing parameters')
    if action in ('client-route-list','client-route-plan','client-route-apply'):
        from route_policy import client_command
        return client_command(action,params)
    if action in ('app-bypass-list','app-bypass-plan','app-bypass-apply'):
        import app_bypass
        return app_bypass.command(action,params)
    if action in ('chain-route-probe','chain-route-rules'):
        fields('operation')
        from relay_model import operation
        return ['python3',str(ROOT/'chain_warp.py'),action.split('-')[-1],'--operation',operation(params['operation'])],False
    if action in ('chain-link-plan','chain-link-set'):
        fields('operation','family',*(['expected'] if action.endswith('set') else []))
        from relay_model import operation
        if params['family'] not in ('auto','ipv4-only'):raise ValueError('Недопустимый канал WARP')
        args=['python3',str(ROOT/'chain_warp.py'),'link-apply' if action.endswith('set') else 'link-plan','--operation',operation(params['operation']),'--family',params['family']]
        if action.endswith('set'):
            if not isinstance(params['expected'],str) or not re.fullmatch('[a-f0-9]{64}',params['expected']):raise ValueError('Повторите предпросмотр')
            args+=['--expected',params['expected']]
        return args,action.endswith('set')
    if action in ('chain-youtube-plan','chain-youtube-set'):
        fields('operation',*(['expected'] if action.endswith('set') else []))
        from relay_model import operation
        args=['python3',str(ROOT/'chain_warp.py'),'youtube-apply' if action.endswith('set') else 'youtube-plan','--operation',operation(params['operation'])]
        if action.endswith('set'):
            if not isinstance(params['expected'],str) or not re.fullmatch('[a-f0-9]{64}',params['expected']):raise ValueError('Повторите предпросмотр маршрута')
            args+=['--expected',params['expected']]
        return args,action.endswith('set')
    if action=='warp-region-report':
        fields()
        return ['python3',str(ROOT/'warp_region_pool.py'),'--report'],False
    if action in ('warp-region-default','warp-region-default-set'):
        import warp_region
        change=action.endswith('-set')
        fields(*(['region','previous'] if change else []))
        args=['python3',str(ROOT/'warp_region.py')]
        if change:args.extend(warp_region.validate(params[k]) for k in ('region','previous'))
        return args,change
    if action in ('chain-region-plan','chain-region-set'):
        from relay_model import operation
        import warp_region
        fields('operation','region',*(['expected'] if action.endswith('set') else []))
        args=['python3',str(ROOT/'chain_warp.py'),'region-apply' if action.endswith('set') else 'region-plan','--operation',operation(params['operation']),'--choice',warp_region.validate(params['region'])]
        if action.endswith('set'):
            if not isinstance(params['expected'],str) or not re.fullmatch('[a-f0-9]{64}',params['expected']):raise ValueError('Повторите предпросмотр')
            args+=['--expected',params['expected']]
        return args,action.endswith('set')
    if action in ('chain-local-reserve-plan','chain-local-reserve-set'):
        fields('operation','enabled','family',*(['expected'] if action.endswith('set') else []))
        from relay_model import operation
        if type(params['enabled']) is not bool or params['family'] not in ('ipv4-only','ipv6-only','auto'):raise ValueError('Некорректный резерв')
        args=['python3',str(ROOT/'chain_warp.py'),'local-reserve-apply' if action.endswith('set') else 'local-reserve-plan','--operation',operation(params['operation']),'--enabled','yes' if params['enabled'] else 'no','--family',params['family']]
        if action.endswith('set'):
            if not isinstance(params['expected'],str) or not re.fullmatch('[a-f0-9]{64}',params['expected']):raise ValueError('Повторите предпросмотр')
            args+=['--expected',params['expected']]
        return args,action.endswith('set')
    if action in ('warp-existing-plan','warp-existing-adopt','warp-existing-resolve'):
        names=['entry','profile']+([] if action.endswith('resolve') else ['exit'])+(['expected'] if action.endswith('adopt') else [])
        if action.endswith('adopt') and 'choices' in params:names.append('choices')
        if action.endswith('adopt') and 'reserve' in params:names.append('reserve')
        fields(*names)
        from warp_profiles import identifier
        args=['python3',str(ROOT/'warp_existing_management.py'),action.removeprefix('warp-existing-')]
        for key in ('entry','profile','exit'):
            if key in params:args+=['--'+key,identifier(params[key])]
        if 'reserve' in params:
            if type(params['reserve']) is not bool:raise ValueError('Некорректный резерв')
            if params['reserve']:args+=['--reserve']
        if 'choices' in params:
            from warp_chain_model import choices
            args+=['--choices',json.dumps(choices(params['choices'],[params['entry'],params['exit']]))]
        if action.endswith('adopt'):
            if not isinstance(params['expected'],str) or not re.fullmatch('[a-f0-9]{64}',params['expected']):raise ValueError('Повторите предпросмотр')
            args+=['--expected',params['expected']]
        return args,action.endswith('adopt')
    if action in ('chain-reserve-plan','chain-reserve-set'):
        fields(*(['operation','enabled']+(['node'] if 'node' in params else [])+(['expected'] if action.endswith('set') else [])))
        from relay_model import operation
        if type(params['enabled']) is not bool:raise ValueError('Некорректный резерв')
        args=['python3',str(ROOT/'chain_warp.py'),'reserve-apply' if action.endswith('set') else 'reserve-plan','--operation',operation(params['operation']),'--enabled','yes' if params['enabled'] else 'no']
        if 'node' in params:
            from warp_profiles import identifier
            args+=['--node',identifier(params['node'])]
        if action.endswith('set'):
            if not isinstance(params['expected'],str) or not re.fullmatch('[a-f0-9]{64}',params['expected']):raise ValueError('Повторите предпросмотр')
            args+=['--expected',params['expected']]
        return args,action.endswith('set')
    if action in ('chain-warp-status','chain-warp-plan','chain-warp-set'):
        op=action.removeprefix('chain-warp-')
        fields(*(['operation'] if op=='status' else ['operation','node','choice']+(['expected'] if op=='set' else [])))
        from relay_model import operation
        from connection_policy import identifier
        from warp_chain_model import choice
        args=['python3',str(ROOT/'chain_warp.py'),'apply' if op=='set' else op,'--operation',operation(params['operation'])]
        if op!='status':args+=['--node',identifier(params['node']),'--choice',json.dumps(choice(params['choice']))]
        if op=='set':
            if not isinstance(params['expected'],str) or not re.fullmatch('[a-f0-9]{64}',params['expected']):raise ValueError('Повторите предпросмотр ступени')
            args+=['--expected',params['expected']]
        return args,op=='set'
    if action in ('cascade-users-plan','cascade-users-add'):
        fields(*(['profile','users']+(['expected'] if action=='cascade-users-add' else [])))
        from chain_assignments import selection
        from warp_profiles import identifier
        users=selection(params['users'])
        if not users:raise ValueError('Выберите пользователей')
        args=['python3',str(ROOT/'manage-cascade-users.py'),'plan' if action=='cascade-users-plan' else 'apply','--profile',identifier(params['profile']),'--users',*users]
        if action=='cascade-users-add':
            if not isinstance(params['expected'],str) or not re.fullmatch('[a-f0-9]{64}',params['expected']):raise ValueError('Требуется свежий предпросмотр')
            args+=['--expected',params['expected']]
        return args,action=='cascade-users-add'
    if action in ('service-install-list','service-install-plan','service-install-start','service-install-accept'):
        from service_install import SERVICES as INSTALLABLE_SERVICES,token
        op=action.removeprefix('service-install-')
        fields(*(['service','options','expected'] if op=='start' else ['service','options'] if op=='plan' else ['operation'] if op=='accept' else []))
        args=['python3',str(ROOT/'service_install.py'),op]
        if op in ('plan','start'):
            if params['service'] not in INSTALLABLE_SERVICES or not isinstance(params['options'],dict) or len(json.dumps(params['options']))>2048:raise ValueError('Некорректный выбор сервиса')
            args+=['--service',params['service'],'--options',json.dumps(params['options'])]
        if op=='start':
            if not isinstance(params['expected'],str) or not re.fullmatch('[a-f0-9]{64}',params['expected']):raise ValueError('Повторите предпросмотр')
            args+=['--expected',params['expected']]
        if op=='accept':args+=['--operation',token(params['operation'])]
        return args,op in ('start','accept')
    if action in ('warp-install-plan','warp-install-apply'):
        fields()
        return ['python3',str(ROOT/'install-warp-native.py')]+(['--apply'] if action.endswith('apply') else []),action.endswith('apply')
    if action in ('warp-slots-status','warp-slots-install','warp-slots-resume'):
        fields(*([] if action=='warp-slots-status' else ['family']))
        args=['python3',str(ROOT/'warp_slots.py'),action.removeprefix('warp-slots-')]
        if 'family' in params:
            from warp_slot_model import validate
            family=validate(params['family'])
            if family=='node':raise ValueError('Общий туннель управляется отдельно')
            args+=['--family',family]
        return args,action!='warp-slots-status'
    if action in ('warp-dns-plan','warp-dns-set'):
        fields(*(['provider'] if action=='warp-dns-plan' else ['provider','expected','revision']))
        from warp_dns import validate
        args=['python3',str(ROOT/'warp_management.py'),action[5:],'--provider',validate(params['provider'])]
        if action=='warp-dns-set':
            if any(not isinstance(params[k],str) or not re.fullmatch('[a-f0-9]{64}',params[k]) for k in ('expected','revision')):raise ValueError('Требуется свежий предпросмотр DNS WARP')
            args+=['--expected',params['expected'],'--revision',params['revision']]
        return args,action=='warp-dns-set'
    if action in ('warp-mode-plan','warp-mode-set'):
        fields(*(['mode'] if action=='warp-mode-plan' else ['mode','expected','revision']))
        if params['mode'] not in ('ipv4-only','ipv6-only','auto'):raise ValueError('Выберите IPv4, IPv6 или AUTO')
        args=['python3',str(ROOT/'warp_management.py'),action[5:],'--mode',params['mode']]
        if action=='warp-mode-set':
            if any(not isinstance(params[k],str) or not re.fullmatch('[a-f0-9]{64}',params[k]) for k in ('expected','revision')):raise ValueError('Требуется свежий предпросмотр WARP')
            args+=['--expected',params['expected'],'--revision',params['revision']]
        return args,action=='warp-mode-set'
    if action in ('warp-profiles-list','warp-profiles-plan','warp-profiles-apply'):
        op=action.removeprefix('warp-profiles-')
        fields(*([] if op=='list' else ['profile','mode']+(['family'] if 'family' in params else [])+(['region'] if 'region' in params else [])+(['expected'] if op=='apply' else [])))
        args=['python3',str(ROOT/'manage-warp-profiles.py'),op]
        if op!='list':
            from warp_profiles import identifier,MODES
            if params['mode'] not in MODES:raise ValueError('Неизвестный режим WARP')
            args+=['--profile',identifier(params['profile']),'--mode',params['mode']]
            if 'region' in params:
                import warp_region
                args+=['--region',warp_region.validate(params['region'])]
            if 'family' in params:
                from warp_slot_model import validate
                args+=['--family',validate(params['family'])]
        if op=='apply':
            if not isinstance(params['expected'],str) or not re.fullmatch('[a-f0-9]{64}',params['expected']):raise ValueError('Требуется версия предпросмотра')
            args+=['--expected',params['expected']]
        return args,op=='apply'
    if action in ('warp-status','warp-health','warp-history','warp-draft','warp-plan','warp-apply'):
        fields(*(['settings','expected'] if action=='warp-draft' else ['expected','revision'] if action=='warp-apply' else []))
        args=['python3',str(ROOT/'warp_management.py'),action[5:]]
        if action=='warp-draft':
            from warp_settings import validate
            settings=validate(params['settings'])
            if not isinstance(params['expected'],str) or not re.fullmatch('[a-f0-9]{64}',params['expected']):raise ValueError('Invalid draft revision')
            args+=['--settings',json.dumps(settings),'--expected',params['expected']]
        if action=='warp-apply':
            if any(not isinstance(params[k],str) or not re.fullmatch('[a-f0-9]{64}',params[k]) for k in ('expected','revision')):raise ValueError('Invalid WARP plan revision')
            args+=['--expected',params['expected'],'--revision',params['revision']]
        return args,action in ('warp-draft','warp-apply')
    if action in ('chain-list', 'chain-create', 'chain-accept', 'chain-recover', 'chain-remove'):
        op=action[6:]
        fields(*{'list':['node'], 'create':['spec'], 'accept':['operation','external_tested'],
                  'recover':['operation'], 'remove':['id']}[op])
        args=['python3',str(ROOT/'manage-chains.py'),op]
        if op=='list' and params['node'] is not None:
            from peer_registration import identifier
            args+=['--node',identifier(params['node'])]
        if op=='create':
            from chain_management import validate_spec
            validate_spec(params['spec'])
            encoded=json.dumps(params['spec'],ensure_ascii=False,separators=(',',':'))
            if len(encoded)>4096:raise ValueError('Chain selection too large')
            args+=['--spec',encoded]
        if op in ('accept','recover'):
            from relay_model import operation
            args+=['--operation',operation(params['operation'])]
            if op=='accept':
                if params['external_tested'] is not True:raise ValueError('External chain check required')
                args+=['--external-tested']
        if op=='remove':
            from connection_policy import identifier
            args+=['--id',identifier(params['id'])]
        return args,op!='list'
    if action in ('service-access-status', 'service-access-set'):
        changing = action == 'service-access-set'
        fields(*(['kind', 'account', 'enabled', 'expected'] if changing else ['kind', 'account']))
        from service_access import validate
        validate(params['kind'], params['account'])
        args = ['python3', str(ROOT/'service_access.py'), 'set' if changing else 'status',
                '--kind', params['kind'], '--account', params['account']]
        if changing:
            if type(params['enabled']) is not bool or not isinstance(params['expected'], str) or not re.fullmatch('[a-f0-9]{64}', params['expected']):
                raise ValueError('Explicit access state and fingerprint required')
            args += ['--enabled', 'yes' if params['enabled'] else 'no', '--expected', params['expected']]
        return args, changing
    if action.startswith('user-services-'):
        op=action[len('user-services-'):]
        names={'list':['user'],'catalog':['user','node','kind'],
               'link':['user','node','kind','account','revision'],'unlink':['user','node','kind','revision']}
        if op not in names:raise ValueError('Unknown user service action')
        fields(*names[op])
        from user_service_links import identifier,validate
        identifier(params['user'],r'[a-z0-9][a-z0-9_-]{0,47}')
        if op!='list':validate(params['user'],params['node'],params['kind'],params.get('account'))
        if 'revision' in params:identifier(params['revision'],r'[a-f0-9]{64}')
        args=['python3',str(ROOT/'user_service_links.py'),op]
        for key in names[op]:args+=['--'+key,params[key]]
        return args,op in ('link','unlink')
    if action in ('relay-list','relay-create','relay-remove','relay-accept','relay-recover'):
        op=action[6:]
        fields(*{'list':['peer'],'create':['id','source','peer','exit_source','family','ipv6'],'remove':['id'],'accept':['operation','external_tested'],'recover':['operation']}[op])
        args=['python3',str(ROOT/'manage-relays.py'),op]
        for key in ('id','peer','source','exit_source','operation'):
            if key not in params or (key=='peer' and params[key] is None):continue
            pattern='[a-f0-9]{32}' if key=='operation' else '[a-z][a-z0-9-]{0,150}' if key in ('source','exit_source') else '[a-z][a-z0-9-]{0,40}'
            if not isinstance(params[key],str) or not re.fullmatch(pattern,params[key]):raise ValueError('Invalid relay selection')
            args+=['--'+key.replace('_','-'),params[key]]
        if op=='create':
            if params['family'] not in ('v4','v6','auto'):raise ValueError('Invalid relay address family')
            args+=['--family',params['family']]
            if params['ipv6'] is not None:
                import ipaddress
                args+=['--ipv6',str(ipaddress.IPv6Address(params['ipv6']))]
        if op=='accept':
            if params['external_tested'] is not True:raise ValueError('External cascade check required')
            args+=['--external-tested']
        return args,op!='list'
    if action in ('config-history','config-recover'):
        fields(*(['transaction'] if action=='config-recover' else []))
        args=['python3',str(ROOT/'native_transaction.py'),'history' if action=='config-history' else 'rollback']
        if action=='config-recover':
            if not isinstance(params['transaction'],str) or not re.fullmatch('[a-f0-9]{32}',params['transaction']):raise ValueError('Invalid recovery ID')
            args.append(params['transaction'])
        return args,action=='config-recover'
    if action.startswith('standalone-ts-'):
        op=action[len('standalone-ts-'):]
        names={'status':[],'history':[],'plan':['mb','disconnect'],'apply':['mb','disconnect','stamp'],
               'create':['account'],'delete':['account'],'rename':['account','new_account'],'recover':['operation'],'torrents':[],'drop-plan':['hash'],'drop':['hash','stamp']}
        if op not in names:raise ValueError('Unknown standalone TorrServer action')
        fields(*names[op]);args=['python3',str(ROOT/'manage-torrserver-native.py'),op]
        if 'mb' in params:
            from torrserver_native import candidate
            candidate({},params['mb'],params['disconnect'])
            args+=['--mb',str(params['mb']),'--disconnect',str(params['disconnect'])]
        if 'stamp' in params:
            if not isinstance(params['stamp'],str) or not re.fullmatch('[a-f0-9]{64}',params['stamp']):raise ValueError('Invalid TorrServer preview fingerprint')
            args+=['--stamp',params['stamp']]
        if 'account' in params:
            from torrserver_native import identifier
            args+=['--account',identifier(params['account'])]
        if 'new_account' in params:
            from torrserver_native import identifier
            args+=['--new-account',identifier(params['new_account'])]
        if 'operation' in params:
            from torrserver_native import folder
            folder(params['operation']);args+=['--operation',params['operation']]
        if 'hash' in params:
            from torrserver_native import torrent_hash
            args+=['--hash',torrent_hash(params['hash'])]
        return args,op in ('apply','create','delete','rename','recover','drop')
    if action.startswith('mtproto-ingress-'):
        op=action[len('mtproto-ingress-'):]
        names={'plan':[],'status':[],'apply':['stamp'],'accept':['operation','external_verified'],'rollback':['operation']}
        if op not in names:raise ValueError('Unknown MTProto ingress action')
        fields(*names[op]);args=['python3',str(ROOT/'manage-mtproto-ingress.py'),op]
        if 'stamp' in params:
            if not isinstance(params['stamp'],str) or not re.fullmatch('[a-f0-9]{64}',params['stamp']):raise ValueError('Invalid ingress fingerprint')
            args+=['--stamp',params['stamp']]
        if 'operation' in params:
            from mtproto_ingress_tx import folder
            folder(params['operation']);args+=['--operation',params['operation']]
        if 'external_verified' in params:
            if params['external_verified'] is not True:raise ValueError('External VPN and MTProto checks must be confirmed')
            args+=['--external-verified']
        return args,op in ('apply','accept','rollback')
    if action.startswith('mtproto-'):
        op=action[len('mtproto-'):]
        if op not in ('status','history','create','enable','disable','delete','recover','check'):raise ValueError('Unknown MTProto action')
        fields(*([] if op in ('status','history') else ['operation'] if op=='recover' else ['account']))
        args=['python3',str(ROOT/'manage-mtproto-native.py'),op]
        if 'account' in params:
            from mtproto_model import user_id
            user_id(params['account']);args+=['--account',params['account']]
        if 'operation' in params:
            from mtproto_native import folder
            folder(params['operation']);args+=['--operation',params['operation']]
        return args,op not in ('status','history','check')
    if action.startswith('subscriber-dns-'):
        op=action[len('subscriber-dns-'):]
        names={'status':[],'plan':['user','nodes'],'issue':['user','nodes'],
               'verify':['operation'],'revoke':['operation'],'recover':['operation']}
        if op not in names:raise ValueError('Unknown subscriber DNS action')
        fields(*names[op]);args=['python3',str(ROOT/'manage-subscriber-dns.py'),op]
        if 'user' in params:
            from subscriber_dns_node import identifier
            identifier(params['user']);args+=['--user',params['user']]
            nodes=params['nodes']
            if not isinstance(nodes,list) or not 1<=len(nodes)<=8 or len(set(nodes))!=len(nodes) or any(not isinstance(n,str) or not re.fullmatch('[a-z][a-z0-9-]{0,20}',n) for n in nodes):raise ValueError('Invalid DNS nodes')
            args+=['--nodes',*nodes]
        if 'operation' in params:
            from subscriber_dns_node import token
            token(params['operation']);args+=['--operation',params['operation']]
        return args,op in ('issue','revoke','recover')
    if action in ('lampac-accounts','lampac-account-create','lampac-account-expires','lampac-account-delete'):
        op='list' if action=='lampac-accounts' else action[len('lampac-account-'):]
        fields(*({'list':[],'create':['expires'],'expires':['id','expires'],'delete':['id']}[op]))
        args=['python3',str(ROOT/'manage-lampac-accounts.py'),op]
        if 'id' in params:
            if not isinstance(params['id'],str) or not re.fullmatch('[a-f0-9]{24}',params['id']):raise ValueError('Invalid Lampac account identifier')
            args+=['--id',params['id']]
        if 'expires' in params:
            from lampac_accounts import expiration
            expiration(params['expires']);args+=['--expires',params['expires']]
        return args,op!='list'
    if action in ('maintenance-plan','maintenance-apply','maintenance-status','geodata-status','geodata-update'):
        op=action[len('maintenance-'):] if action.startswith('maintenance-') else action
        fields(*({'plan':['action'],'apply':['action','stamp']}.get(op,[])))
        args=['python3',str(ROOT/'manage-maintenance.py'),op]
        if 'action' in params:
            from native_maintenance import ACTIONS
            if params['action'] not in ACTIONS:raise ValueError('Unknown maintenance action')
            args+=['--action',params['action']]
        if 'stamp' in params:
            if not isinstance(params['stamp'],str) or not re.fullmatch('[a-f0-9]{64}',params['stamp']):raise ValueError('Invalid maintenance fingerprint')
            args+=['--stamp',params['stamp']]
        return args,op in ('apply','geodata-update')
    if action in ('client-dns-status','client-dns-nodes','client-dns-plan','client-dns-set','client-dns-reset','client-dns-accept','client-dns-rollback'):
        op=action[len('client-dns-'):]
        fields(*({'status':[],'nodes':[],'plan':['user','mode','providers','nodes','timeout_ms'],'set':['user','mode','providers','nodes','timeout_ms'],'reset':['user'],'accept':['transaction','external_tested'],'rollback':['transaction']}[op]))
        args=['python3',str(ROOT/'manage-client-dns.py'),op]
        if 'user' in params:
            if not isinstance(params['user'],str) or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}',params['user']):raise ValueError('Invalid subscription user')
            args+=['--user',params['user']]
        if op in ('plan','set'):
            from client_dns_settings import validate
            nodes=params['nodes']
            if not isinstance(nodes,list) or len(nodes)>16 or any(not isinstance(n,str) or not re.fullmatch('[a-z][a-z0-9-]{0,20}',n) for n in nodes) or len(set(nodes))!=len(nodes):raise ValueError('Invalid DNS node IDs')
            validate({'mode':params['mode'],'providers':params['providers'],'nodes':[{'id':n,'host':'node.example','ipv4':'192.0.2.1'} for n in nodes],'timeout_ms':params['timeout_ms']})
            args+=['--mode',params['mode'],'--timeout-ms',str(params['timeout_ms']),'--providers',*params['providers'],'--nodes',*nodes]
        if 'transaction' in params:
            if not isinstance(params['transaction'],str) or not re.fullmatch('[a-f0-9]{32}',params['transaction']):raise ValueError('Invalid DNS transaction')
            args+=['--transaction',params['transaction']]
        if op=='accept':
            if params['external_tested'] is not True:raise ValueError('External client DNS test required')
            args+=['--external-tested']
        return args,op not in ('status','nodes','plan')
    if action=='node-retirement-target':
        fields('request')
        request=params['request']
        if not isinstance(request,dict) or len(json.dumps(request))>1024:raise ValueError('Invalid retirement request')
        op=request.get('operation')
        if op not in ('prepare','chunk','fence','verify','restore','status','accept','hold'):raise ValueError('Unknown retirement action')
        return ['python3',str(ROOT/'node_retirement_target.py'),'control',json.dumps(request)],op in ('prepare','fence','restore','accept','hold')
    if action=='node-cleanup':
        fields('request')
        request=params['request']
        if not isinstance(request,dict) or len(json.dumps(request))>16384:raise ValueError('Invalid cleanup request')
        op=request.get('operation')
        if op not in ('dependencies','prepare','apply','accept','rollback','status','verify','hold'):raise ValueError('Unknown cleanup operation')
        if op in ('apply','accept','rollback','status','verify','hold'):
            if not isinstance(request.get('id'),str) or not re.fullmatch('[a-f0-9]{32}',request['id']):raise ValueError('Invalid cleanup ID')
        return ['python3',str(ROOT/'node_retirement_cleanup.py'),'control',json.dumps(request)],op not in ('dependencies','prepare','status','verify')
    if action=='node-retirement-scan':
        fields('identity')
        from node_retirement import validate_identity
        identity=validate_identity(params['identity'])
        return ['python3',str(ROOT/'node_retirement.py'),'--identity',json.dumps(identity)],False
    if action=='node-identity':
        fields();return ['python3',str(ROOT/'node-identity.py')],False
    if action=='link-monitor-sync':
        fields('inventory')
        from link_monitor_fleet import checked
        from node_config import load_node
        checked(params['inventory'],load_node(required=True)['node'])
        return ['python3',str(ROOT/'link_monitor_fleet.py'),'--apply',json.dumps(params['inventory'])],True
    if action=='link-monitor-json':
        fields();return ['python3',str(ROOT/'link_monitor.py'),'--status','--json'],False
    if action=='link-monitor-fleet':
        fields();return ['python3',str(ROOT/'link_monitor_fleet.py')],False
    if action=='link-monitor-status':
        fields();return ['python3',str(ROOT/'link_monitor.py'),'--status'],False
    if action=='node-health':
        fields();return ['python3',str(ROOT/'node-health.py')],False
    if action=='system-info':
        fields('section')
        from node_system import SECTIONS
        if params['section'] not in SECTIONS:raise ValueError('Unknown system section')
        return ['python3',str(ROOT/'node_system.py'),params['section']],False
    if action=='install-status':
        fields();return ['python3',str(ROOT/'accept-native-install.py'),'status'],False
    if action in ('youtube-status','youtube-plan','youtube-set'):
        op=action[8:];fields(*([] if op=='status' else ['mode']))
        args=['python3',str(ROOT/'manage-cascade-youtube.py'),op]
        if op!='status':
            if params['mode'] not in ('ru','relay'):raise ValueError('Invalid YouTube route')
            args+=['--mode',params['mode']]
        return args,op=='set'
    if action in ('youtube-cascade-plan','youtube-cascade-set'):
        op=action.removeprefix('youtube-cascade-');fields('cascade','mode')
        if not isinstance(params['cascade'],str) or not re.fullmatch('[a-z][a-z0-9-]{0,100}',params['cascade']):raise ValueError('Invalid cascade route')
        if params['mode'] not in ('inherit','ru','relay'):raise ValueError('Invalid YouTube route')
        return ['python3',str(ROOT/'manage-cascade-youtube.py'),op,'--cascade',params['cascade'],'--mode',params['mode']],op=='set'
    if action=='services':
        fields();return ['systemctl','show','--property=Id,LoadState,ActiveState,SubState,ExecMainStatus',*SERVICES],False
    if action=='journal':
        fields('service')
        if params['service'] not in SERVICES:raise ValueError('Unknown service')
        return ['journalctl','--no-pager','-n','60','-u',params['service']],False
    if action=='guard-status':
        fields();return ['/usr/local/bin/dkbox-guard','enforcement','--action','status'],False
    if action=='guard-profile-set':
        fields('profile')
        if params['profile'] not in ('audit','cautious','balanced','strict','custom','emergency-off'):raise ValueError('Unknown Guard profile')
        return ['/usr/local/bin/dkbox-guard','set-profile','--name',params['profile']],True
    if action=='guard-module-set':
        fields('id','mode')
        if params['id'] not in ('web_scanners','ssh_bruteforce','government_networks','threat_feeds','request_rate','known_bots','temporary_bans','manual_rules'):raise ValueError('Unknown Guard module')
        if params['mode'] not in ('inherit','off','learn','observe','soft','strict'):raise ValueError('Unknown module mode')
        return ['/usr/local/bin/dkbox-guard','set-module','--id',params['id'],'--mode',params['mode']],True
    if action=='guard-source-set':
        fields('id','enabled')
        if not isinstance(params['id'],str) or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}',params['id']):raise ValueError('Invalid source ID')
        if type(params['enabled']) is not bool:raise ValueError('enabled must be boolean')
        return ['/usr/local/bin/dkbox-guard','set-source','--id',params['id'],'--enabled','yes' if params['enabled'] else 'no'],True
    if action=='guard-lists-update':
        fields();return ['/usr/local/bin/dkbox-guard','update-lists'],True
    if action in ('guard-overview','guard-blocks','guard-rules','guard-exceptions'):
        fields();return ['/usr/local/bin/dkbox-guard',action[6:]],False
    if action=='guard-address':
        fields('ip')
        import ipaddress
        address=str(ipaddress.ip_address(params['ip']))
        return ['/usr/local/bin/dkbox-guard','address','--ip',address],False
    if action in ('guard-statistics','guard-sources','guard-modules','guard-readiness'):
        fields();return ['/usr/local/bin/dkbox-guard','standard-readiness' if action=='guard-readiness' else action[6:]],False
    if action=='guard-events':
        fields('hours','address')
        if type(params['hours']) is not int or not 1<=params['hours']<=168:raise ValueError('Invalid event window')
        import ipaddress
        address=str(ipaddress.ip_address(params['address'])) if params['address'] else ''
        return ['/usr/local/bin/dkbox-guard','events','--hours',str(params['hours']),'--limit','100','--address',address],False
    if action in ('guard-exception-plan','guard-exception-apply','guard-release-plan','guard-release-apply'):
        applying=action.endswith('-apply');exception='exception' in action
        fields('ip',*(['enabled'] if exception else []),*(['plan_id'] if applying else []))
        import ipaddress
        address=str(ipaddress.ip_address(params['ip']))
        args=['/usr/local/bin/dkbox-guard']
        if exception:
            if type(params['enabled']) is not bool:raise ValueError('enabled must be boolean')
            args+=['exceptions','--ip',address,'--enabled','yes' if params['enabled'] else 'no']
            if not applying:args+=['--plan']
        else:args+=['blocks','--release' if applying else '--plan-release',address]
        if applying:
            token=params['plan_id']
            if not isinstance(token,str) or not re.fullmatch('[a-zA-Z0-9_-]{8,128}',token):raise ValueError('Invalid Guard plan ID')
            args+=['--plan-id',token]
        return args,applying
    if action=='guard-rule-catalog':
        fields();return ['python3',str(ROOT/'guard-rule-catalog.py')],False
    if action=='guard-rule-preview':
        fields('id','hours')
        if not isinstance(params['id'],str) or not re.fullmatch('[a-z][a-z0-9_-]{0,80}',params['id']):raise ValueError('Invalid rule ID')
        if type(params['hours']) is not int or not 1<=params['hours']<=168:raise ValueError('Invalid preview window')
        return ['/usr/local/bin/dkbox-guard','strict-preview','--id',params['id'],'--hours',str(params['hours'])],False
    if action=='guard-rule-create':
        fields('template','name','events','window')
        if not isinstance(params['template'],str) or not re.fullmatch('[a-z][a-z0-9-]{0,60}',params['template']):raise ValueError('Invalid rule template')
        name=params['name']
        if not isinstance(name,str) or not 1<=len(name.strip())<=64 or name.startswith('-') or any(ord(c)<32 or ord(c)==127 for c in name):raise ValueError('Invalid rule name')
        for key,maximum in [('events',100000),('window',86400)]:
            if type(params[key]) is not int or not 1<=params[key]<=maximum:raise ValueError('Invalid rule limits')
        return ['/usr/local/bin/dkbox-guard','rules','--action','create','--template',params['template'],'--name',name,'--events',str(params['events']),'--window',str(params['window'])],True
    if action=='guard-rule-delete':
        fields('id')
        if not isinstance(params['id'],str) or not re.fullmatch('custom-[a-f0-9]{16}',params['id']):raise ValueError('Only custom disabled rules can be removed')
        return ['/usr/local/bin/dkbox-guard','rules','--action','delete','--id',params['id']],True
    if action=='guard-rule-set':
        timing='seconds' in params or 'repeats' in params
        fields('id','mode','events','window',*(['seconds','repeats'] if timing else []))
        if not isinstance(params['id'],str) or not re.fullmatch('[a-z][a-z0-9_-]{0,80}',params['id']):raise ValueError('Invalid rule ID')
        if params['mode'] not in ('off','observe','block'):raise ValueError('Invalid rule mode')
        for key,maximum in [('events',100000),('window',86400)]:
            if type(params[key]) is not int or not 1<=params[key]<=maximum:raise ValueError('Invalid rule limits')
        args=['/usr/local/bin/dkbox-guard','rules','--action','set','--id',params['id'],'--mode',params['mode'],'--events',str(params['events']),'--window',str(params['window'])]
        if timing:
            seconds,repeats=params['seconds'],params['repeats']
            if type(seconds) is not int or not 1<=seconds<=2592000 or not isinstance(repeats,list) or len(repeats)>5 or any(type(v) is not int or not seconds<=v<=2592000 for v in repeats) or repeats!=sorted(repeats):raise ValueError('Invalid escalating ban durations')
            args+=['--seconds',str(seconds),'--repeats',' '.join(map(str,repeats))]
        return args,True
    if action in ('guard-ssh-plan','guard-ssh-apply','guard-web-plan','guard-web-apply'):
        apply=action.endswith('-apply');fields('attempts','window','duration','incremental',*(['plan_id'] if apply else []))
        for key,lo,hi in [('attempts',2,100),('window',30,86400),('duration',60,2592000)]:
            if type(params[key]) is not int or not lo<=params[key]<=hi:raise ValueError('Invalid protection limits')
        if type(params['incremental']) is not bool:raise ValueError('incremental must be boolean')
        args=['/usr/local/bin/dkbox-guard','ssh-protection' if '-ssh-' in action else 'web-protection','--action','set' if apply else 'plan','--enabled','yes']
        for key in ('attempts','window','duration'):args+=['--'+key,str(params[key])]
        args+=['--incremental','yes' if params['incremental'] else 'no']
        if apply:
            value=params['plan_id']
            if not isinstance(value,str) or not re.fullmatch('[a-zA-Z0-9_-]{8,128}',value):raise ValueError('Invalid native Guard plan')
            args+=['--plan-id',value]
        return args,apply
    if action=='xray-check':
        fields();return ['/usr/local/lib/dkbox-xray/xray','run','-test','-c','/etc/dkbox-xray/server.json'],False
    if action=='connection-check':
        fields('profile')
        if not isinstance(params['profile'],str) or not re.fullmatch('[a-z0-9][a-z0-9-]{0,150}',params['profile']):raise ValueError('Invalid connection profile')
        return ['python3',str(ROOT/'manage-connections.py'),'check','--profile',params['profile']],False
    if action in ('connections-list','connection-plan','connection-create','connection-remove','connection-accept','connection-rollback'):
        op='list' if action=='connections-list' else action[len('connection-'):]
        fields(*({'list':[],'plan':['id','source','destination'],'create':['id','source','destination'],'remove':['id'],'accept':['transaction','external_tested'],'rollback':['transaction']}[op]))
        args=['python3',str(ROOT/'manage-connections.py'),op]
        if 'id' in params:
            from connection_policy import identifier
            args+=['--id',identifier(params['id'])]
        if op in ('plan','create'):
            for key,pattern in (('source','[a-z0-9][a-z0-9-]{0,150}'),('destination','(?:direct|(?:out|bal):[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127})')):
                if not isinstance(params[key],str) or not re.fullmatch(pattern,params[key]):raise ValueError('Invalid connection selection')
                args+=['--'+key,params[key]]
        if 'transaction' in params:
            if not isinstance(params['transaction'],str) or not re.fullmatch('[a-f0-9]{32}',params['transaction']):raise ValueError('Invalid transaction ID')
            args+=['--transaction',params['transaction']]
        if op=='accept':
            if params['external_tested'] is not True:raise ValueError('External connection/subscription check required')
            args+=['--external-tested']
        return args,op not in ('list','plan')
    if action=='dns-rules-update':
        fields();return ['python3',str(ROOT/'update-dns-rules.py')],True
    if action=='dns-health-now':
        fields();return ['python3',str(ROOT/'dns-health.py')],False
    if action in ('system-dns-status','system-dns-set','system-dns-probe'):
        changing=action.endswith('-set');fields(*(['mode','servers'] if changing else []))
        args=['python3',str(ROOT/'manage-system-dns.py'),'set' if changing else 'probe' if action.endswith('-probe') else 'status']
        if changing:
            from system_dns import addresses
            if params['mode'] not in ('own','public'):raise ValueError('Invalid system DNS mode')
            args+=['--mode',params['mode'],'--servers',*addresses(params['servers'])]
        return args,changing
    if action in ('xray-dns-status','xray-dns-set'):
        changing=action.endswith('-set');fields(*(['mode','providers','timeout_ms'] if changing else []))
        args=['python3',str(ROOT/'manage-xray-dns.py'),'set' if changing else 'status']
        if changing:
            from xray_dns_policy import PROVIDERS
            names=params['providers']
            if params['mode'] not in ('own','public') or not isinstance(names,list) or not 2<=len(names)<=len(PROVIDERS) or any(not isinstance(n,str) or n not in PROVIDERS for n in names) or len(set(names))!=len(names):raise ValueError('Select own/public and at least two distinct DoH providers')
            if type(params['timeout_ms']) is not int or not 500<=params['timeout_ms']<=10000:raise ValueError('Invalid DNS timeout')
            args+=['--mode',params['mode'],'--timeout-ms',str(params['timeout_ms']),'--providers',*names]
        return args,changing
    if action in ('core-status','core-prepare','core-apply','core-accept','core-rollback'):
        op=action[5:];fields(*({'status':[],'prepare':['version'],'apply':['id'],'accept':['id','external_tested'],'rollback':['id']}[op]))
        args=['python3',str(ROOT/'manage-core-update.py'),op]
        if op=='prepare':
            value=params['version']
            if not isinstance(value,str) or not re.fullmatch('v?[0-9]+(?:\\.[0-9]+){2,3}',value):raise ValueError('Specify an exact version; no unreviewed latest update')
            args+=['--version',value]
        elif op!='status':
            if not isinstance(params['id'],str) or not re.fullmatch('[a-f0-9]{32}',params['id']):raise ValueError('Invalid update ID')
            args+=['--id',params['id']]
            if op=='accept':
                if params['external_tested'] is not True:raise ValueError('External traffic check required')
                args+=['--external-tested']
        return args,op!='status'
    if action in ('doh-devices','doh-device-issue','doh-device-rotate','doh-device-revoke'):
        op='list' if action=='doh-devices' else action[len('doh-device-'):]
        fields(*([] if op=='list' else ['id']))
        args=['python3',str(ROOT/'manage-doh-devices.py'),op]
        if op!='list':
            from doh_devices import device_id
            args+=['--id',device_id(params['id'])]
        return args,op!='list'
    if action in ('xray-settings','xray-log-level','xray-sniffing','xray-mux'):
        op='status' if action=='xray-settings' else action[5:]
        fields(*({'status':[],'log-level':['level'],'sniffing':['tag','enabled'],'mux':['tag','enabled','concurrency']}[op]))
        args=['python3',str(ROOT/'manage-xray-settings.py'),op]
        if op=='log-level':
            if params['level'] not in ('none','error','warning','info','debug'):raise ValueError('Invalid log level')
            args+=['--level',params['level']]
        elif op in ('sniffing','mux'):
            if not isinstance(params['tag'],str) or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}',params['tag']):raise ValueError('Invalid Xray tag')
            if type(params['enabled']) is not bool:raise ValueError('enabled must be boolean')
            args+=['--tag',params['tag'],'--enabled','yes' if params['enabled'] else 'no']
            if op=='mux':
                if type(params['concurrency']) is not int or not 1<=params['concurrency']<=128:raise ValueError('Invalid concurrency')
                args+=['--concurrency',str(params['concurrency'])]
        return args,op!='status'
    if action in ('embedded-ts-status','embedded-ts-cache','embedded-ts-restart'):
        op=action[len('embedded-ts-'):];fields(*(['mb'] if op=='cache' else []))
        args=['python3',str(ROOT/'manage-lampac-torrserver.py'),'set-cache' if op=='cache' else op]
        if op=='cache':
            if type(params['mb']) is not int or not 32<=params['mb']<=65536:raise ValueError('Invalid cache size')
            args+=['--mb',str(params['mb'])]
        return args,op!='status'
    if action in ('backup-list','backup-create','backup-verify','backup-restore-dns'):
        op=action[7:];fields(*(['id'] if op in ('verify','restore-dns') else []))
        args=['python3',str(ROOT/'manage-native-backups.py'),op]
        if 'id' in params:
            if not isinstance(params['id'],str) or not re.fullmatch('[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}',params['id']):raise ValueError('Invalid backup ID')
            args+=['--id',params['id']]
        return args,op in ('create','restore-dns')
    if action=='routing-diagnose':
        from route_diagnostic import validate
        validate(params)
        # Keep the read-only inspector and its parser from the same package.
        return ['python3',str(Path(__file__).resolve().with_name('manage-routing.py')),'diagnose','--search='+json.dumps(params)],False
    if action=='routing-observed':
        from route_activity import command as observations
        return observations(params)
    if action in ('routing-services','routing-service-save'):
        from route_services import command as services
        return services(action,params)
    if action=='routing-geo':
        from route_geo import command as geo_command
        return geo_command(params)
    if action=='routing-choices':
        fields()
        return ['python3',str(ROOT/'manage-routing.py'),'choices'],False
    if action in ('routing-list','routing-add','routing-edit','routing-remove'):
        op=action[8:]
        required={'list':['search'],'add':['id','domains','target'],'edit':['id','domains','target'],'remove':['id']}[op]
        advanced=op in ('add','edit') and 'network' in params
        regional=op in ('add','edit') and 'regional_exception' in params
        if regional and (not advanced or type(params['regional_exception']) is not bool):
            raise ValueError('Некорректный приоритет правила')
        fields(*(required+(['port','network','profile'] if advanced else [])+(['regional_exception'] if regional else [])))
        args=['python3',str(ROOT/'manage-routing.py'),op]
        if op=='list':
            if not isinstance(params['search'],str) or len(params['search'])>253:raise ValueError('Invalid search')
            args+=['--search='+params['search']]
        else:
            if not isinstance(params['id'],str) or not re.fullmatch('[a-z][a-z0-9-]{0,40}',params['id']):raise ValueError('Invalid rule ID')
            args+=['--id',params['id']]
        if op in ('add','edit'):
            values=params['domains']
            if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,99}',params['target']) or not isinstance(values,list) or not 1<=len(values)<=100:raise ValueError('Invalid custom rule')
            if any(not isinstance(v,str) or not re.fullmatch(r'[a-zA-Z0-9:][a-zA-Z0-9._:/-]{1,257}',v) for v in values):raise ValueError('Invalid domains')
            args+=['--target',params['target'],'--domains',*values]
            if regional:
                args.append('--regional-exception' if params['regional_exception'] else '--no-regional-exception')
            if advanced:
                from route_policy import filters
                filters(params['port'],params['network'])
                if not re.fullmatch('[a-z0-9-]{0,120}',params['profile']):raise ValueError('Неверный профиль')
                args+=['--network='+params['network'],'--port='+params['port'],'--profile='+params['profile']]
        return args,op!='list'
    if action in ('dns-settings','dns-cache','dns-upstream','dns-add-source','dns-remove-source','dns-source-order','dns-negative-cache','dns-log-level','dns-ads-filter','dns-ru-selection'):
        op={'dns-settings':'status','dns-cache':'cache','dns-upstream':'upstream'}.get(action,action[4:])
        fields(*({'status':[],'cache':['size','ttl'],'upstream':['tag','address','dial'],'add-source':['tag','address','dial'],'remove-source':['tag'],'source-order':['order'],'negative-cache':['enabled','ttl'],'log-level':['level'],'ads-filter':['enabled'],'ru-selection':['enabled']}[op]))
        args=['python3',str(ROOT/'manage-dns-settings.py'),op]
        if op=='cache':
            if type(params['size']) is not int or not 128<=params['size']<=65536 or type(params['ttl']) is not int or not 30<=params['ttl']<=86400:raise ValueError('Invalid cache limits')
            args+=['--size',str(params['size']),'--ttl',str(params['ttl'])]
        elif op in ('upstream','add-source'):
            import ipaddress
            from urllib.parse import urlsplit
            if not isinstance(params['tag'],str) or not re.fullmatch('[a-z][a-z0-9_-]{0,40}',params['tag']):raise ValueError('Invalid source tag')
            address=params['address']
            if not isinstance(address,str) or len(address)>2048:raise ValueError('Invalid address')
            u=urlsplit(address)
            if u.scheme not in ('https','tls','udp','tcp') or not u.hostname or u.username or u.password or u.fragment or any(ord(c)<33 for c in address):raise ValueError('Invalid upstream URL')
            if op=='add-source' and u.scheme!='https':raise ValueError('Новый основной источник должен использовать DoH (https://)')
            ipaddress.ip_address(params['dial'])
            args+=['--tag',params['tag'],'--address',address,'--dial',params['dial']]
        elif op in ('source-order','remove-source'):
            values=params['order'] if op=='source-order' else [params['tag']]
            if not isinstance(values,list) or not 1<=len(values)<=16 or any(not isinstance(v,str) or not re.fullmatch('[a-z][a-z0-9_-]{0,40}',v) for v in values):raise ValueError('Invalid source names')
            args+=['--order' if op=='source-order' else '--tag',*values]
        elif op in ('ads-filter','ru-selection','negative-cache'):
            if type(params['enabled']) is not bool:raise ValueError('enabled must be boolean')
            args+=['--enabled','yes' if params['enabled'] else 'no']
            if op=='negative-cache':
                if type(params['ttl']) is not int or not 0<=params['ttl']<=300:raise ValueError('Invalid negative TTL')
                args+=['--ttl',str(params['ttl'])]
        elif op=='log-level':
            if params['level'] not in ('error','warn','info','debug'):raise ValueError('Invalid log level')
            args+=['--level',params['level']]
        return args,op!='status'
    if action in ('lampac-access-status','lampac-access'):
        fields(*(['enabled'] if action=='lampac-access' else []))
        args=['python3',str(ROOT/'manage-lampac-auth.py')]
        if action=='lampac-access':
            if type(params['enabled']) is not bool:raise ValueError('enabled must be boolean')
            args+=['set','--enabled','yes' if params['enabled'] else 'no']
        else:args+=['status']
        return args,action=='lampac-access'
    if action in ('dns-list','dns-test','dns-add','dns-remove'):
        op=action[4:];fields(*([] if op=='list' else ['domain']))
        args=['python3',str(ROOT/'dns-allow.py'),op]
        if op!='list':
            value=params['domain']
            if not isinstance(value,str) or not re.fullmatch(r'[a-zA-Z0-9.-]{3,253}',value) or value.startswith('-'):raise ValueError('Invalid domain')
            args.append(value)
        return args,op in ('add','remove')
    if action in ('lampac-status','lampac-modules'):
        fields(*(['enabled'] if action=='lampac-modules' else []))
        args=['python3',str(ROOT/'manage-lampac-modules.py'),'status']
        if action=='lampac-modules':
            value=params['enabled']
            if not isinstance(value,list) or any(v not in ('metadata','online','adult','torrserver','catalog','dlna','jacred','sync','timecode','tracks','transcoding','weblog') for v in value):raise ValueError('Unknown modules')
            args[-1]='apply';args+=['--enabled',','.join(value)]
        return args,action=='lampac-modules'
    if action in ('users-list','users-catalog','users-create','users-assign','users-enable','users-disable','users-rename','users-rotate-link','users-delete','users-check-subscriptions'):
        op=action[6:]
        names=[] if op in ('list','catalog','check-subscriptions') else ['id']
        if op in ('create','rename'):names+=['name']
        if op=='assign':names+=['profiles']
        fields(*names);args=['python3',str(ROOT/'manage-users.py'),op]
        if 'id' in params:
            if not isinstance(params['id'],str) or not re.fullmatch('[a-z][a-z0-9_-]{0,47}',params['id']):raise ValueError('Invalid user ID')
            args+=['--id',params['id']]
        if 'name' in params:
            name=params['name']
            if not isinstance(name,str) or not 1<=len(name)<=80 or name.startswith('-') or any(ord(c)<32 for c in name):raise ValueError('Invalid name')
            args+=['--name',name]
        if 'profiles' in params:
            values=params['profiles']
            if not isinstance(values,list) or len(values)>256 or any(not isinstance(v,str) or not re.fullmatch('[a-zA-Z0-9_.-]{1,160}',v) or v.startswith('-') for v in values):raise ValueError('Invalid profiles')
            args+=['--profiles',*values]
        return args,op not in ('list','catalog','check-subscriptions')
    raise ValueError('Operation denied')


def fingerprint():
    digest=hashlib.sha256()
    # Include operator-owned Guard settings, not volatile bans/counters. A timer
    # collecting events must not invalidate every preview; a policy edit must.
    for path in ('/etc/dkbox-guard/policy.json','/var/lib/dkbox-guard/rule-settings.json','/etc/fail2ban/jail.d/zz-dkbox-guard.local','/etc/fail2ban/jail.d/zz-dkbox-guard-web.local'):
        p=Path(path);digest.update(path.encode());digest.update(p.read_bytes() if p.exists() else b'absent')
    for path in ('/var/lib/dkbox2/warp-region-default','/var/lib/dkbox2/users/dns-keys.json','/etc/dkbox2/management.json','/etc/dkbox2/peers/ssh_config'):
        p=Path(path);digest.update(path.encode());digest.update(p.read_bytes() if p.exists() else b'absent')
    from coordinator_dns import DIRECTORY as coordinator_dns_directory
    for name in ('keys.json','policy.json','base.json'):
        p=coordinator_dns_directory/name;digest.update(str(p).encode());digest.update(p.read_bytes() if p.exists() else b'absent')
    for path in ('/etc/dkbox2-mtproto/registry.json','/etc/dkbox2-mtproto/config.toml'):
        p=Path(path);digest.update(path.encode());digest.update(p.read_bytes() if p.exists() else b'absent')
    for path in ('/etc/dkbox2-torrserver/registry.json','/var/lib/dkbox2-torrserver/accs.db','/etc/nginx/conf.d/25-dkbox2-torrserver.conf'):
        p=Path(path);digest.update(path.encode());digest.update(p.read_bytes() if p.exists() else b'absent')
    for path in ('/etc/nginx/conf.d/dkbox-local-cover.conf','/etc/nginx/modules-enabled/99-dkbox2-mtproto.conf','/etc/nginx/conf.d/24-dkbox2-mtproto-cover.conf'):
        p=Path(path);digest.update(path.encode());digest.update(p.read_bytes() if p.exists() else b'absent')
    for path in ('/var/lib/dkbox2/users/client-dns.json','/opt/dkbox2/scripts/subscription.py','/etc/nsswitch.conf','/etc/resolv.conf','/etc/dkbox-xray/server.json','/var/lib/dkbox2/users/registry.json','/opt/lampac/init.conf','/opt/lampac/users.json','/etc/dkbox2-dns/config.json','/var/lib/dkbox2-dns/rules/allowlist.txt','/etc/nginx/conf.d/00-dkbox2-dns.conf','/var/lib/dkbox2/dns-devices/registry.json'):
        p=Path(path);digest.update(path.encode());digest.update(p.read_bytes() if p.exists() else b'absent')
        if p.is_symlink():digest.update(os.readlink(p).encode())
    for p in sorted(Path('/etc/dkbox-xray').glob('cascade-managed-*-client.json')):
        digest.update(p.name.encode());digest.update(p.read_bytes())
    return digest.hexdigest()


@contextmanager
def connect():
    DB.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    db=sqlite3.connect(DB,timeout=10);DB.chmod(0o600)
    db.execute('pragma journal_mode=WAL')
    db.execute('create table if not exists operations (id text primary key, created real, action text, params text, fingerprint text, state text, result text)')
    db.commit()
    try:
        with db:yield db
    finally:db.close()


def response_output(raw):
    # Never slice a structured response: its tail is not a JSON document.
    # Guard reports can legitimately exceed 64 KiB with live ban/history data.
    if len(raw.encode('utf-8'))>8*1024*1024:
        raise ValueError('Response exceeds the bounded management channel')
    if raw.lstrip().startswith(('{','[')):
        try:return json.dumps(json.loads(raw),ensure_ascii=False,separators=(',',':'))
        except ValueError:
            # Plain logs may start with a timestamp in square brackets.
            if raw.lstrip().startswith('{'):raise ValueError('Malformed structured response')
    if len(raw)>65536:return 'Показан конец журнала; предыдущие строки опущены.\n'+raw[-65536:]
    return raw


def request_subscription_sync():
    # Only use a locally enabled, already scheduled publisher. Its own
    # coordinator fence still applies. Never restart an in-flight publish.
    if not Path('/etc/dkbox2/cluster-console.json').is_file():return 'standalone'
    def invoke(*args):
        return subprocess.run(['systemctl',*args],capture_output=True,timeout=3).returncode==0
    try:
        if not invoke('is-active','--quiet','dkbox2-cluster-sync.timer'):
            return 'inactive'
        if invoke('--no-block','start','dkbox2-cluster-sync.service'):
            return 'requested'
    except (OSError,subprocess.SubprocessError):
        pass
    return 'unconfirmed'


def _execute(request):
    if not isinstance(request,dict):raise ValueError('Request must be an object')
    action=request.get('action');params=request.get('params',{})
    if action in ('operation-status','operation-cancel'):
        if set(request)!={'action','token'} or not isinstance(request['token'],str) or not re.fullmatch('[a-f0-9]{48}',request['token']):raise ValueError('Invalid operation lookup')
        with connect() as db:
            if action=='operation-cancel':
                # The same SQLite write lock protects apply's prepared->running.
                # Cancellation wins only before the handler starts; it never
                # relabels a running/unknown operation as a verified failure.
                db.execute('begin immediate')
                result={'ok':False,'cancelled':True,'handler_started':False,'output':'Prepared operation cancelled before execution.'}
                db.execute("update operations set state='cancelled',result=? where id=? and state='prepared'",(json.dumps(result),request['token']))
            row=db.execute('select action,state,result from operations where id=?',(request['token'],)).fetchone()
            return {'found':bool(row),'action':row[0] if row else None,'state':row[1] if row else None,'result':json.loads(row[2]) if row and row[2] else None}
    if action=='history':
        if set(request)-{'action'}:raise ValueError('Unexpected fields')
        with connect() as db:
            return {'operations':[{'id':r[0],'created':r[1],'action':r[2],'state':r[3],'result':json.loads(r[4]) if r[4] else None} for r in db.execute('select id,created,action,state,result from operations order by created desc limit 30')]}
    args,mutation=command(action,params)
    if set(request)-{'action','params','phase','token'}:raise ValueError('Unexpected fields')
    phase=request.get('phase','read')
    if phase not in ('read','preview','apply'):raise ValueError('Invalid phase')
    if mutation and phase=='read':raise ValueError('Preview and confirmation required')
    if phase=='preview':
        if not mutation:raise ValueError('Read operation needs no preview')
        detail={}
        revision=fingerprint()
        if action=='routing-service-save':
            probe=subprocess.run(args+['--preview'],text=True,capture_output=True,timeout=15)
            if probe.returncode:raise ValueError('Не удалось проверить библиотеку категорий')
            detail=json.loads(probe.stdout)
            if detail.get('error'):raise ValueError(detail['error'])
        if action=='client-route-apply':
            probe=subprocess.run(command('client-route-plan',params)[0],text=True,capture_output=True,timeout=60)
            if probe.returncode:raise ValueError('Не удалось проверить план. Обновите список правил.')
            detail=json.loads(probe.stdout)
        if action in ('routing-add','routing-edit','routing-remove'):
            probe=subprocess.run(args+['--preview'],text=True,capture_output=True,timeout=60)
            if probe.returncode:raise ValueError('Xray не принял правило. Рабочая конфигурация сохранена.')
            detail=json.loads(probe.stdout)
            if detail.get('error'):raise ValueError(detail['error'])
            if revision!=fingerprint():raise ValueError('Конфигурация изменилась. Повторите просмотр.')
        token=secrets.token_hex(24)
        with connect() as db:
            db.execute('insert into operations values (?,?,?,?,?,?,?)',(token,time.time(),action,json.dumps(params,sort_keys=True),revision,'prepared',None))
        return {'token':token,'action':action,'params':params,'detail':detail,'expires_in':300,'requires_confirmation':True}
    operation=None
    if mutation:
        operation=request.get('token')
        with connect() as db:
            db.execute('begin immediate')
            row=db.execute('select created,action,params,fingerprint,state,result from operations where id=?',(operation,)).fetchone()
            if not row or row[1]!=action or row[2]!=json.dumps(params,sort_keys=True):raise ValueError('Preview mismatch')
            if row[4] in ('succeeded','failed'):return json.loads(row[5])
            if row[4]!='prepared':raise ValueError('Operation already started; inspect history, do not replay')
            if time.time()-row[0]>300 or row[3]!=fingerprint():raise ValueError('Preview expired or configuration changed')
            if db.execute("select count(*) from operations where state in ('running','unknown')").fetchone()[0]:raise ValueError('Another operation is running or needs recovery')
            db.execute("update operations set state='running' where id=?",(operation,))
    interrupted=False
    try:
        p=subprocess.run(args,text=True,capture_output=True,timeout=1200 if action=='warp-install-apply' else 360,env=dict(os.environ,XRAY_LOCATION_ASSET='/var/lib/dkbox2/geo/current',DKBOX_USER_MANAGEMENT_TOKEN=operation if operation and action.startswith('users-') else ''))
        # Handler failure output may contain configuration values: never persist it.
        result={'ok':p.returncode==0,'exit_code':p.returncode,'output':response_output(p.stdout) if p.returncode==0 else 'Handler failed; inspect local service journal and rollback state.'}
        if (action.startswith('lampac-account-') or action=='service-access-set') and p.returncode!=0:
            try:
                receipt=json.loads(p.stdout)
                if receipt.get('ok') is False and receipt.get('restored') is True:
                    result['restored']=True
            except (ValueError,TypeError,AttributeError):pass
        if action=='dns-health-now':
            try:
                diagnostic=json.loads(p.stdout)
                if isinstance(diagnostic,dict):
                    result['output']=json.dumps({k:diagnostic[k] for k in ('checked_at','ok','local_doh','dot_tls','error_type') if k in diagnostic})
            except (ValueError,TypeError):pass
        if action=='client-route-plan' and p.returncode:
            # Only expose bounded Russian validation messages, never tracebacks.
            message=p.stderr.strip().splitlines()[-1:] or ['']
            if re.fullmatch(r'ValueError: [А-Яа-яЁё0-9 ,.–-]{1,140}',message[0]):
                result['output']=message[0].removeprefix('ValueError: ')
        if action=='maintenance-apply':
            try:
                receipt=json.loads(p.stdout)
                if isinstance(receipt,dict) and isinstance(receipt.get('completed'),bool):
                    result['ok']=p.returncode==0 and receipt['completed']
                    result['output']=json.dumps({k:receipt[k] for k in ('id','action','service','created','state','backup','configuration_modified','completed','error_type','service_recovered') if k in receipt})
            except (ValueError,TypeError):pass
    except Exception:
        interrupted=True
        result={'ok':False,'exit_code':-1,'output':'Handler interrupted; verify local rollback and service health.'}
    if operation:
        if action.startswith('users-'):
            from cluster_users import management_outcome
            outcome=management_outcome(operation)
            if outcome is not None:result=outcome;interrupted=outcome['pending']
        with connect() as db:db.execute('update operations set state=?,result=? where id=?',('unknown' if interrupted else 'succeeded' if result['ok'] else 'failed',json.dumps(result),operation))
        # The IP/traffic guard reads issued credentials from the replica.
        # Wake the publisher only after commit, never on a preview or replay.
        if result['ok'] and action in ('app-bypass-apply','client-route-apply',
                'users-enable','users-disable','users-assign','users-delete','users-rotate-link','users-rename'):
            result['subscription_sync']=request_subscription_sync()
    return result


def execute(request):
    if not isinstance(request,dict):raise ValueError('Request must be an object')
    if request.get('phase') in ('preview','apply') or request.get('action')=='operation-cancel':
        from cluster_fence import access
        with access():return _execute(request)
    return _execute(request)


def main():
    if os.geteuid()!=0:raise PermissionError('root required')
    os.umask(0o077)
    raw=sys.stdin.buffer.read(32769)
    if len(raw)>32768:raise ValueError('Request too large')
    try:result=execute(json.loads(raw))
    except (ValueError,TypeError) as e:result={'ok':False,'error':str(e)}
    print(json.dumps(result,ensure_ascii=False))


if __name__=='__main__':main()
