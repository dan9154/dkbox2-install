"""Durable node-side stage transaction, with trusted runtime callbacks.

This module does not expose raw configuration over SSH. The production adapter
must construct the candidate locally and hold the shared core lock throughout
prepare/apply/restore. Backups remain available after activation and acceptance.
"""
import json
import time
from pathlib import Path

from native_transaction import atomic, digest
from relay_model import operation as valid_operation


class StageStore:
    def __init__(self, root, target, node, validate, activate, healthy, clock=time.time):
        self.root, self.target = Path(root), Path(target)
        self.node, self.validate, self.activate, self.healthy, self.clock = node, validate, activate, healthy, clock

    def folder(self, operation):
        return self.root / valid_operation(operation)

    def read(self, operation):
        return json.loads((self.folder(operation) / 'state.json').read_bytes())

    def save(self, state):
        atomic(self.folder(state['operation']) / 'state.json', json.dumps(state).encode())

    def public(self, state, verified=False):
        return {'ok':True,**{k:state[k] for k in ('operation','node','state','before','after')}, 'verified':verified}

    def prepare(self, operation, expected, build):
        folder=self.folder(operation)
        if folder.exists():
            raise ValueError('Операция уже существует; получите её состояние')
        self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        for path in self.root.glob('*/state.json'):
            if json.loads(path.read_bytes())['state'] not in ('accepted','restored'):
                raise ValueError('Предыдущая ступень ожидает подтверждения или восстановления')
        raw=self.target.read_bytes()
        if digest(raw)!=expected:raise ValueError('Повторите предпросмотр: конфигурация изменилась')
        candidate=build(json.loads(raw))
        data=(json.dumps(candidate,ensure_ascii=False,indent=2)+'\n').encode()
        folder.mkdir(mode=0o700)
        atomic(folder/'before.json',raw)
        atomic(folder/'candidate.json',data)
        state={'operation':operation,'node':self.node,'state':'preparing',
               'before':digest(raw),'after':digest(data),'deadline':self.clock()+300,
               'files_started':False}
        self.save(state)
        self.validate(folder/'candidate.json')
        if self.target.read_bytes()!=raw:raise ValueError('Конфигурация изменилась во время проверки')
        state['state']='prepared';self.save(state)
        return self.public(state)

    def verify(self, operation):
        state=self.read(operation)
        if state['state'] not in ('active','accepted') or digest(self.target.read_bytes())!=state['after'] or not self.healthy():
            raise ValueError('Ступень не подтвердила применённую конфигурацию')
        return self.public(state,True)

    def apply(self, operation):
        state=self.read(operation)
        if state['state']=='active':return self.verify(operation)
        if state['state'] not in ('prepared','applying') or self.clock()>=state['deadline']:
            raise ValueError('Применение не разрешено или срок истёк')
        current=digest(self.target.read_bytes())
        if current not in (state['before'],state['after']):raise ValueError('Конфигурация изменена вне операции')
        data=(self.folder(operation)/'candidate.json').read_bytes()
        if digest(data)!=state['after']:raise ValueError('Повреждён подготовленный файл')
        self.validate(self.folder(operation)/'candidate.json')
        state.update(state='applying',files_started=True);self.save(state)
        atomic(self.target,data,self.target.stat())
        self.activate()
        if not self.healthy() or digest(self.target.read_bytes())!=state['after']:
            raise RuntimeError('Проверка после применения не прошла')
        if self.clock()>=state['deadline']:raise RuntimeError('Проверка превысила срок операции')
        state['state']='active';self.save(state)
        return self.public(state,True)

    def restore(self, operation, expected):
        folder=self.folder(operation)
        if not folder.exists():
            if set(expected)!={'before','after'} or digest(self.target.read_bytes())!=expected['before']:
                raise ValueError('Неподготовленная нода отличается от предпросмотра')
            # Durable cancellation tombstone prevents delayed prepare resurrecting
            # an operation whose original delivery was uncertain.
            self.root.mkdir(parents=True,mode=0o700,exist_ok=True);folder.mkdir(mode=0o700)
            state={'operation':operation,'node':self.node,'state':'restored',**expected}
            self.save(state);return self.public(state,True)
        state=self.read(operation)
        if any(state[k]!=expected[k] for k in ('before','after')):raise ValueError('Отпечатки относятся к другой операции')
        if state['state']=='restored':
            if digest(self.target.read_bytes())!=state['before']:raise ValueError('Состояние изменилось после отката')
            return self.public(state,True)
        if digest(self.target.read_bytes()) not in (state['before'],state['after']):
            raise ValueError('Чужие изменения: автоматический откат запрещён')
        raw=(folder/'before.json').read_bytes()
        if digest(raw)!=state['before']:raise ValueError('Повреждена резервная копия')
        self.validate(folder/'before.json')
        state['state']='restoring';self.save(state)
        if state.get('files_started'):
            atomic(self.target,raw,self.target.stat());self.activate()
            if not self.healthy():raise RuntimeError('Восстановленная служба не прошла проверку')
        if digest(self.target.read_bytes())!=state['before']:raise RuntimeError('Откат не подтверждён')
        state['state']='restored';self.save(state)
        return self.public(state,True)

    def accept(self, operation):
        self.verify(operation)
        state=self.read(operation);state['state']='accepted';self.save(state)
        return self.public(state,True)
