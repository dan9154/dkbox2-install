"""Opt-in cross-process write fence for menu, RPC and coordinator jobs.

No configuration means legacy behavior. A configured but unreadable cluster
fails closed. This lock does not stop VPN/DNS services or revoke operator keys.
"""
from contextlib import contextmanager
from functools import wraps
import os
from pathlib import Path


@contextmanager
def access(coordinator=False, exclusive=False):
    import cluster_menu
    if not cluster_menu.CONFIG.exists() and not cluster_menu.CONFIG.is_symlink():
        if exclusive:raise ValueError('Управление кластером не настроено')
        yield
        return
    import fcntl
    c=cluster_menu.settings()
    pending=Path(c['database']).parent/'native-handover.pending'
    if not exclusive and pending.exists():raise ValueError('Перенос управления ещё не завершён; запись временно закрыта')
    path=Path(c['database']).parent/'writers.lock'
    fd=os.open(path,os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600)
    try:
        try:fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('Есть выполняющаяся операция или открытый раздел управления; вернитесь в главное меню') from None
        state=cluster_menu.local(c,'status')
        if not exclusive and state['frozen']:raise ValueError('Перенос главной роли: изменения приостановлены')
        if coordinator and state['state']['primary']!=c['node']:raise ValueError('Общие изменения выполняются через текущую главную ноду')
        yield
    finally:os.close(fd)


def guarded(coordinator=False):
    def decorate(fn):
        @wraps(fn)
        def invoke(*args,**kwargs):
            with access(coordinator=coordinator):return fn(*args,**kwargs)
        return invoke
    return decorate
