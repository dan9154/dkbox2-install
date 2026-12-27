"""Opt-in cross-process write fence for menu, RPC and coordinator jobs.

No configuration means legacy behavior. A configured but unreadable cluster
fails closed. This lock does not stop VPN/DNS services or revoke operator keys.
"""
from contextlib import contextmanager
from functools import wraps
import os
from pathlib import Path


class WriterBusy(ValueError):
    """Local advisory lock contention, before any write has been admitted."""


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
    path=Path(c['database']).parent/'writers.lock'
    fd=os.open(path,os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600)
    try:
        try:fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        except BlockingIOError:raise WriterBusy('Есть выполняющаяся операция или открытый раздел управления; вернитесь в главное меню') from None
        # A transfer may have left a pending marker just before we locked.
        # Only the exclusive recovery path can proceed in that situation.
        if not exclusive and (pending.exists() or pending.is_symlink()):raise ValueError('Перенос управления ещё не завершён; запись временно закрыта')
        if coordinator and not exclusive:
            from device_limits import edit_marker
            if edit_marker(c).exists() or edit_marker(c).is_symlink():
                raise ValueError('Идёт сверка прерванного изменения лимитов. Дождитесь подтверждения всех нод.')
        state=cluster_menu.local(c,'status')
        if not exclusive and state['frozen']:raise ValueError('Перенос главной роли: изменения приостановлены')
        if coordinator and state['state']['primary']!=c['node']:raise ValueError('Общие изменения выполняются через текущую главную ноду')
        if coordinator:
            from cluster_election import writer
            with writer(c,state['state']):yield
        else:yield
    finally:os.close(fd)


def guarded(coordinator=False):
    def decorate(fn):
        @wraps(fn)
        def invoke(*args,**kwargs):
            with access(coordinator=coordinator):return fn(*args,**kwargs)
        return invoke
    return decorate
