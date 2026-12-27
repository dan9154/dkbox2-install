#!/usr/bin/env python3
"""Refresh replicas inside a single coordinator writer reservation."""
import json
from cluster_menu import PublicationDeferred, settings, local, publish


def main():
    c=settings();state=local(c,'status')
    if state['frozen'] or state['state']['primary']!=c['node']:
        return {'published':False,'reason':'not-active-coordinator'}
    from cluster_users import recovery_needed,recover
    if recovery_needed():recover()
    try:
        results=publish(c,refresh=True)
    except PublicationDeferred:
        return {'published':False,'reason':'runtime-update-pending','retry':'next-timer'}
    return {'published':True,'confirmed':sum(ok for _,ok in results),'unconfirmed':[n for n,ok in results if not ok]}


if __name__=='__main__':
    try:
        from cluster_membership import transition
        with transition(periodic=True) as ready:
            result=main() if ready else {'published':False,'reason':'membership-change','retry':'next-timer'}
        print(json.dumps(result));raise SystemExit(1 if result.get('unconfirmed') else 0)
    except Exception:raise SystemExit('Синхронизация не завершена; секретные данные не записаны в журнал.') from None
