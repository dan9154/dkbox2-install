"""Meter independent test cores only on the entry node, with a pinned inventory."""
import copy
import json
import os
from pathlib import Path
import sqlite3
from contextlib import closing

if __name__ == '__main__':
    import sys
    sys.path.insert(0,str(Path(__file__).resolve().parent))
import ingress_meter as meter

UNITS = {"dkbox-warp-interhop-tests.service":19671,"dkbox-warp-interhop-youtube.service":19672,"dkbox2-ondemand-t7.service":19673,"dkbox2-ondemand-t8.service":19838}
BASE = Path('/var/lib/dkbox2-ingress-observation')


def prepare(config, unit):
    cfg = copy.deepcopy(config)
    port = UNITS[unit]
    endpoint = '127.0.0.1:' + str(port)
    if any(str(i.get('port')) == str(port) for i in cfg['inbounds']):
        raise ValueError('Statistics port already in use')
    api = cfg.setdefault('api', {'tag':'ingress-stats','listen':endpoint,'services':[]})
    if api.get('listen') != endpoint:
        raise ValueError('Unexpected API endpoint')
    if 'StatsService' not in api['services']:
        api['services'].append('StatsService')
    cfg.setdefault('stats', {})
    cfg.setdefault('policy', {}).setdefault('levels', {}).setdefault('0', {}).update(
        statsUserUplink=True, statsUserDownlink=True)
    return cfg


def bind(unit, cfg, plan):
    if not plan or cfg != prepare(cfg, unit):
        raise ValueError('Incomplete auxiliary meter')
    return meter.bind(dict(cfg, api=dict(cfg['api'], listen=meter.ENDPOINT)), plan)


def manifests(base):
    seen = set()
    for name in ('approved.json','warp-tests.json'):
        file = base / name
        if file.exists():
            seen.update(json.loads(file.read_bytes())['plan'])
    entries = json.loads((base/'auxiliary.json').read_bytes())
    if not entries or set(entries) - UNITS.keys():
        raise ValueError('Unknown test core')
    for item in entries.values():
        if not item['plan'] or seen.intersection(item['plan']):
            raise ValueError('Overlapping meter identities')
        seen.update(item['plan'])
    return entries


def record(unit, row, base, usage):
    plan = row['plan']
    epoch, cfg = meter.running(unit)
    if meter.digest(json.dumps(cfg, sort_keys=True)) != row['config']:
        raise ValueError('Recheck test core configuration')
    data = meter._collect(plan, lambda: meter.running(unit), '127.0.0.1:'+str(UNITS[unit]),
                          lambda active, p: bind(unit, active, p))
    if meter.running(unit)[0] != epoch:
        raise ValueError('Test core changed')
    with closing(sqlite3.connect(base/'observed.db',timeout=3)) as db:
        usage.initialize(db)
        usage.ingest(db, unit, set(plan.values()), data)
    return data['observedPairs']


def main():
    import sys
    os.umask(0o077)
    sys.path.insert(0,str(BASE))
    import ingress_usage
    failures = []
    for unit, item in manifests(BASE).items():
        try:
            record(unit, item, BASE, ingress_usage)
        except Exception:
            failures.append(unit)
    if failures:
        raise SystemExit('Проверить сбор статистики для ' + ', '.join(failures))


if __name__ == '__main__':
    main()
