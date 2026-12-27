"""One local, non-enforcing sample for a pinned, independently reviewed core."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
from contextlib import closing

if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import ingress_usage as usage
else:
    from . import ingress_usage as usage


def fingerprint(config):
    return hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()


def next_handler_config(config):
    """The isolated local API is the only permitted change during this migration."""
    api=config.get('api',{})
    services=api.get('services',[])
    if (api.get('listen')!='127.0.0.1:10095' or not isinstance(services,list)
            or 'StatsService' not in services or 'HandlerService' in services):
        raise ValueError('Unexpected local API')
    return dict(config,api=dict(api,services=services+['HandlerService']))


def stage_handler(manifest, epoch, current, expected):
    if (manifest['config']!=fingerprint(current) or not epoch
            or next_handler_config(current)!=expected):
        raise ValueError('Unverified handler transition')
    # Pin the next configuration immediately. Only the exact process already
    # running can still submit samples from the old config, never a later boot.
    return dict(manifest,config=fingerprint(expected),previous_handler_epoch=epoch)


def verify_config(manifest,epoch,config,warp=False):
    if fingerprint(config)==manifest['config']:return
    if (warp or not epoch or epoch!=manifest.get('previous_handler_epoch')
            or fingerprint(next_handler_config(config))!=manifest['config']):
        raise ValueError('Recheck ingress configuration')


def record(meter, directory, warp=False):
    manifest = json.loads((directory/('warp-tests.json' if warp else 'approved.json')).read_bytes())
    if warp:
        primary=json.loads((directory/'approved.json').read_bytes())
        if (manifest['source']!='warp-tests' or primary['source']==manifest['source']
                or set(primary['plan']) & set(manifest['plan'])):
            raise ValueError('Overlapping meter identities')
        meter=meter.WarpTestMeter
    plan = manifest['plan']
    epoch, config = meter.running()
    try:
        verify_config(manifest,epoch,config,warp)
    except ValueError:
        if warp:raise
        import ingress_transition
        manifest=ingress_transition.reconcile_projection(directory/'approved.json',manifest,epoch,config)
        verify_config(manifest,epoch,config)
    data = meter.collect(plan)
    if meter.running()[0] != epoch:
        raise ValueError('Process changed')
    with closing(sqlite3.connect(directory/'observed.db',timeout=1)) as db:
        usage.initialize(db)
        usage.ingest(db,manifest['source'],set(plan.values()),data)
        return {'observed_pairs': data['observedPairs'], 'approved': len(plan),
                'time': data['observedAt']}


if __name__ == '__main__':
    os.umask(0o077)
    directory = Path(__file__).resolve().parent
    try:
        import ingress_meter
        if sys.argv[1:] not in ([],['--warp-tests']):
            raise ValueError('Unsupported meter')
        print(json.dumps(record(ingress_meter,directory,bool(sys.argv[1:]))))
    except Exception:
        raise SystemExit('Сбор пропущен. Проверьте конфигурацию, карту входов и состояние Xray.') from None
