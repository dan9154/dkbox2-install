"""Observe DoT client IPs in Guard lists without altering resolution or bans."""

import copy

BASE = '/var/lib/dkbox2-dns/guard-lists'
CATEGORIES = ('threat', 'government', 'manual')


def candidate(document, base=BASE, record_path='/var/lib/dkbox2-dns/guard-dot-records.sqlite'):
    result = copy.deepcopy(document)
    plugins = result['plugins']
    tags = {item['tag']: item for item in plugins}
    if 'guard_dot_threat' in tags:
        if not all('guard_dot_' + name in tags for name in CATEGORIES):
            raise ValueError('Incomplete DoT observation policy')
        return result
    if 'dot_main' not in tags or 'dot' not in tags:
        raise ValueError('Public DoT is not configured')
    for name in CATEGORIES:
        plugins.extend([
            {'tag': 'guard_' + name + '_ip', 'type': 'ip_set',
             'args': {'files': [base + '/' + name + '.cidr']}},
            {'tag': 'guard_dot_' + name, 'type': 'metrics_collector',
             'args': {'name': 'guard_dot_' + name + '_match'}},
        ])
    plugins.append({'tag': 'guard_union_ip', 'type': 'ip_set',
                    'args': {'sets': ['guard_' + name + '_ip' for name in CATEGORIES]}})
    plugins.append({'tag': 'guard_dot_record', 'type': 'query_recorder',
                    'args': {'path': record_path,
                             'queue_size': 1024, 'batch_size': 64, 'memory_tail': 16,
                             'retention_days': 1, 'cleanup_interval_hours': 1}})
    dot_main = tags['dot_main']['args']
    dot_main[:0] = [
        {'matches': 'client_ip $guard_' + name + '_ip',
         'exec': '$guard_dot_' + name} for name in CATEGORIES
    ] + [{'matches': 'client_ip $guard_union_ip', 'exec': '$guard_dot_record'}]
    return result
