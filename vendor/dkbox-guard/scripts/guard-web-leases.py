#!/usr/bin/env python3
"""Pure web-ban ownership planner. No filesystem, firewall or service changes.

One incident can match several rules. Each rule owns a separate lease; the
effective IP ban is their union. Repeated collection of the same evidence does
not renew a lease. Escalation counts completed incidents, not matching rules.
"""
import copy
import hashlib
import ipaddress
import json
import pathlib
import subprocess
import time


EXECUTOR = '/usr/local/sbin/dkbox-nginx-ban.py'


def active_report(engine, root, runtime_root=pathlib.Path('/etc/nginx/dkbox-web-guard')):
    """Read configured owners and their Nginx map, never infer a request probe.

    Include orphaned owners so an interrupted state commit cannot hide a ban.
    A map entry is local executor evidence, not an external HTTP acceptance test.
    """
    try:
        path = runtime_root/'managed.json'
        owners = json.loads(path.read_text(encoding='utf-8')) if path.is_file() else []
        if not isinstance(owners, list):
            raise ValueError('Invalid web owner state')
        state_path = root/'web-owned-state.json'
        state = engine.load_object(state_path) if state_path.is_file() else {}
        map_path = runtime_root/'blocked.map'
        mapped = {str(ipaddress.ip_address(line.split()[0])) for line in map_path.read_text().splitlines()
                  if line.strip() and not line.lstrip().startswith('#')} if map_path.is_file() else set()
        metadata = {(b['rule_id'], b['address'], b['expires_at']): b for b in state.get('leases', [])}
        interrupted = (root/'web-owned-pending.json').is_file() or (runtime_root/'pending.json').is_file()
        entries = []
        for owner in owners:
            address = str(ipaddress.ip_address(owner['address']))
            meta = metadata.get((owner['owner'], address, owner['expires_at']), {})
            entries.append({'target': str(ipaddress.ip_network(address)), 'decision': 'temporary-ban',
                'enforcement': 'applied' if address in mapped and not interrupted else 'not-applied',
                'origin': 'managed-web-rule', 'module': 'nginx-owned', 'scope': 'web-only',
                'rule_id': owner['owner'], 'rule_name': meta.get('rule_name', owner['owner']),
                'reason': owner['owner'], 'events': meta.get('events'),
                'repeat_number': meta.get('repeat_number'), 'evidence': meta.get('evidence', {}),
                'expires_at': engine.iso(engine.datetime.fromtimestamp(owner['expires_at'], engine.timezone.utc)),
                'expiry_pending': owner['expires_at'] <= engine.utc_now().timestamp(),
                'proof': 'nginx-map', 'metadata_available': bool(meta)})
        missing = any(b['expires_at'] > engine.utc_now().timestamp() and
                      not any(o['owner'] == b['rule_id'] and o['address'] == b['address'] and
                              o['expires_at'] == b['expires_at'] for o in owners)
                      for b in state.get('leases', []))
        error = ('Незавершённое применение веб-блокировок' if interrupted else
                 'Сохранённый веб-бан отсутствует у исполнителя' if missing else
                 'Владелец веб-бана отсутствует в карте Nginx' if any(e['enforcement'] != 'applied' for e in entries) else '')
        audit_path = runtime_root/'expiry-history.json'
        audit = json.loads(audit_path.read_text(encoding='utf-8')) if audit_path.is_file() else []
        if not isinstance(audit, list): raise ValueError('Invalid web expiry history')
        return {'active': entries, 'error': error, 'proof': 'nginx-map', 'history': audit[-2000:]}
    except (OSError, ValueError, KeyError, TypeError) as error:
        return {'active': [], 'error': 'Не удалось сверить веб-блокировки: '+str(error)}


def release_plan(previous, owners, fail2ban_addresses, *, address, rule_id, now):
    """Pure preview of one owner's removal; never releases another mechanism.

    Applying this requires an independently recoverable transaction. Callers
    must recompute the plan under the mutation lock and compare plan_id.
    """
    address = str(ipaddress.ip_address(address))
    state = copy.deepcopy(previous)
    leases = state.get('leases', [])
    expected = {(r['rule_id'], str(ipaddress.ip_address(r['address'])), r['expires_at'])
                for r in leases if r['expires_at'] > now}
    actual = {(r['owner'], str(ipaddress.ip_address(r['address'])), r['expires_at'])
              for r in owners if r['expires_at'] > now}
    if expected != actual:
        raise ValueError('Состояние Guard и исполнителя отличается; сначала нужна сверка')
    selected = [r for r in leases if r['rule_id'] == rule_id and r['address'] == address and r['expires_at'] > now]
    if len(selected) != 1:
        raise ValueError('Действующее основание блокировки не найдено однозначно')
    selected = selected[0]
    state['leases'] = [r for r in leases if r['lease_id'] != selected['lease_id']]
    for row in state.get('history', []):
        if row['lease_id'] == selected['lease_id']:
            row['ended_at'] = now
    # Do not re-ban using requests already present at the operator's decision.
    key = rule_id + '|' + address
    state.setdefault('watermarks', {})[key] = max(now, state['watermarks'].get(key, 0))
    remaining = [r for r in state['leases'] if r['address'] == address and r['expires_at'] > now]
    f2b = address in {str(ipaddress.ip_address(value)) for value in fail2ban_addresses}
    identity = {'state': previous, 'owners': sorted(owners, key=lambda r: (r['owner'], r['address'], r['expires_at'])),
                'fail2ban': sorted(fail2ban_addresses), 'lease_id': selected['lease_id']}
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:24]
    return {'operation': 'release-web-owner', 'plan_id': digest, 'address': address,
            'rule_id': rule_id, 'selected': copy.deepcopy(selected), 'state': state,
            'remaining_rule_ids': sorted(r['rule_id'] for r in remaining),
            'fail2ban_remains': f2b, 'web_remains_blocked': bool(remaining) or f2b,
            'scope': 'web-only', 'other_rules_preserved': True,
            'can_apply_safely': False,
            'limitation': 'Предварительный план: независимый откат снятия ещё не реализован'}


def execute(leases):
    payload = [{'owner': item['rule_id'], 'address': item['address'], 'expires_at': item['expires_at']}
               for item in leases]
    result = subprocess.run([EXECUTOR, 'sync-managed'], input=json.dumps(payload),
                            text=True, capture_output=True, check=True, timeout=90)
    confirmed = json.loads(result.stdout)
    if not {item['address'] for item in leases if item['expires_at'] > time.time()}.issubset(set(confirmed['addresses'])):
        raise RuntimeError('Nginx did not confirm the managed web-ban map')
    return confirmed


def reconcile(engine, policy, root, config, rows, executor=execute):
    """Opt-in collector adapter; caller holds Guard's mutation lock.

    A write-ahead plan survives interruption between Nginx apply and Guard
    state commit. On failure we leave it pending, never report success or
    consume evidence. Recovery retries exactly the same plan first.
    """
    for path in (root/'web-release-transactions').glob('*.json'):
        transaction = engine.load_object(path)
        if not (transaction.get('committed') or transaction.get('rolled_back')):
            return {'pending_transaction': True, 'submitted': 0, 'released_owners': 0,
                    'observed': 0, 'executor': 'owned-nginx-v1', 'scope': 'web-only',
                    'reason': 'Незавершённое ручное снятие; ожидается независимый откат'}
    target, pending = root/'web-owned-state.json', root/'web-owned-pending.json'

    def commit(transaction):
        executor(transaction['state']['leases'])
        engine.atomic_json(target, transaction['state'])
        history = root/'decision-history.jsonl'
        existing = {row.get('web_decision_id') for row in engine.read_jsonl(history)} if history.is_file() else set()
        records = []
        for decision in transaction['decisions']:
            identity = decision['lease_id'] + '|' + decision['decision']
            if identity in existing:
                continue
            records.append({**decision, 'web_decision_id': identity,
                'timestamp': engine.iso(), 'remote_ip': decision['address'],
                'target': str(ipaddress.ip_network(decision['address'])),
                'created_at': engine.iso(engine.datetime.fromtimestamp(decision['created_at'], engine.timezone.utc)),
                'expires_at': engine.iso(engine.datetime.fromtimestamp(decision['expires_at'], engine.timezone.utc)),
                'origin': 'managed-web-rule', 'enforcement': 'applied',
                'reason': decision.get('reason', decision['rule_id']),
                'decision': 'temporary-ban' if decision['decision'] == 'assign-owner' else 'automatic-unban'})
        if records:
            engine.append_jsonl(history, records)
        pending.unlink(missing_ok=True)

    now = engine.utc_now().timestamp()
    protected = [*policy['trusted']['allow_cidrs'], *policy['trusted']['management_cidrs'],
                 *policy['inline_lists']['allow_cidrs'],
                 *engine.local_node_addresses(), *engine.active_ssh_peers()]
    # F2B exceptions also protect Guard-owned web bans. Unknown hostnames fail
    # closed rather than silently dropping an operator's exception.
    ignored = engine.f2b_command('get', engine.WEB_JAIL, 'ignoreip')
    for line in ignored.splitlines()[1:]:
        value = line.strip().lstrip('|`+- ').strip()
        if value:
            protected.append(str(ipaddress.ip_network(value, strict=False)))
    checked = engine.protection_configuration(engine.fail2ban_report(), engine.WEB_JAIL, 'web-only')
    if checked['state'] != 'configured':
        raise RuntimeError('Web-only execution scope not confirmed: ' + checked.get('reason', 'unknown'))
    rules = copy.deepcopy([r for r in config['rules'] if r.get('scope') == 'web'])
    for rule in rules:
        rule['enabled_at'] = engine.parse_timestamp(rule['enabled_at']).timestamp()
    enabled = policy['mode'] == 'enforce' and engine.module_modes(policy)['web_scanners'] != 'off'
    if pending.is_file():
        interrupted = engine.load_object(pending)
        recovered = plan(interrupted['state'], rules, [], now=now, enabled=enabled, trusted=protected)
        alive = {item['lease_id'] for item in recovered['state']['leases']}
        recovered['decisions'] = [item for item in interrupted['decisions']
                                  if item['decision'] != 'assign-owner' or item['lease_id'] in alive] + recovered['decisions']
        engine.atomic_json(pending, recovered)
        commit(recovered)
    previous = engine.load_object(target) if target.is_file() else {}
    enabled_sources = {s['id'] for s in policy['lists']['sources'] if s.get('enabled', True)}
    sources = [(s['id'], engine.network_index(s['cidrs'])) for s in engine.load_active_sources(root)
               if s['id'] in enabled_sources and s['module'] in engine.REPUTATION_MODULES
               and engine.module_modes(policy)[s['module']] != 'off']
    events = []
    for row in rows:
        if row.get('kind') not in {'http', 'scanner', 'bot'}:
            continue
        try:
            address = ipaddress.ip_address(row['remote_ip'])
            stamp = engine.parse_timestamp(row['timestamp']).timestamp()
        except (KeyError, ValueError, TypeError):
            continue
        matches = [name for name, index in sources if engine.indexed_contains(address, index)]
        events.append({'address': str(address), 'timestamp': stamp,
                       'service': row.get('service'), 'category': engine.web_probe_category(row),
                       'path': row.get('path'), 'method': row.get('method'), 'list_matches': matches})
    candidates = detect(previous, rules, events, now=now)
    result = plan(previous, rules, candidates, now=now,
                  enabled=enabled,
                  trusted=protected)
    # Expiry and rule removal are reconciled even without new candidates.
    engine.atomic_json(pending, result)
    commit(result)
    return {'submitted': sum(r['decision'] == 'assign-owner' for r in result['decisions']),
            'released_owners': sum(r['decision'] == 'release-owner' for r in result['decisions']),
            'observed': sum(rule['mode'] == 'observe' for c in candidates for rule in rules if rule['id'] == c['rule_id']),
            'executor': 'owned-nginx-v1', 'scope': 'web-only', 'active': result['state']['leases']}


def detect(previous, rules, events, *, now):
    """Evaluate normalized web evidence, not arbitrary raw access log strings.

    Each event supplies address, timestamp (epoch), category, service, path,
    method and list_matches (already checked against enabled current sources).
    Returning candidates does not assign or extend any ban.
    """
    grouped = {}
    seen = set()
    for event in events:
        if event.get('service') not in {'public-web', 'panel'}:
            continue
        address = str(ipaddress.ip_address(event['address']))
        stamp = event['timestamp']
        identity = (address, stamp, event.get('path'), event.get('method'))
        if stamp > now or identity in seen:
            continue
        seen.add(identity)
        grouped.setdefault(address, []).append(event)
    result = []
    categories = {'web-probe', 'exchange-probe', 'exploit-attempt'}
    for address, rows in grouped.items():
        previous_end = max((r.get('ended_at', r['expires_at']) for r in previous.get('history', [])
                            if r['address'] == address and r.get('ended_at', r['expires_at']) <= now), default=0)
        blocked_intervals = [(r['created_at'], r.get('ended_at', r['expires_at']))
                             for r in previous.get('history', []) if r['address'] == address]
        for rule in rules:
            if rule.get('mode') == 'off' or rule.get('retired'):
                continue
            kind = rule.get('template', rule['id'])
            lower = max(now-rule['window_seconds'], rule['enabled_at'], previous_end)
            matching = []
            for event in rows:
                if event['timestamp'] < lower or event['timestamp'] <= previous_end:
                    continue
                if any(start <= event['timestamp'] < end for start, end in blocked_intervals):
                    continue  # Requests during a ban must not renew its timer.
                if kind == 'web-list-access':
                    matches = bool(event.get('list_matches'))
                else:
                    matches = event.get('category') in categories if kind in {
                        'web-threat', 'web-threat-day', 'web-slow-day', 'web-scanner-fast'} else event.get('category') == kind
                    if kind in {'web-threat', 'web-threat-day'}:
                        matches = matches and bool(event.get('list_matches'))
                if matches:
                    matching.append(event)
            if len(matching) >= rule['events']:
                result.append({'rule_id': rule['id'], 'address': address,
                               'newest': max(e['timestamp'] for e in matching), 'events': len(matching),
                               'evidence': {'paths': sorted({str(e.get('path', '')) for e in matching})[:5],
                                            'lists': sorted({source for e in matching for source in e.get('list_matches', [])})}})
    return result


def plan(previous, rules, candidates, *, now, enabled=True, trusted=()):
    """Candidates contain rule_id, address, newest, events and evidence.

    Epoch times are used only inside this planner. Detection must supply only
    verified, deduplicated matching events. Execution and committing this plan
    are separate operations; failed execution must not consume the watermarks.
    """
    state = copy.deepcopy(previous)
    state.setdefault('leases', [])
    state.setdefault('history', [])
    state.setdefault('watermarks', {})
    allowed = [ipaddress.ip_network(value, strict=False) for value in trusted]
    rule_map = {rule['id']: rule for rule in rules}
    decisions, retained = [], []
    for lease in state['leases']:
        address = ipaddress.ip_address(lease['address'])
        rule = rule_map.get(lease['rule_id'], {})
        reason = ('expired' if lease['expires_at'] <= now else
                  'trusted' if any(address in net for net in allowed) else
                  'protection-disabled' if not enabled else
                  'rule-disabled' if rule.get('mode') != 'block' or rule.get('retired') else None)
        if reason:
            decisions.append({**lease, 'decision': 'release-owner', 'reason': reason})
            # Keep evidence/repeat history but end this owner's live interval.
            for record in state['history']:
                if record['lease_id'] == lease['lease_id']:
                    record['ended_at'] = min(now, lease['expires_at'])
        else:
            retained.append(lease)
    state['leases'] = retained
    state['history'] = [item for item in state['history']
                        if item.get('ended_at', item['expires_at']) > now - 30 * 86400]

    # Snapshot before this batch: several matches in one collection are one
    # incident, and therefore cannot escalate each other.
    prior_history = copy.deepcopy(state['history'])
    grouped = {}
    for candidate in candidates:
        address = str(ipaddress.ip_address(candidate['address']))
        rule = rule_map.get(candidate['rule_id'])
        if not enabled or not rule or rule.get('mode') != 'block' or rule.get('retired'):
            continue
        if any(ipaddress.ip_address(address) in net for net in allowed):
            continue
        stamp = candidate['newest']
        key = rule['id'] + '|' + address
        if stamp > now or stamp <= state['watermarks'].get(key, 0):
            continue
        grouped.setdefault(address, []).append((candidate, rule, key))

    for address, entries in grouped.items():
        ongoing = next((lease for lease in state['leases'] if lease['address'] == address), None)
        completed_records = [item for item in prior_history
                             if item['address'] == address and item.get('ended_at', item['expires_at']) <= now]
        completed = {item['incident_id'] for item in completed_records}
        incident_id = ongoing['incident_id'] if ongoing else f'{address}|{now}'
        previous_step = max([len(completed), *(item.get('repeat_number', 0) for item in completed_records)])
        repeat_number = ongoing['repeat_number'] if ongoing else previous_step + 1
        previous_end = max((item.get('ended_at', item['expires_at']) for item in prior_history
                            if item['address'] == address and item.get('ended_at', item['expires_at']) <= now), default=0)
        for candidate, rule, key in entries:
            state['watermarks'][key] = candidate['newest']
            if candidate['newest'] <= previous_end:
                continue  # Old evidence must never re-ban after expiry/release.
            if any(lease['address'] == address and lease['rule_id'] == rule['id'] for lease in state['leases']):
                continue  # New requests during a live lease do not extend it.
            steps = [rule['seconds'], *rule.get('repeat_seconds', [])]
            if any(type(value) is not int or not 1 <= value <= 2592000 for value in steps) or steps != sorted(steps):
                raise ValueError('Invalid web-ban duration ladder')
            duration = steps[min(repeat_number - 1, len(steps) - 1)]
            lease = {'lease_id': key + '|' + str(now), 'incident_id': incident_id,
                     'address': address, 'rule_id': rule['id'], 'rule_name': rule.get('name', rule['id']),
                     'created_at': now, 'expires_at': now + duration,
                     'duration_seconds': duration, 'repeat_number': repeat_number,
                     'events': candidate['events'], 'evidence': candidate.get('evidence', {}),
                     'scope': 'web-only'}
            state['leases'].append(lease)
            state['history'].append(copy.deepcopy(lease))
            decisions.append({**lease, 'decision': 'assign-owner'})
    state['watermarks'] = {key: value for key, value in state['watermarks'].items() if value > now - 30 * 86400}
    effective = {}
    for lease in state['leases']:
        effective[lease['address']] = max(effective.get(lease['address'], 0), lease['expires_at'])
    return {'state': state, 'decisions': decisions, 'effective': effective}
