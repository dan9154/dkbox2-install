"""Cheap no-op check; actual recovery still uses the coordinator's lock."""
import json
from pathlib import Path
import time

def due(base=Path('/var/lib/dkbox2/relay-management'),
        role=Path('/etc/dkbox2/management.json'), now=None):
    if json.loads(role.read_text()).get('role')!='primary':
        raise ValueError('Primary node required')
    now=time.time() if now is None else now
    for path in base.glob('*/state.json'):
        value=json.loads(path.read_text())
        if value['state'] not in ('committed','rolled_back','removed'):
            if value.get('deadline',0)<=now:return True
    return False
