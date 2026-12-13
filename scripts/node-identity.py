#!/usr/bin/env python3
"""Public identity for pinned management-channel enrollment."""
import json
import subprocess
from pathlib import Path
from node_config import load_node

if __name__ == '__main__':
    node = load_node(required=True)
    management = json.loads(Path('/etc/dkbox2/management.json').read_text())
    interfaces = json.loads(subprocess.run(['ip', '-j', '-6', 'address', 'show', 'scope', 'global'],
                                          check=True, capture_output=True, text=True, timeout=10).stdout)
    ipv6 = sorted({a['local'] for interface in interfaces for a in interface.get('addr_info', []) if a.get('family') == 'inet6'})
    print(json.dumps({key: node[key] for key in ('node', 'ipv4', 'site', 'address')} |
        ({'dns_host': node['dns_host']} if node.get('dns_host') else {}) |
        ({'country_code':node['country_code']} if node.get('country_code') else {}) | {
        'role': management['role'], 'primary': management['primary'], 'backend': 'native-xray', 'ipv6': ipv6}))
