#!/usr/bin/env python3
"""Install only the retirement UI/read-only probe, preserving unrelated versions.

No service restarts, user changes, node detachments or SSH key changes.
Run from the reviewed checkout copied to a private staging directory.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import py_compile
import shutil
import subprocess
import tempfile
import time

NEW = ('node_retirement.py', 'node_retirement_menu.py', 'node_retirement_policy.py',
       'cluster_membership.py', 'cluster_rejoin.py', 'cluster_menu.py', 'cluster-peer.py',
       'cluster_transfer_rpc.py', 'cluster_election.py', 'ingress_seats.py',
       'node_retirement_cleanup.py', 'node_retirement_batch.py', 'dns_policy.py',
       'node_retirement_full.py','node_retirement_target.py','node_retirement_records.py','node_retirement_dns.py',
       'management_jobs.py','user_service_links.py','cloudflare_dns.py','manage-native-backups.py')
CONTROL = """    if action=='node-retirement-scan':
        fields('identity')
        from node_retirement import validate_identity
        identity=validate_identity(params['identity'])
        return ['python3',str(ROOT/'node_retirement.py'),'--identity',json.dumps(identity)],False
"""
UI = """        if selected=='@D':
            from node_retirement_menu import view
            view(sys.modules[__name__]);continue
"""


def once(text, old, new):
    if new in text:
        return text
    if text.count(old) != 1:
        raise ValueError('Версия меню отличается: требуется ручная сверка без перезаписи')
    return text.replace(old, new, 1)


def candidates(source, target):
    result = {name: (source / name).read_bytes() for name in NEW}
    # Retirement only needs the existing bounded Client.call API. Preserve
    # node-specific installer DNS changes when that client is already present.
    cloud=target/'cloudflare_dns.py'
    if cloud.exists():
        import ast
        raw=cloud.read_bytes();tree=ast.parse(raw)
        client=next((v for v in tree.body if isinstance(v,ast.ClassDef) and v.name=='Client'),None)
        method=next((v for v in client.body if isinstance(v,ast.FunctionDef) and v.name=='call'),None) if client else None
        if method is None or [a.arg for a in method.args.args][:3]!=['self','method','path']:
            raise ValueError('Установленный Cloudflare-клиент требует сверки API')
        result['cloudflare_dns.py']=raw
    control = (target / 'management_control.py').read_text()
    control = once(control, "    if action=='node-identity':", CONTROL + "    if action=='node-identity':")
    source_control=(source/'management_control.py').read_text()
    start=source_control.index("    if action=='node-retirement-target':")
    end=source_control.index("    if action=='node-retirement-scan':",start)
    # Replace our own versioned dispatcher, not append an unreachable duplicate.
    if "    if action=='node-cleanup':" in control:
        old_start=control.index("    if action=='node-retirement-target':") if "    if action=='node-retirement-target':" in control else control.index("    if action=='node-cleanup':")
        old_end=control.index("    if action=='node-retirement-scan':",old_start)
        control=control[:old_start]+source_control[start:end]+control[old_end:]
    else:
        control=once(control,"    if action=='node-retirement-scan':",source_control[start:end]+"    if action=='node-retirement-scan':")
    result['management_control.py']=control.encode()
    ui = (target / 'management_ui.py').read_text()
    ui = once(ui, "actions={'A':'Зарегистрировать ноду'}", "actions={'A':'Зарегистрировать ноду','D':'Вывод ноды и восстановление'}")
    ui = once(ui, "        if selected=='@A':\n", UI + "        if selected=='@A':\n")
    result['management_ui.py'] = ui.encode()
    identity = (target / 'node-identity.py').read_text()
    identity = once(identity, 'import json\n', 'import json\nimport subprocess\n')
    anchor = "    management = json.loads(Path('/etc/dkbox2/management.json').read_text())\n"
    extra = """    interfaces = json.loads(subprocess.run(['ip', '-j', '-6', 'address', 'show', 'scope', 'global'],
                                          check=True, capture_output=True, text=True, timeout=10).stdout)
    ipv6 = sorted({a['local'] for interface in interfaces for a in interface.get('addr_info', []) if a.get('family') == 'inet6'})
"""
    identity = once(identity, anchor, anchor + extra)
    identity = once(identity, "'backend': 'native-xray'}))", "'backend': 'native-xray', 'ipv6': ipv6}))")
    result['node-identity.py'] = identity.encode()
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise PermissionError('Требуется локальный администратор')
    target = Path('/opt/dkbox2/scripts')
    data = candidates(Path(__file__).resolve().parent, target)
    before = {name: (target / name).read_bytes() if (target / name).exists() else None for name in data}
    with tempfile.TemporaryDirectory() as temp:
        for name, raw in data.items():
            path = Path(temp) / name; path.write_bytes(raw)
            py_compile.compile(str(path), doraise=True)
    if not args.apply:
        print(json.dumps({'files': list(data), 'restarts': [], 'config_changes': []})); return
    archive = Path('/var/lib/dkbox2/node-retirement-install') / str(time.time_ns())
    archive.mkdir(parents=True, mode=0o700)
    for name, raw in before.items():
        if raw is not None:
            shutil.copy2(target / name, archive / name)
    import sys
    sys.path.insert(0, str(target))
    from native_transaction import atomic
    written = []
    try:
        for name, raw in data.items():
            path = target / name
            if (path.read_bytes() if path.exists() else None) != before[name]:
                raise ValueError('Код изменился параллельно; установка отменена')
            atomic(path, raw, path.stat() if path.exists() else None)
            written.append(name)
        subprocess.run(['python3', '-c', "import sys;sys.path.insert(0,'/opt/dkbox2/scripts');import management_control,node_retirement_menu;assert management_control.command('node-retirement-scan',{'identity':{'node':'test','ipv4':'192.0.2.1','site':'test.example','address':'test.example','ipv6':[]}})[1] is False"], check=True, capture_output=True, timeout=20)
    except BaseException:
        for name in reversed(written):
            path = target / name
            if path.read_bytes() == data[name]:
                if before[name] is None: path.unlink()
                else: shutil.copy2(archive / name, path)
        raise
    print(json.dumps({'installed': True, 'backup': str(archive), 'files': {n: hashlib.sha256(v).hexdigest() for n, v in data.items()}, 'restarts': []}))


if __name__ == '__main__': main()
