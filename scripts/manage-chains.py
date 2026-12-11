#!/usr/bin/env python3
"""Bounded primary-node CLI for multi-node chains."""
import argparse
import json
import os
import subprocess

import chain_management as chains


def require_recovery_timer():
    result = subprocess.run(['systemctl', 'is-active', '--quiet',
                             'dkbox2-chain-recovery.timer'], check=False)
    if result.returncode:
        raise RuntimeError('Таймер восстановления цепочек не включён; создание и удаление пока недоступны')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['list', 'create', 'accept', 'recover', 'remove', 'recover-due'])
    parser.add_argument('--node')
    parser.add_argument('--spec')
    parser.add_argument('--operation')
    parser.add_argument('--id')
    parser.add_argument('--external-tested', action='store_true')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise PermissionError('Primary root channel required')
    if json.loads(chains.relays.ROLE.read_text()).get('role') != 'primary':
        raise PermissionError('Only the primary node coordinates chains')
    if args.action == 'list':
        result = chains.inventory(args.node)
    elif args.action == 'create':
        require_recovery_timer()
        result = chains.create(json.loads(args.spec))
    elif args.action == 'accept':
        result = chains.accept(args.operation, args.external_tested)
    elif args.action == 'remove':
        require_recovery_timer()
        result = chains.remove(args.id)
    elif args.action == 'recover-due':
        result = chains.recover_due()
    else:
        with chains.relays.locked():
            result = chains.recover(args.operation)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
