#!/usr/bin/env python3
"""Local Xray settings, validated by the installed core with persistent recovery."""
import argparse
import json
from pathlib import Path
import native_transaction as tx
from xray_settings import candidate,inventory


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['status','log-level','sniffing','mux'])
    p.add_argument('--tag');p.add_argument('--level');p.add_argument('--enabled',choices=['yes','no']);p.add_argument('--concurrency',type=int);a=p.parse_args()
    raw=Path(tx.TARGETS['xray'][0]).read_bytes();config=json.loads(raw)
    if a.action=='status':print(json.dumps(inventory(config),ensure_ascii=False));return
    if a.action in ('sniffing','mux') and a.enabled is None:raise ValueError('Explicit --enabled required')
    params={'tag':a.tag,'level':a.level,'enabled':a.enabled=='yes','concurrency':a.concurrency}
    print(json.dumps(tx.apply('xray',candidate(config,a.action,params),tx.digest(raw))))


if __name__=='__main__':main()
