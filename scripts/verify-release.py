#!/usr/bin/env python3
"""Verify/stage an update; applying changes is deliberately a separate operation."""
import argparse
import json
from pathlib import Path
from release_bundle import stage


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('archive','manifest','signature','trusted-key','output'):p.add_argument('--'+arg,type=Path,required=True)
    p.add_argument('--minimum-sequence',type=int,default=0)
    a=p.parse_args()
    print(json.dumps(stage(a.archive,a.manifest,a.signature,a.trusted_key,a.output,a.minimum_sequence)))


if __name__=='__main__':main()
