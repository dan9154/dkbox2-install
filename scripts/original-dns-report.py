#!/usr/bin/env python3
"""Read-only DNS report boundary used by the original DKBOX menu."""
import argparse
import os
import management_ui as native

def main():
    p=argparse.ArgumentParser();p.add_argument('section',choices=['own','system','xray']);p.add_argument('--probe',action='store_true');a=p.parse_args()
    node=os.getenv('DKBOX_MENU_REPORT_NODE') or None
    actions={'own':'dns-settings','system':'system-dns-status','xray':'xray-dns-status'}
    if a.probe and a.section=='own':native.rpc('dns-health-now',node=node)
    elif a.probe and a.section=='system':native.rpc('system-dns-probe',node=node)
    else:native.rpc(actions[a.section],node=node)

if __name__=='__main__':main()
