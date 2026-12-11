#!/usr/bin/env python3
"""Native cascade YouTube switch with core validation, backup and recovery."""
import argparse
import json
import os
from pathlib import Path
import tempfile
import native_transaction as tx
from cascade_youtube import inventory,candidate,candidate_override
from node_config import load_node


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=['status','plan','set']);parser.add_argument('--mode',choices=['inherit','ru','relay']);parser.add_argument('--cascade');a=parser.parse_args()
    if os.geteuid()!=0:raise PermissionError('root required')
    node=load_node(required=True);region=node.get('routing_region','ru' if node['node']=='ru' else 'foreign')
    raw=Path(tx.TARGETS['xray'][0]).read_bytes();config=json.loads(raw)
    from subscription import load_catalog
    email_by_uuid={client['id']:client.get('email') for inbound in config.get('inbounds',[])
                   for client in inbound.get('settings',{}).get('clients',[]) if 'id' in client}
    profiles={email_by_uuid.get(profile.get('uuid')):name for name,profile in load_catalog(Path('/etc/dkbox-xray')).items()
              if email_by_uuid.get(profile.get('uuid'))}
    if a.action=='status':print(json.dumps(inventory(config,region,profiles)));return
    if a.action!='status' and not a.mode:raise ValueError('YouTube mode required')
    if a.cascade:
        updated=candidate_override(config,a.cascade,a.mode,region)
    else:
        if a.mode=='inherit':raise ValueError('Global YouTube mode cannot inherit')
        updated=candidate(config,a.mode,region)
    if a.action=='plan':
        with tempfile.TemporaryDirectory(prefix='dkbox-youtube-plan-') as tmp:
            path=Path(tmp)/'candidate.json';path.write_text(json.dumps(updated));path.chmod(0o600);tx.validate('xray',path)
        print(json.dumps({'before':inventory(config,region,profiles),'after':inventory(updated,region,profiles),'cascade':a.cascade,'changed':updated!=config,'core_validated':True,'xray_restart_required':updated!=config,'users_and_subscription_unchanged':True}));return
    print(json.dumps(tx.apply('xray',updated,tx.digest(raw))))


if __name__=='__main__':main()
