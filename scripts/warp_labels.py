"""Subscription cloud marker derived from applied local WARP and confirmed chain stages."""
import json
from pathlib import Path
import warp_profiles
from native_transaction import atomic
ROOT=Path('/etc/dkbox-xray')
def update(profile,downstream=None,*,prepared=None):
 warp_profiles.identifier(profile)
 if downstream is not None and type(downstream) is not bool:raise ValueError('Expected boolean')
 from connection_policy import load_catalog
 path=ROOT/(profile+'.json')
 if prepared is not None:
  from cluster_users import catalog_directory
  central=catalog_directory(ROOT)/(profile+'.json')
  if central.exists():path=central
  catalog=prepared
 else:catalog=load_catalog(ROOT)
 raw=path.read_bytes();data=json.loads(raw)
 if prepared is not None and (path.is_symlink() or data!=prepared[profile]):
  raise ValueError('Профиль изменился до сохранения отметки WARP')
 config=json.loads((ROOT/'server.json').read_bytes())
 local=warp_profiles.owned(config,profile,warp_profiles.identities(config,catalog,profile)) is not None
 if downstream is not None:data['warp_downstream']=downstream
 data['warp_enabled']=local or data.get('warp_downstream',False) is True
 if path.read_bytes()!=raw:raise ValueError('Profile changed during label update')
 if json.loads(raw)!=data:atomic(path,json.dumps(data,ensure_ascii=False,indent=2).encode(),path.stat())
 return {'ok':True,'enabled':data['warp_enabled']}
def entry(request):
 import chain_entry as c,connection_policy,warp_existing_entry as old
 if type(request['downstream']) is not bool:raise ValueError('Expected boolean')
 operation=__import__('relay_model').operation(request['operation'])
 if request['action']=='existing-warp-label':
  old.handle({'action':'existing-warp-status','operation':operation})
  profile=json.loads(old.metadata(operation).read_bytes())['profile']
 else:
  c.warp_action({'action':'warp-status','operation':operation})
  profile=connection_policy.profile_id(c.read(operation)['name'])
 return update(profile,request['downstream'])
