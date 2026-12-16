"""Identity-preserving adoption of an existing one-hop/AUTO cascade.

Old outbounds remain for other profiles. Only selected account routes are
retargeted to a dedicated clone; user UUIDs, subscriptions and catalogue stay.
"""
import copy
import warp_profiles as profiles
import warp_cascade_policy as cascade

def describe(config,catalog,profile):
 emails=profiles.identities(config,catalog,profile)
 clean=copy.deepcopy(config);clean['routing']['rules']=[r for r in clean['routing']['rules'] if r.get('ruleTag')!=profiles.tag(profile)]
 route=cascade._route(clean,emails)
 rows,balancer,selected,identity=cascade._selected(clean,route)
 peers=[o['settings']['vnext'][0] for o in rows if o['protocol']=='vless']
 return {'profile':profile,'uuid':catalog[profile]['uuid'],'relay_uuid':identity,
         'addresses':sorted({p['address'] for p in peers}),
         'family':'auto' if balancer else 'single','accounts':len(emails),
         'choice':{'traffic':profiles.owned(config,profile,emails) or 'off','family':profiles.family(config,profile)}}

def bind(config,catalog,profile,offer):
 info=describe(config,catalog,profile)
 if offer.get('previous_uuid')!=info['relay_uuid'] or offer.get('previous_client',{}).get('id')!=info['relay_uuid']:
  raise ValueError('Выделенный доступ не связан с прежним выходом каскада')
 if offer['profile']['uuid']!=offer['client']['id']:
  raise ValueError('Несогласованный новый межсерверный доступ')
 emails=profiles.identities(config,catalog,profile)
 mode=profiles.owned(config,profile,emails) or 'off';family=profiles.family(config,profile)
 clean=profiles.candidate(config,catalog,profile,'off')
 synthetic={'inbounds':[{'tag':offer['inbound'],'protocol':'vless','settings':{'clients':[copy.deepcopy(offer['previous_client'])]}}],'outbounds':[{'tag':'direct','protocol':'freedom'}],'routing':{'rules':[]}}
 entry,_,receipt=cascade.prepare(clean,synthetic,catalog,profile,{'traffic':'off','family':'node'},{'traffic':'off','family':'node'},identity=offer['client']['id'])
 # A selected YouTube override must follow the cloned account route. Keeping
 # its old outbound would bypass the new isolated exit policy.
 route=cascade._route(entry,emails)
 key=route.get('ruleTag','')
 if not key.startswith('dkbox-managed-'):key=route.get('outboundTag') or route.get('balancerTag')
 for row in entry['routing']['rules']:
  if row.get('ruleTag','').startswith('dkbox-youtube-') and set(row.get('user',[]))==set(emails):
   row['ruleTag']='dkbox-youtube-'+key
   if row.get('outboundTag')!='direct':
    row.pop('outboundTag',None);row.pop('balancerTag',None)
    row.update({k:route[k] for k in ('outboundTag','balancerTag') if k in route})
 entry=profiles.candidate(entry,catalog,profile,mode,family)
 from warp_chain_model import entry_youtube,entry_youtube_status
 status=entry_youtube_status(entry,catalog,profile)
 # Preserve an explicitly chosen RU exit. The card exposes it and requires
 # an explicit route change before downstream WARP can be edited.
 if not (status.get('explicit') and status['policy']=='entry-direct'):
  entry=entry_youtube(entry,catalog,profile,managed_only=False)
 return entry,{'profile':profile,'uuid':info['uuid'],'private_tag':receipt['private_tag'],'relay_uuid':offer['client']['id']}
