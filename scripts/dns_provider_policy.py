"""Edit the native DoH chain while retaining regional and transport fallbacks."""
import copy
import re


def order(document):
    plugins={p['tag']:p for p in document['plugins']}
    path=plugins['doh_path']['args']
    root=next(r['exec'][1:] for r in path if r.get('matches')=='!has_resp' and r.get('exec','').startswith('$') and r['exec']!='$recovery')
    visited=set()
    def walk(tag):
        if tag in visited:raise ValueError('Cyclic DNS chain')
        visited.add(tag);plugin=plugins[tag]
        if plugin['type']=='fallback' and re.fullmatch('fallback[0-9]+',tag):
            return walk(plugin['args']['primary'])+walk(plugin['args']['secondary'])
        if plugin['type']!='forward' or len(plugin['args']['upstreams'])!=1 or plugin['args']['upstreams'][0]['tag']!=tag:raise ValueError('Unknown DNS provider chain')
        return [tag]
    return walk(root),root,visited


def rebuild(document,names,new_source=None):
    result=copy.deepcopy(document);before,old_root,visited=order(result)
    if not 2<=len(names)<=16 or len(set(names))!=len(names):raise ValueError('Choose 2–16 distinct providers')
    by_tag={p['tag']:p for p in result['plugins']}
    if new_source:
        if new_source['tag'] in by_tag:raise ValueError('Provider tag already exists')
        by_tag[new_source['tag']]={'tag':new_source['tag'],'type':'forward','args':{'upstreams':[copy.deepcopy(new_source)]}}
    if any(n not in before and (not new_source or n!=new_source['tag']) for n in names):raise ValueError('Unknown provider')
    replacements=[by_tag[n] for n in names];current=names[0]
    for i,name in enumerate(names[1:],1):
        tag='fallback'+str(i)
        if tag in by_tag and tag not in visited:raise ValueError('Fallback tag collision')
        replacements.append({'tag':tag,'type':'fallback','args':{'primary':current,'secondary':name,'threshold':i*400,'always_standby':False}});current=tag
    found=0
    for plugin in result['plugins']:
        if plugin['tag'] in visited:continue
        if plugin['type']=='sequence':
            for rule in plugin['args']:
                if rule.get('exec')=='$'+old_root:rule['exec']='$'+current;found+=1
                elif rule.get('exec','').lstrip('$') in visited:raise ValueError('Provider used outside the known chain')
        if plugin['tag']=='recovery':
            plugin['args']['upstreams']=[copy.deepcopy(by_tag[n]['args']['upstreams'][0]) for n in names[1:]]
            plugin['args']['concurrent']=len(names)-1
    if found!=1:raise ValueError('Ambiguous DoH chain entry')
    result['plugins']=replacements+[p for p in result['plugins'] if p['tag'] not in visited]
    if order(result)[0]!=names:raise ValueError('DNS order verification failed')
    return result
