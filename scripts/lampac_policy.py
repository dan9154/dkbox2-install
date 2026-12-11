"""Preserve access mode; minimize modules only for a public cover site."""
import copy

PLUGINS=('online','catalog','dlna','sync','timecode','tracks','transcoding',
         'jacred','sisi','torrserver','pirate_store','tmdbProxy','cubProxy',
         'dorama','backup','bookmark','watch_together')


def apply(config, modules, runtime=None):
    c=copy.deepcopy(config)
    closed=c.get('accsdb',{}).get('enable',(runtime or {}).get('accsdb',{}).get('enable',False))
    if not isinstance(closed,bool):raise ValueError('Lampac access mode must be an explicit boolean')
    c.setdefault('accsdb',{})['enable']=closed
    c['listen']={**c.get('listen',{}),'version':True,'ip':'127.0.0.1','port':9118,'localhost':'127.0.0.1'}
    if not closed:
        if 'LampaWeb' not in modules:raise ValueError('LampaWeb is not installed')
        metadata = c.get('LampaWeb',{}).get('initPlugins',{}).get('tmdbProxy') is True
        skipped = set(c.get('BaseModule',{}).get('SkipModules',[]))
        skipped.update(m for m in modules if m!='LampaWeb')
        if metadata:
            skipped.difference_update({'Proxy','TmdbProxy','CubProxy'})
        c.setdefault('BaseModule',{})['SkipModules']=sorted(skipped)
        flags=c.setdefault('LampaWeb',{}).setdefault('initPlugins',{})
        for key in set(flags)|set(PLUGINS):flags[key]=False
        if metadata:
            flags['tmdbProxy']=flags['cubProxy']=True
        # Core starts Playwright even when every provider module is skipped.
        # A static cover does not need a server-side browser.
        for browser in ('chromium', 'firefox'):
            c.setdefault(browser, {})['enable'] = False
    return c
