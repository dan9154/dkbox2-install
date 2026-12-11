"""Count DNS list matches without changing any DNS answer or route."""

import copy


def candidate(document):
    result = copy.deepcopy(document)
    plugins = result['plugins']
    by_tag = {p['tag']: p for p in plugins}
    if 'observe_ads' in by_tag or 'observe_ru' in by_tag:
        if not {'observe_ads', 'observe_ru'} <= by_tag.keys():
            raise ValueError('Incomplete DNS observation policy')
        main = by_tag['main']['args']
        dispatch = by_tag['geo_dispatch']['args']
        if (not any(rule.get('exec') == '$observe_ads' for rule in main)
                or not any(rule.get('exec') == '$observe_ru' for rule in dispatch)):
            raise ValueError('DNS observation counters are disconnected')
        return result
    if not {'main', 'geo_dispatch', 'geo_ads', 'geo_allow', 'geo_ru'} <= by_tag.keys():
        raise ValueError('DNS geo policy is not installed')
    ads = {'matches': ['qname $geo_ads', '!qname $geo_allow'], 'exec': 'reject NXDOMAIN'}
    ru = {'matches': 'qname $geo_ru', 'exec': '$ru_source_path'}
    main = by_tag['main']['args']
    dispatch = by_tag['geo_dispatch']['args']
    if ads not in main or ru not in dispatch:
        raise ValueError('DNS geo rules changed; inspect before adding counters')
    main.insert(main.index(ads), {'matches': copy.deepcopy(ads['matches']), 'exec': '$observe_ads'})
    dispatch.insert(dispatch.index(ru), {'matches': ru['matches'], 'exec': '$observe_ru'})
    plugins.extend([
        {'tag': 'observe_ads', 'type': 'metrics_collector', 'args': {'name': 'ads_list_match'}},
        {'tag': 'observe_ru', 'type': 'metrics_collector', 'args': {'name': 'ru_list_match'}},
    ])
    return result
