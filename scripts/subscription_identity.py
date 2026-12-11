"""Stable data group for fresh DynamicUser publishers; legacy nodes unchanged."""
def data_group():
    import grp
    try:return grp.getgrnam('dkbox2-subscription-data').gr_gid
    except KeyError:return grp.getgrnam('dkbox2-subscription').gr_gid
