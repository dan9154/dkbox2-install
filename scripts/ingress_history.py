"""Monotonic daily usage snapshots. Not a source of quota decisions.

Use one database per collector and a separate one for consolidated history.
The authenticated caller binds a node name to its snapshot. A fresh database on
a replacement VPS has a different origin, even when the name is reused.
"""
from datetime import date
import re
import uuid


def snapshot(local):
    """Only daily sums and opaque subscriber IDs leave the local ledger."""
    with local:
        local.execute("BEGIN IMMEDIATE")
        local.execute("""CREATE TABLE IF NOT EXISTS ingress_origin(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), instance TEXT NOT NULL)""")
        local.execute("INSERT OR IGNORE INTO ingress_origin VALUES(1,?)", (uuid.uuid4().hex,))
        origin, = local.execute("SELECT instance FROM ingress_origin WHERE singleton=1").fetchone()
        rows = local.execute("""SELECT user_id,day,source,up,down,first_at,last_at,gaps
                                FROM ingress_day ORDER BY user_id,day,source""").fetchall()
    return {"instance": origin, "days": [list(r) for r in rows]}


def initialize(history):
    history.executescript("""
        CREATE TABLE IF NOT EXISTS meters(
          instance TEXT PRIMARY KEY, node TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS measured(
          instance TEXT, user_id TEXT, day TEXT, source TEXT,
          up INTEGER NOT NULL, down INTEGER NOT NULL,
          first_at INTEGER NOT NULL, last_at INTEGER NOT NULL, gaps INTEGER NOT NULL,
          PRIMARY KEY(instance,user_id,day,source)
        );
    """)


def merge(history, node, packet):
    """Keep retired sources. Never add cumulative counters to themselves."""
    origin = packet['instance']
    if (not re.fullmatch('[a-z][a-z0-9-]{0,20}', node)
            or not re.fullmatch('[0-9a-f]{32}', origin)):
        raise ValueError('Invalid source')
    changed = 0
    with history:
        history.execute("BEGIN IMMEDIATE")
        history.execute("INSERT OR IGNORE INTO meters VALUES(?,?)", (origin,node))
        if history.execute("SELECT node FROM meters WHERE instance=?", (origin,)).fetchone()[0] != node:
            raise ValueError('A copied ledger cannot be counted under a different node')
        for uid,day,source,up,down,first,last,gaps in packet['days']:
            if (not re.fullmatch('[0-9a-f]{64}',uid)
                    or not re.fullmatch('[a-z0-9_./-]{1,100}',source)
                    or date.fromisoformat(day).isoformat()!=day
                    or any(type(v) is not int or v<0 or v>=2**63 for v in (up,down,first,last,gaps))
                    or first>last):
                raise ValueError('Bad daily sample')
            key = (origin,uid,day,source)
            old = history.execute("""SELECT up,down,first_at,last_at,gaps FROM measured
                    WHERE instance=? AND user_id=? AND day=? AND source=?""",key).fetchone()
            values = (up,down,first,last,gaps)
            if old:
                if last<old[3] or values==tuple(old):
                    continue
                if last==old[3] or first!=old[2] or up<old[0] or down<old[1] or gaps<old[4]:
                    raise ValueError('Conflicting snapshot')
            history.execute("INSERT OR REPLACE INTO measured VALUES(?,?,?,?,?,?,?,?,?)",key+values)
            changed += 1
    return changed


def month(history, uid, period):
    """Measured intervals only. This intentionally does not filter by today's members."""
    if not re.fullmatch(r'[0-9]{4}-(0[1-9]|1[0-2])',period):
        raise ValueError('Expected month')
    result = {}
    for day,up,down,first,last,gaps in history.execute(
            """SELECT day,up,down,first_at,last_at,gaps FROM measured
               WHERE user_id=? AND day BETWEEN ? AND ? ORDER BY day""",
            (uid,period+'-01',period+'-31')):
        row = result.setdefault(day,{'observed_bytes':None,'gaps':0})
        if first<last:
            row['observed_bytes'] = (row['observed_bytes'] or 0)+up+down
        row['gaps'] += gaps
    return result
