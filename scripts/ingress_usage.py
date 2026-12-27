"""Offline accounting for verified client ingress. Never use relay/egress totals.

The caller supplies stable user IDs approved for this ingress and a source ID
unique to its node and Xray instance. This ledger is not a quota enforcer.
Use a single writer per database. Times and day boundaries are UTC.
"""
from datetime import datetime, timezone
import re


def initialize(db):
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS ingress_cursor(
            source TEXT, user_id TEXT, epoch TEXT, observed INTEGER,
            up INTEGER, down INTEGER, PRIMARY KEY(source,user_id)
        );
        CREATE TABLE IF NOT EXISTS ingress_day(
            user_id TEXT, day TEXT, source TEXT,
            up INTEGER NOT NULL, down INTEGER NOT NULL,
            first_at INTEGER, last_at INTEGER, gaps INTEGER NOT NULL,
            PRIMARY KEY(user_id,day,source)
        );
        CREATE TABLE IF NOT EXISTS ingress_boundary(
            user_id TEXT, source TEXT, first_at INTEGER, last_at INTEGER,
            up INTEGER, down INTEGER, PRIMARY KEY(user_id,source,last_at)
        );
    """)


def _counter(n):
    if not re.fullmatch(r"[0-9]{1,19}", str(n)) or int(n) >= 2**63:
        raise ValueError("Invalid byte counter")
    return int(n)


def date_utc(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).date().isoformat()


def ingest(db, source, allowed_users, sample):
    """Apply one complete ingress sample. A baseline contributes no bytes."""
    if (sample.get("status") != "available" or sample.get("scope") != "user-at-node"
            or sample.get("schema") != 1 or not source or not allowed_users
            or not re.fullmatch("[0-9a-f]{64}", sample.get("epoch", ""))):
        raise ValueError("Expected verified ingress measurements")
    epoch = sample["epoch"]
    instant = datetime.fromisoformat(sample["observedAt"].replace("Z", "+00:00"))
    if instant.tzinfo is None:
        raise ValueError("Expected timestamp with time zone")
    now = int(instant.timestamp())
    rows = {}
    dormant = set()
    for row in sample["clients"]:
        uid = row["userId"]
        if uid not in allowed_users:
            continue
        if uid in rows:
            raise ValueError("Duplicate user measurement")
        rows[uid] = (_counter(row["uplinkBytes"]), _counter(row["downlinkBytes"]))
        if row.get('dormant') is True:
            if rows[uid] != (0, 0):
                raise ValueError('Dormant client with nonzero counters')
            dormant.add(uid)
    if set(rows) != set(allowed_users):
        raise ValueError("Incomplete ingress sample")

    with db:
        db.execute("BEGIN IMMEDIATE")
        for uid, (up, down) in rows.items():
            previous = db.execute(
                "SELECT epoch, observed, up, down FROM ingress_cursor WHERE source=? AND user_id=?",
                (source, uid)).fetchone()
            if previous and now <= previous[1]:
                continue
            if uid in dormant:
                # A confirmed idle baseline can count the first session, but is
                # not a measured zero day. Never accept disappearing counters.
                if previous and previous[0] == epoch and (previous[2] or previous[3]):
                    raise ValueError("Counters disappeared within one process")
            elif previous:
                old_epoch, start, sent, received = previous
                # An exact midnight endpoint belongs to the interval just ended.
                # Retain unsplittable deltas separately. Never silently lose bytes
                # or attribute a whole cross-month interval to the new allowance.
                bucket = date_utc(now-1)
                reset = epoch != old_epoch or up < sent or down < received
                spans = date_utc(start) != bucket
                if spans and not reset:
                    db.execute("INSERT INTO ingress_boundary VALUES(?,?,?,?,?,?)",
                               (uid, source, start, now, up-sent, down-received))
                gap = int(reset or spans)
                db.execute("""
                    INSERT INTO ingress_day VALUES(?,?,?,?,?,?,?,?)
                    ON CONFLICT(user_id,day,source) DO UPDATE SET
                    up=up+excluded.up, down=down+excluded.down,
                    last_at=excluded.last_at, gaps=gaps+excluded.gaps
                    """, (uid, bucket, source, 0 if gap else up-sent, 0 if gap else down-received,
                          now if gap else start, now, gap))
            db.execute("INSERT OR REPLACE INTO ingress_cursor VALUES(?,?,?,?,?,?)",
                       (source, uid, epoch, now, up, down))


def monthly(db, uid, month, expected_sources):
    """Measured subtotals only. Absent days stay absent. Caller checks coverage."""
    if not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", month) or not expected_sources:
        raise ValueError("Expected month and ingress sources")
    days = {}
    for date, source, up, down, first, last, gaps in db.execute("""
            SELECT day, source, up, down, first_at, last_at, gaps FROM ingress_day
            WHERE user_id=? AND day BETWEEN ? AND ? ORDER BY day,source
            """, (uid, month+"-01", month+"-31")):
        if source not in expected_sources:
            continue
        days.setdefault(date, {})[source] = {
            "bytes": up+down if first < last else None, "first": first,
            "last": last, "gaps": gaps,
        }
    for date, measurements in days.items():
        covered = set(measurements) == set(expected_sources) and all(
            m["bytes"] is not None and not m["gaps"] for m in measurements.values())
        days[date] = {"measured": sum(m["bytes"] for m in measurements.values()) if covered else None,
                      "sources": measurements}
    return days


def boundaries(db, uid, month, expected_sources):
    """Return each pending interval once, flagged if it also touches another month."""
    if not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", month) or not expected_sources:
        raise ValueError("Expected month and ingress sources")
    intervals = []
    for source, start, end, up, down in db.execute(
            "SELECT source,first_at,last_at,up,down FROM ingress_boundary WHERE user_id=? ORDER BY last_at",
            (uid,)):
        first, last = date_utc(start)[:7], date_utc(end-1)[:7]
        if source in expected_sources and first <= month <= last:
            intervals.append({"source": source, "first": start, "last": end,
                              "bytes": up+down, "cross_month": first != last})
    return intervals
