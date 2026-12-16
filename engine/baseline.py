import math
import time

from . import store


class BaselineFrozen(Exception):
    pass


def percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(pct / 100.0 * len(ordered)) - 1))
    return float(ordered[idx])


def is_frozen(conn):
    return store.get_meta(conn, "frozen") == "1"


def build(conn, freeze=False, force=False):
    """Learn per-(src, dst, port) upload stats and the known MAC list.

    Without ``freeze`` this is a preview that can be rebuilt at will. Once frozen,
    the baseline is the reference for detection and is only replaced with
    ``force``: re-freezing after the cards have run would absorb the attack
    traffic into "normal" and hide it.
    """
    if force and not freeze:
        raise ValueError("--force requires --freeze")
    if is_frozen(conn) and not force:
        raise BaselineFrozen(
            f"baseline already frozen at {store.get_meta(conn, 'frozen_at')}; "
            "pass --force to rebuild it (this learns every flow ingested so far)"
        )

    conn.execute("DELETE FROM baseline_stats")
    conn.execute("DELETE FROM known_macs")

    rows = conn.execute(
        "SELECT src_ip, dst_ip, dst_port, orig_bytes FROM flows"
    ).fetchall()

    groups = {}
    for src, dst, port, orig in rows:
        groups.setdefault((src, dst, port), []).append(int(orig or 0))

    for (src, dst, port), values in groups.items():
        mean = sum(values) / len(values)
        conn.execute(
            "INSERT INTO baseline_stats VALUES (?,?,?,?,?,?)",
            (src, dst, port, len(values), mean, percentile(values, 95)),
        )

    macs = conn.execute(
        "SELECT DISTINCT lower(src_mac) FROM flows WHERE src_mac IS NOT NULL AND src_mac <> ''"
    ).fetchall()
    for (mac,) in macs:
        conn.execute("INSERT OR IGNORE INTO known_macs VALUES (?)", (mac,))

    if freeze:
        # Everything up to the newest event seen now is learning data; detection
        # only looks at traffic after this point.
        last_ts = conn.execute(
            "SELECT max(ts) FROM (SELECT ts FROM flows UNION ALL SELECT ts FROM dns)"
        ).fetchone()[0] or 0.0
        store.set_meta(conn, "freeze_ts", repr(float(last_ts)))
        store.set_meta(conn, "frozen_at", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
        store.set_meta(conn, "frozen", "1")
    else:
        conn.execute("DELETE FROM meta WHERE key IN ('frozen', 'freeze_ts', 'frozen_at')")

    conn.commit()
    return {"pairs": len(groups), "macs": len(macs), "flows": len(rows)}
