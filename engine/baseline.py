import math

from . import store


def percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(pct / 100.0 * len(ordered)) - 1))
    return float(ordered[idx])


def build(conn):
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
        "SELECT DISTINCT src_mac FROM flows WHERE src_mac IS NOT NULL AND src_mac <> ''"
    ).fetchall()
    for (mac,) in macs:
        conn.execute("INSERT OR IGNORE INTO known_macs VALUES (?)", (mac,))

    conn.commit()
    store.set_meta(conn, "frozen", "1")
    return {"pairs": len(groups), "macs": len(macs)}


def is_frozen(conn):
    return store.get_meta(conn, "frozen") == "1"
