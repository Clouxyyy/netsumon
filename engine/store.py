import json
import os
import sqlite3
from pathlib import Path

from . import config

DEFAULT_DB = os.environ.get("NETSUMON_DB", str(Path(__file__).with_name("netsumon.sqlite")))

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    ts REAL,
    uid TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    dst_port INTEGER,
    proto TEXT,
    service TEXT,
    duration REAL,
    orig_bytes INTEGER,
    resp_bytes INTEGER,
    src_mac TEXT
);
CREATE TABLE IF NOT EXISTS dns (
    ts REAL,
    uid TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    query TEXT,
    qtype TEXT,
    rcode TEXT
);
CREATE TABLE IF NOT EXISTS baseline_stats (
    src_ip TEXT,
    dst_ip TEXT,
    dst_port INTEGER,
    n INTEGER,
    mean_orig REAL,
    p95_orig REAL,
    PRIMARY KEY (src_ip, dst_ip, dst_port)
);
CREATE TABLE IF NOT EXISTS known_macs (mac TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX IF NOT EXISTS idx_flows_pair ON flows (src_ip, dst_ip, dst_port, ts);
CREATE INDEX IF NOT EXISTS idx_dns_src ON dns (src_ip, ts);
-- Re-ingesting the same Zeek file must not duplicate rows. conn.log uid is unique
-- per connection; dns.log can log several queries under one uid. Empty uids are
-- stored as NULL, which SQLite never treats as a duplicate.
CREATE UNIQUE INDEX IF NOT EXISTS uq_flows_uid ON flows (uid);
CREATE UNIQUE INDEX IF NOT EXISTS uq_dns_event ON dns (uid, ts, query);
"""


def connect(path=DEFAULT_DB):
    conn = sqlite3.connect(path)
    try:
        conn.executescript(SCHEMA)
    except sqlite3.IntegrityError as exc:
        raise SystemExit(
            f"{path} already holds duplicate rows from an older engine version ({exc}); "
            "delete that file and ingest again"
        ) from exc
    return conn


def _num(value):
    if value is None or value == "-":
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return 0


def _float(value):
    if value is None or value == "-":
        return 0.0
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _text(value):
    if value is None or value == "-":
        return ""
    return str(value)


def _uid(value):
    return _text(value) or None


def parse_conn(record):
    return (
        _float(record.get("ts")),
        _uid(record.get("uid")),
        _text(record.get("id.orig_h")),
        _text(record.get("id.resp_h")),
        _num(record.get("id.resp_p")),
        _text(record.get("proto")),
        _text(record.get("service")),
        _float(record.get("duration")),
        _num(record.get("orig_bytes")),
        _num(record.get("resp_bytes")),
        _text(record.get("orig_l2_addr")),
    )


def parse_dns(record):
    return (
        _float(record.get("ts")),
        _uid(record.get("uid")),
        _text(record.get("id.orig_h")),
        _text(record.get("id.resp_h")),
        _text(record.get("query")),
        _text(record.get("qtype_name")),
        _text(record.get("rcode_name")),
    )


def _load(conn, path, sql, parse):
    inserted = skipped = ignored = 0
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            values = parse(json.loads(line))
            if values[2] in config.IGNORE_SRC_IPS:
                ignored += 1
                continue
            cursor = conn.execute(sql, values)
            if cursor.rowcount:
                inserted += 1
            else:
                skipped += 1
    return inserted, skipped, ignored


def ingest(conn, conn_path=None, dns_path=None):
    result = {"flows": 0, "dns": 0, "skipped": 0, "ignored": 0}
    if conn_path:
        added, dup, ign = _load(conn, conn_path,
                                "INSERT OR IGNORE INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                                parse_conn)
        result["flows"] += added
        result["skipped"] += dup
        result["ignored"] += ign
    if dns_path:
        added, dup, ign = _load(conn, dns_path,
                                "INSERT OR IGNORE INTO dns VALUES (?,?,?,?,?,?,?)",
                                parse_dns)
        result["dns"] += added
        result["skipped"] += dup
        result["ignored"] += ign
    conn.commit()
    return result


def reset(conn):
    for table in ("flows", "dns", "baseline_stats", "known_macs", "meta"):
        conn.execute(f"DELETE FROM {table}")
    conn.commit()


def set_meta(conn, key, value):
    conn.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, str(value)))
    conn.commit()


def get_meta(conn, key, default=None):
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else default
