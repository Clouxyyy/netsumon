import json
import os
import sqlite3
from pathlib import Path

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
"""


def connect(path=DEFAULT_DB):
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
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


def _text(value):
    if value is None or value == "-":
        return ""
    return str(value)


def parse_conn(record):
    return (
        float(record.get("ts", 0) or 0),
        _text(record.get("uid")),
        _text(record.get("id.orig_h")),
        _text(record.get("id.resp_h")),
        _num(record.get("id.resp_p")),
        _text(record.get("proto")),
        _text(record.get("service")),
        float(record.get("duration", 0) or 0),
        _num(record.get("orig_bytes")),
        _num(record.get("resp_bytes")),
        _text(record.get("orig_l2_addr")),
    )


def parse_dns(record):
    return (
        float(record.get("ts", 0) or 0),
        _text(record.get("uid")),
        _text(record.get("id.orig_h")),
        _text(record.get("id.resp_h")),
        _text(record.get("query")),
        _text(record.get("qtype_name")),
        _text(record.get("rcode_name")),
    )


def ingest(conn, conn_path=None, dns_path=None):
    inserted = {"flows": 0, "dns": 0}
    if conn_path:
        with open(conn_path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                conn.execute("INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?)", parse_conn(json.loads(line)))
                inserted["flows"] += 1
    if dns_path:
        with open(dns_path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                conn.execute("INSERT INTO dns VALUES (?,?,?,?,?,?,?)", parse_dns(json.loads(line)))
                inserted["dns"] += 1
    conn.commit()
    return inserted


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
