"""Continuous engine runtime: ingest -> baseline -> detect -> alerts.jsonl.

Runs inside the `engine` container (management zone). It re-reads the Zeek logs
whenever they grow; re-ingesting is safe because `flows.uid` and
`dns(uid, ts, query)` are unique, so duplicates are skipped.

Detection only starts after `baseline --freeze`; the alerts file is append-only
and every alert is written once (deduplicated across restarts).

Usage:
    python3 -m engine.watch --logs /logs --db /data/netsumon.sqlite \
        --alerts /data/alerts.jsonl --interval 10 --enrich
"""
import argparse
import glob
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

from . import baseline, detect, store


def _files(logs):
    """Every conn/dns log Zeek has produced so far, current and rotated."""
    patterns = ("conn.*.log", "dns.*.log", "conn.log", "dns.log")
    found = set()
    for pattern in patterns:
        found.update(glob.glob(os.path.join(logs, pattern)))
    return sorted(found)


def _split(paths):
    conn = [p for p in paths if os.path.basename(p).startswith("conn")]
    dns = [p for p in paths if os.path.basename(p).startswith("dns")]
    return conn, dns


def _load_enricher(path):
    """Import threat-intel/enrich.py by path; it is a script, not a package."""
    if not path or not os.path.exists(path):
        return None
    spec = importlib.util.spec_from_file_location("netsumon_enrich", path)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # enrichment must never stop detection
        print(f"enrich disabled: {exc}", file=sys.stderr)
        return None
    return getattr(module, "enrich", None)


def _alert_key(alert):
    bucket = int(float(alert["ts"]) // 900)
    return f"{alert['rule']}|{alert['src']}|{alert['dst']}|{bucket}"


def _known_alerts(path):
    keys = set()
    if not os.path.exists(path):
        return keys
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                keys.add(_alert_key(json.loads(line)))
            except (ValueError, KeyError):
                continue
    return keys


def cycle(conn, logs, alerts_path, seen, enrich=None):
    """One pass: ingest new bytes, detect if frozen, append new alerts."""
    paths = _files(logs)
    conn_paths, dns_paths = _split(paths)

    result = {"flows": 0, "dns": 0, "skipped": 0, "ignored": 0}
    for path in conn_paths:
        part = store.ingest(conn, conn_path=path)
        for key in result:
            result[key] += part[key]
    for path in dns_paths:
        part = store.ingest(conn, dns_path=path)
        for key in result:
            result[key] += part[key]

    written = 0
    if result["flows"] or result["dns"]:
        print(f"ingest flows={result['flows']} dns={result['dns']} "
              f"skipped={result['skipped']} ignored={result['ignored']}", flush=True)

    if baseline.is_frozen(conn):
        for alert in detect.run(conn):
            key = _alert_key(alert)
            if key in seen:
                continue
            seen.add(key)
            if enrich is not None:
                try:
                    alert["threat_intel"] = enrich(alert["dst"])
                except Exception as exc:
                    alert["threat_intel"] = {"ok": False, "reason": str(exc)}
                # Threat intel yang menyatakan tujuan benar-benar berbahaya
                # menaikkan severity ke critical — bukti eksternal, bukan
                # sekadar besaran trafik.
                ti = alert.get("threat_intel") or {}
                if isinstance(ti, dict) and ti.get("malicious"):
                    alert["severity"] = "critical"
            with open(alerts_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(alert) + "\n")
            written += 1
            print(f"alert {alert['rule']:<13} {alert['src']} -> "
                  f"{alert['dst']}:{alert['dst_port']} [{alert['attck']}]", flush=True)

    return written


def main(argv=None):
    parser = argparse.ArgumentParser(prog="engine.watch")
    parser.add_argument("--logs", default=os.environ.get("NETSUMON_LOGS", "/logs"))
    parser.add_argument("--db", default=store.DEFAULT_DB)
    parser.add_argument("--alerts", default=os.environ.get(
        "NETSUMON_ALERTS", "/data/alerts.jsonl"))
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--enrich", action="store_true",
                        help="enrich dst IPs with threat-intel/enrich.py")
    parser.add_argument("--once", action="store_true", help="run a single cycle")
    args = parser.parse_args(argv)

    os.makedirs(os.path.dirname(args.alerts) or ".", exist_ok=True)
    conn = store.connect(args.db)
    seen = _known_alerts(args.alerts)
    enrich = _load_enricher(os.environ.get(
        "NETSUMON_ENRICH", "/app/threat-intel/enrich.py")) if args.enrich else None

    print(f"engine.watch logs={args.logs} db={args.db} alerts={args.alerts} "
          f"enrich={'on' if enrich else 'off'} frozen={baseline.is_frozen(conn)}",
          flush=True)

    while True:
        try:
            cycle(conn, args.logs, args.alerts, seen, enrich)
        except Exception as exc:  # keep the loop alive; a bad line must not stop it
            print(f"cycle error: {exc}", file=sys.stderr, flush=True)
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())