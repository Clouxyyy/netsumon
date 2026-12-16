#!/usr/bin/env python3
"""Validate alerts.jsonl against schema/alert.schema.json (stdlib only).

Usage:
    python3 tools/validate_alerts.py alerts.jsonl
    python3 tools/validate_alerts.py alerts.jsonl --final   # triage must not be pending
"""
import argparse
import json
import re
import sys
from pathlib import Path

RULES = {"night_upload", "dns_smuggling", "beaconing", "new_device"}
SEVERITIES = {"low", "medium", "high", "critical"}
TRIAGE = {"pending", "true_positive", "false_positive", "benign_but_expected"}
TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+07:00$")
ATTCK_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
REQUIRED = {
    "rule", "ts", "time", "src", "dst", "dst_port",
    "severity", "attck", "detail", "triage", "threat_intel",
}


def check(alert):
    errors = []
    if not isinstance(alert, dict):
        return ["alert is not an object"]
    missing = REQUIRED - set(alert)
    extra = set(alert) - REQUIRED
    if missing:
        errors.append(f"missing fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if alert.get("rule") not in RULES:
        errors.append(f"rule invalid: {alert.get('rule')!r}")
    if not isinstance(alert.get("ts"), (int, float)) or alert.get("ts", 0) < 0:
        errors.append("ts must be a non-negative number")
    if not TIME_RE.match(str(alert.get("time", ""))):
        errors.append("time must be ISO 8601 with +07:00")
    for field in ("src", "dst", "detail"):
        if not isinstance(alert.get(field), str) or not alert.get(field):
            errors.append(f"{field} must be a non-empty string")
    port = alert.get("dst_port")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        errors.append("dst_port must be an integer 0-65535")
    if alert.get("severity") not in SEVERITIES:
        errors.append(f"severity invalid: {alert.get('severity')!r}")
    if not ATTCK_RE.match(str(alert.get("attck", ""))):
        errors.append(f"attck invalid: {alert.get('attck')!r}")
    if alert.get("triage") not in TRIAGE:
        errors.append(f"triage invalid: {alert.get('triage')!r}")
    ti = alert.get("threat_intel")
    if ti is not None:
        if not isinstance(ti, dict):
            errors.append("threat_intel must be null or an object")
        else:
            for field in ("ip", "checked_at", "results", "malicious"):
                if field not in ti:
                    errors.append(f"threat_intel missing {field}")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--final", action="store_true",
                        help="reject alerts whose triage is still pending")
    args = parser.parse_args(argv)

    total = failed = 0
    with args.path.open(encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            total += 1
            try:
                alert = json.loads(line)
            except json.JSONDecodeError as exc:
                failed += 1
                print(f"{args.path}:{lineno}: invalid JSON: {exc}")
                continue
            errors = check(alert)
            if args.final and alert.get("triage") == "pending":
                errors.append("triage is still pending")
            if errors:
                failed += 1
                print(f"{args.path}:{lineno}: " + "; ".join(errors))
    if failed:
        print(f"FAIL: {failed}/{total} alerts invalid")
        return 1
    print(f"OK: {total} alerts valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
