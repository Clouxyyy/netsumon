"""Threat-intel enrichment for Network Flow Watch.

Owner: Member 5. Looks up external IPs against AlienVault OTX and AbuseIPDB,
caches results under snapshots/ so the demo never depends on the network.

Usage:
    python3 threat-intel/enrich.py --ip 203.0.113.9
    python3 threat-intel/enrich.py --alerts alerts.jsonl --out alerts.enriched.jsonl
"""
import argparse
import ipaddress
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

SNAPSHOT_DIR = Path(__file__).with_name("snapshots")
ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
OTX_URL = "https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"


def _load_dotenv(env_path=ENV_PATH):
    """Load KEY=VALUE pairs from repo-root .env without overriding existing env vars."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and value:
            os.environ.setdefault(key, value)


INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)


def _is_external_ip(target):
    try:
        addr = ipaddress.ip_address(target)
    except ValueError:
        return False, "domain, not IP"
    if addr.is_multicast or any(addr in net for net in INTERNAL_NETS):
        return False, "internal/non-routable IP"
    return True, None


def _cache_path(ip):
    SNAPSHOT_DIR.mkdir(exist_ok=True)
    return SNAPSHOT_DIR / f"{ip}.json"


def _get(url, headers):
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))


def lookup_otx(ip):
    key = os.environ.get("OTX_API_KEY")
    if not key:
        return {"source": "otx", "ok": False, "reason": "no OTX_API_KEY"}
    try:
        data = _get(OTX_URL.format(ip=ip), {"X-OTX-API-KEY": key})
        pulses = data.get("pulse_info", {}).get("count", 0)
        return {"source": "otx", "ok": True, "pulses": pulses, "malicious": pulses > 0}
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        return {"source": "otx", "ok": False, "reason": str(exc)}


def lookup_abuseipdb(ip):
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        return {"source": "abuseipdb", "ok": False, "reason": "no ABUSEIPDB_API_KEY"}
    try:
        data = _get(ABUSE_URL.format(ip=ip), {"Key": key, "Accept": "application/json"})
        score = data.get("data", {}).get("abuseConfidenceScore", 0)
        return {"source": "abuseipdb", "ok": True, "score": score, "malicious": score >= 50}
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        return {"source": "abuseipdb", "ok": False, "reason": str(exc)}


def _skipped(target, reason):
    return {
        "ip": target,
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "results": [],
        "skipped": reason,
        "malicious": False,
    }


def enrich(ip, refresh=False):
    is_ext, skip_reason = _is_external_ip(ip)
    if not is_ext:
        return _skipped(ip, skip_reason)
    _load_dotenv()
    is_ext, skip_reason = _is_external_ip(ip)
    if not is_ext:
        return {"ip": ip, "skipped": skip_reason, "malicious": False}
    cache = _cache_path(ip)
    if cache.exists() and not refresh:
        return json.loads(cache.read_text(encoding="utf-8"))
    result = {
        "ip": ip,
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "results": [lookup_otx(ip), lookup_abuseipdb(ip)],
    }
    result["malicious"] = any(item.get("malicious") for item in result["results"])
    if all(item.get("ok") for item in result["results"]):
        cache.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def enrich_alerts(alerts, refresh=False):
    for alert in alerts:
        dst = alert.get("dst", "")
        if alert.get("dst_port") in (53,):
            alert["threat_intel"] = _skipped(dst, "domain, not IP")
            continue
        is_ext, skip_reason = _is_external_ip(dst)
        if not is_ext:
            alert["threat_intel"] = _skipped(dst, skip_reason)
            continue
        alert["threat_intel"] = enrich(dst, refresh=refresh)
    return alerts


def main():
    parser = argparse.ArgumentParser(prog="threat_intel.enrich")
    parser.add_argument("--ip")
    parser.add_argument("--alerts")
    parser.add_argument("--out")
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()

    if args.ip:
        print(json.dumps(enrich(args.ip, refresh=args.refresh), indent=2))
        return

    if not args.alerts:
        parser.error("provide either --ip or --alerts")

    with open(args.alerts, encoding="utf-8") as handle:
        alerts = [json.loads(line) for line in handle if line.strip()]
    alerts = enrich_alerts(alerts, refresh=args.refresh)
    out = args.out or "alerts.enriched.jsonl"
    with open(out, "w", encoding="utf-8") as handle:
        for alert in alerts:
            handle.write(json.dumps(alert) + "\n")
    print(f"enriched {len(alerts)} alerts -> {out}")


if __name__ == "__main__":
    main()
