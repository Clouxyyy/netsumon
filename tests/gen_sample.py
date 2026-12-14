import json
import os
from datetime import datetime, timedelta

BASE = datetime(2026, 12, 16, 10, 0, 0)
OUT = os.path.join(os.path.dirname(__file__), "sample")


def ts(moment):
    return moment.timestamp()


def conn(moment, src, dst, port, orig, resp, mac, service="ssl"):
    return {
        "ts": ts(moment), "uid": f"C{int(moment.timestamp() * 1000)}",
        "id.orig_h": src, "id.orig_p": 40000, "id.resp_h": dst, "id.resp_p": port,
        "proto": "tcp", "service": service, "duration": 1.0,
        "orig_bytes": orig, "resp_bytes": resp, "conn_state": "SF",
        "orig_l2_addr": mac,
    }


def dns(moment, src, query, qtype="A"):
    return {
        "ts": ts(moment), "uid": f"D{int(moment.timestamp() * 1000)}",
        "id.orig_h": src, "id.resp_h": "10.0.0.1", "proto": "udp",
        "query": query, "qtype_name": qtype, "rcode_name": "NOERROR",
    }


def write(name, records):
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record) + "\n")


def main():
    os.makedirs(OUT, exist_ok=True)
    normal_mac = "aa:aa:aa:aa:aa:01"

    normal_flows, normal_dns = [], []
    for i in range(40):
        jitter = (i * 37) % 90
        moment = BASE + timedelta(minutes=i, seconds=jitter)
        normal_flows.append(conn(moment, "10.0.0.10", "10.0.0.20", 443, 1200 + (i * 53) % 700, 8000, normal_mac))
        normal_dns.append(dns(moment, "10.0.0.10", f"site{i}.example.com"))

    attack_flows, attack_dns = [], []

    attack_flows.append(conn(BASE + timedelta(hours=16), "10.0.0.10", "203.0.113.9", 443, 60_000_000, 5000, normal_mac))

    smuggle_start = BASE + timedelta(hours=1)
    for i in range(30):
        label = os.urandom(30).hex()
        attack_dns.append(dns(smuggle_start + timedelta(seconds=i * 2), "10.0.0.10", f"{label}.evil.test"))

    beacon_start = BASE + timedelta(hours=2)
    for i in range(25):
        attack_flows.append(conn(beacon_start + timedelta(seconds=i * 10), "10.0.0.10", "198.51.100.7", 443, 300, 200, normal_mac))

    attack_flows.append(conn(BASE + timedelta(hours=3), "10.0.0.99", "10.0.0.20", 22, 900, 400, "bb:bb:bb:bb:bb:02", "ssh"))

    write("conn.normal.log", normal_flows)
    write("dns.normal.log", normal_dns)
    write("conn.attack.log", attack_flows)
    write("dns.attack.log", attack_dns)


if __name__ == "__main__":
    main()
