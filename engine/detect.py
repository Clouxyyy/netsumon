import ipaddress
import math
import statistics
from datetime import datetime

from . import config, store

SEVERITY = {
    "night_upload": "high",
    "dns_smuggling": "high",
    "beaconing": "high",
    "new_device": "medium",
}


def entropy(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def base_domain(query):
    labels = [part for part in query.lower().rstrip(".").split(".") if part]
    if len(labels) < 2:
        return query.lower().rstrip(".")
    keep = 3 if ".".join(labels[-2:]) in config.MULTI_LABEL_SUFFIXES else 2
    return ".".join(labels[-keep:])


def local_time(ts):
    return datetime.fromtimestamp(ts, tz=config.TIMEZONE)


def hour_of(ts):
    return local_time(ts).hour


def _baseline(conn):
    stats = {}
    for src, dst, port, n, mean, p95 in conn.execute(
        "SELECT src_ip, dst_ip, dst_port, n, mean_orig, p95_orig FROM baseline_stats"
    ):
        stats[(src, dst, port)] = (n, mean, p95)
    macs = {row[0] for row in conn.execute("SELECT mac FROM known_macs")}
    return stats, macs


def _global_p95(conn, until):
    values = [row[0] for row in conn.execute(
        "SELECT orig_bytes FROM flows WHERE ts <= ?", (until,)
    )]
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1))
    return float(ordered[idx])


def detect_night_upload(conn, stats, global_p95, since=0.0):
    alerts = []
    for ts, src, dst, port, orig in conn.execute(
        "SELECT ts, src_ip, dst_ip, dst_port, orig_bytes FROM flows "
        "WHERE orig_bytes > 0 AND ts > ?", (since,)
    ):
        hour = hour_of(ts)
        if config.WORK_START <= hour < config.WORK_END:
            continue
        p95 = stats.get((src, dst, port), (0, 0.0, global_p95))[2] or global_p95
        threshold = max(config.NIGHT_MIN_BYTES, config.UPLOAD_FACTOR * p95)
        if orig >= threshold:
            # 200 MiB+ jauh melampaui ambang normal: bukti eksfiltrasi kuat.
            sev = "critical" if orig >= config.CRITICAL_UPLOAD_BYTES else None
            alerts.append(_alert(
                "night_upload", ts, src, dst, port,
                f"{orig} bytes at {hour:02d}:00 (threshold {int(threshold)})",
                severity=sev,
            ))
    return alerts


def detect_dns_smuggling(conn, since=0.0):
    alerts = []
    windows = {}
    for ts, src, query in conn.execute(
        "SELECT ts, src_ip, query FROM dns WHERE query IS NOT NULL AND query <> '' AND ts > ?",
        (since,),
    ):
        if src in config.DNS_IGNORE_SRC:
            continue
        label = query.split(".")[0]
        if len(label) > config.DNS_LABEL_MAX or entropy(label) > config.DNS_ENTROPY_MAX:
            alerts.append(_alert(
                "dns_smuggling", ts, src, base_domain(query), 53,
                f"label='{label[:40]}' len={len(label)} entropy={entropy(label):.2f}",
            ))
        windows.setdefault((src, base_domain(query)), []).append(ts)

    for (src, domain), times in windows.items():
        times.sort()
        # Cari laju PUNCAK dalam jendela, bukan pelanggaran pertama: kalau
        # berhenti di pelanggaran pertama, count selalu tepat di atas
        # DNS_RATE_MAX dan eskalasi ke critical tidak akan pernah tercapai.
        start, peak, peak_ts = 0, 0, 0.0
        for end in range(len(times)):
            while times[end] - times[start] > config.DNS_WINDOW:
                start += 1
            count = end - start + 1
            if count > peak:
                peak, peak_ts = count, times[end]
        if peak > config.DNS_RATE_MAX:
            sev = "critical" if peak >= config.CRITICAL_DNS_RATE else None
            alerts.append(_alert(
                "dns_smuggling", peak_ts, src, domain, 53,
                f"{peak} queries in {config.DNS_WINDOW}s",
                severity=sev,
            ))
    return alerts


def detect_beaconing(conn, since=0.0):
    alerts = []
    series = {}
    for ts, src, dst, port in conn.execute(
        "SELECT ts, src_ip, dst_ip, dst_port FROM flows WHERE ts > ?", (since,)
    ):
        series.setdefault((src, dst, port), []).append(ts)

    for (src, dst, port), times in series.items():
        if port in config.BEACON_IGNORE_PORTS:
            continue
        if len(times) < config.BEACON_MIN_CONNS:
            continue
        times.sort()
        # Evaluasi per jendela geser, bukan atas seluruh riwayat: tanpa ini,
        # satu gap besar (beaconer berhenti lalu lanjut, atau dua run kartu)
        # menenggelamkan CV gabungan dan run ke-2 tidak pernah menembak.
        alerts.extend(_beacon_windows(times, src, dst, port))
    return alerts


def _beacon_sessions(times):
    """Pecah deret waktu di jeda yang jauh lebih besar dari interval normal.

    Tanpa ini, dua run kartu yang terpisah 100+ detik dianggap satu deret,
    dan satu gap besar menaikkan CV di atas ambang meski setiap run sendiri
    sangat teratur. Ambang: gap > max(60 s, 5 x median gap).
    """
    if len(times) < 3:
        return [times]
    gaps = [b - a for a, b in zip(times, times[1:])]
    median = statistics.median(gaps)
    limit = max(60.0, 5.0 * median)
    sessions, current = [], [times[0]]
    for gap, ts in zip(gaps, times[1:]):
        if gap > limit:
            sessions.append(current)
            current = [ts]
        else:
            current.append(ts)
    sessions.append(current)
    return sessions


def _beacon_windows(times, src, dst, port):
    """Sisi-sisi dengan >= BEACON_MIN_CONNS koneksi dan CV di bawah ambang."""
    alerts = []
    for session in _beacon_sessions(times):
        alerts.extend(_beacon_windows_one(session, src, dst, port))
    return alerts


def _beacon_windows_one(times, src, dst, port):
    alerts = []
    start = 0
    for end in range(len(times)):
        # Jaga jendela maksimum 1 jam: lembur gap besar antar-jendela tidak
        # boleh mengubah CV.
        while times[end] - times[start] > config.BEACON_WINDOW:
            start += 1
        n = end - start + 1
        if n < config.BEACON_MIN_CONNS:
            continue
        gaps = [b - a for a, b in zip(times[start:end + 1], times[start + 1:end + 1])]
        mean = statistics.mean(gaps)
        if mean <= 0:
            continue
        cv = statistics.pstdev(gaps) / mean
        if cv < config.BEACON_CV_MAX:
            alerts.append(_alert(
                "beaconing", times[end], src, dst, port,
                f"{n} conns in {config.BEACON_WINDOW}s, mean gap {mean:.1f}s, cv {cv:.3f}",
            ))
            # Lompat ke akhir jendela ini supaya sisi yang sama tidak melapor
            # ulang di tiap posisi sliding (dedup per 15 menit menangani sisanya).
            start = end
    return alerts


def _is_ipv6_link_local_or_multicast(ip):
    """True for fe80::/10, ff00::/8, and other IPv6 noise Zeek logs as flows."""
    if not ip or ":" not in ip:
        return False
    low = ip.lower()
    return low.startswith("fe80") or low.startswith("ff")


def detect_new_device(conn, known_macs, since=0.0):
    # A new device is one event, not one per flow or per cooldown bucket: alert on
    # its first sighting and summarise the rest in the detail.
    first, count, ips = {}, {}, {}
    for ts, src, dst, port, mac in conn.execute(
        "SELECT ts, src_ip, dst_ip, dst_port, lower(src_mac) FROM flows "
        "WHERE src_mac <> '' AND ts > ? ORDER BY ts", (since,),
    ):
        if mac in known_macs:
            continue
        if src in config.NEW_DEVICE_IGNORE_SRC:
            continue
        # IPv6 link-local (fe80::/10) and multicast traffic is neighbour
        # discovery between the same hosts, not a new endpoint. Without this,
        # ICMPv6 router solicitations raise a new_device alert for a MAC that
        # belongs to an existing container.
        if _is_ipv6_link_local_or_multicast(src) or _is_ipv6_link_local_or_multicast(dst):
            continue
        if config.NEW_DEVICE_PREFIXES and not src.startswith(config.NEW_DEVICE_PREFIXES):
            continue
        first.setdefault(mac, (ts, src, dst, port))
        count[mac] = count.get(mac, 0) + 1
        ips.setdefault(mac, set()).add(src)

    alerts = []
    for mac, (ts, src, dst, port) in first.items():
        # Perangkat asing yang menyentuh zona data (mis. DB 5432) bukan sekadar
        # "perangkat baru": itu pergerakan lateral, bukti jauh lebih kuat.
        lateral = (port == 5432 or dst.startswith("172.16.20."))
        sev = "critical" if lateral else None
        detail = f"unseen MAC {mac} first seen; {count[mac]} flows from {', '.join(sorted(ips[mac]))}"
        if lateral:
            detail += f"; lateral movement to {dst}:{port}"
        alerts.append(_alert("new_device", ts, src, dst, port, detail, severity=sev))
    return alerts


def _zone_of(value):
    """Zona sebuah alamat IP menurut config.ZONE_CIDRS; 'unknown' bila tak cocok."""
    try:
        addr = ipaddress.ip_address(str(value))
    except ValueError:
        return "unknown"
    for zone, cidrs in config.ZONE_CIDRS.items():
        for cidr in cidrs:
            try:
                if addr in ipaddress.ip_network(cidr, strict=False):
                    return zone
            except ValueError:
                continue
    return "unknown"


def triage_of(rule, src, dst, port):
    """Verdict awal dari matriks policy, atau 'pending' bila di luar matriks.

    Alert ditandai SAAT DITULIS sehingga berkas tetap append-only: triage tidak
    pernah ditulis ulang sesudahnya (menulis ulang berkas yang sedang di-tail
    Promtail menghasilkan baris terpotong dan Loki error 500).
    """
    src_zone = _zone_of(src)
    dst_zone = _zone_of(config.DNS_RESOLVER_IP) if port == 53 else _zone_of(dst)
    best, best_score = None, -1
    for m_rule, m_src, m_dst, expected in config.TRIAGE_MATRIX:
        if m_rule not in (rule, "*"):
            continue
        if m_src not in (src_zone, "*", "any"):
            continue
        if m_dst not in (dst_zone, "*", "any"):
            continue
        score = (2 if m_rule == rule else 0) + (1 if m_src == src_zone else 0) + (1 if m_dst == dst_zone else 0)
        if score > best_score:
            best, best_score = expected, score
    if best is None:
        return "pending"
    return "true_positive" if best else "false_positive"


def _alert(rule, ts, src, dst, port, detail, severity=None):
    return {
        "rule": rule,
        "ts": float(ts),
        "time": local_time(ts).isoformat(timespec="seconds"),
        "src": src,
        "dst": dst,
        "dst_port": int(port),
        "severity": severity or SEVERITY[rule],
        "attck": config.ATTACK_MAP[rule],
        "detail": detail,
        "triage": triage_of(rule, src, dst, port),
        "threat_intel": None,
    }


def dedup(alerts):
    seen = set()
    unique = []
    for alert in alerts:
        bucket = int(alert["ts"] // config.COOLDOWN_SECONDS)
        key = (alert["rule"], alert["src"], alert["dst"], bucket)
        if key in seen:
            continue
        seen.add(key)
        unique.append(alert)
    return unique


def run(conn):
    if not store.get_meta(conn, "frozen"):
        raise SystemExit("baseline not frozen; run `python3 -m engine.cli baseline --freeze` first")
    # Only traffic after the freeze point is judged; the learning window is the
    # definition of normal, not something to alert on.
    since = float(store.get_meta(conn, "freeze_ts", "0"))
    stats, macs = _baseline(conn)
    global_p95 = _global_p95(conn, since)
    alerts = []
    alerts += detect_night_upload(conn, stats, global_p95, since)
    alerts += detect_dns_smuggling(conn, since)
    alerts += detect_beaconing(conn, since)
    alerts += detect_new_device(conn, macs, since)
    alerts = dedup(alerts)
    alerts.sort(key=lambda a: a["ts"])
    return alerts
