#!/usr/bin/env python3
"""fn_probe.py — cari FALSE NEGATIVE dengan menjalankan detektor pada data
yang SENGAJA dibuat di bawah ambang.

Kenapa perlu skrip terpisah:
    False negative artinya serangan terjadi tapi TIDAK ada alert. Kalau tidak
    ada alert, tidak ada yang bisa ditampilkan di dashboard. Jadi FN tidak
    pernah muncul sendiri — ia harus DIBUKTIKAN dengan menjalankan ulang
    detektor terhadap data yang lebih halus, lalu menunjukkan "ini tidak
    menembak, padahal seharusnya".

Cara kerja:
    Untuk setiap rule, skrip menurunkan satu parameter di bawah ambang normal
    (atau menggeser konteksnya), menjalankan detektor asli, lalu mencatat
    apakah alert muncul. Hasil yang tidak menembak = kandidat FN.

Pemakaian (dari repo root, tanpa menyentuh DB produksi):
    python3 tools/fn_probe.py                 # tabel semua probe
    python3 tools/fn_probe.py --markdown      # tabel untuk laporan
    python3 tools/fn_probe.py --verbose       # detail tiap probe

Skrip ini memakai database SEMENTARA di /tmp, jadi data lab tidak berubah.
"""
import argparse
import json
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine import config, detect, store  # noqa: E402

BASE_TS = 1_800_000_000.0   # titik waktu netral (setelah semua freeze)
WIB = ZoneInfo("Asia/Jakarta")


def ts_at_local_hour(hour, minute=0):
    """Epoch dari tanggal BASE_TS pada jam lokal Asia/Jakarta tertentu.

    Penting: BASE_TS + N*3600 bergantung pada offset UTC tanggal itu, bukan
    pada jam WIB. Tanpa konversi ini, probe "jam kerja" bisa jatuh di malam
    hari dan sebaliknya.
    """
    day = datetime.fromtimestamp(BASE_TS, tz=WIB).date()
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=WIB).timestamp()


# --------------------------------------------------------------------------
# Pembuat data uji (langsung ke SQLite, tanpa Zeek)
# --------------------------------------------------------------------------

def fresh_db(path):
    conn = sqlite3.connect(path)
    conn.executescript(store.SCHEMA)
    conn.execute("INSERT OR REPLACE INTO meta VALUES ('frozen','True')")
    conn.execute("INSERT OR REPLACE INTO meta VALUES ('freeze_ts',?)", (str(BASE_TS - 10),))
    conn.commit()
    return conn


def add_flow(conn, ts, src, dst, port, orig, mac="aa:bb:cc:dd:ee:01",
             proto="tcp", service="http", uid=None):
    conn.execute(
        "INSERT OR IGNORE INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (ts, uid or f"f-{ts}-{src}-{dst}-{port}", src, dst, port, proto,
         service, 1.0, orig, 0, mac))


def add_dns(conn, ts, src, query, uid=None):
    conn.execute(
        "INSERT OR IGNORE INTO dns VALUES (?,?,?,?,?,?,?)",
        (ts, uid or f"d-{ts}-{query}", src, "172.16.10.53", query, "A", "NOERROR"))


def set_baseline(conn, pairs, macs):
    for src, dst, port, n, mean, p95 in pairs:
        conn.execute("INSERT OR REPLACE INTO baseline_stats VALUES (?,?,?,?,?,?)",
                     (src, dst, port, n, mean, p95))
    for mac in macs:
        conn.execute("INSERT OR REPLACE INTO known_macs VALUES (?)", (mac,))


# --------------------------------------------------------------------------
# Probe: tiap fungsi menyiapkan data, menjalankan detektor, lalu melaporkan
# apakah alert muncul.
# --------------------------------------------------------------------------

def probe_night_small(conn):
    """Eksfiltrasi 15 MB di luar jam kerja. Ambang = max(20 MB, 3xp95)."""
    set_baseline(conn, [("192.168.10.10", "203.0.113.81", 5201, 10, 1e6, 2e6)],
                 ["aa:bb:cc:dd:ee:01"])
    night_ts = ts_at_local_hour(3)   # 03:00 WIB: di luar jam kerja
    add_flow(conn, night_ts, "192.168.10.10", "203.0.113.81", 5201, 15 * 1024 * 1024)
    conn.commit()
    stats, macs = detect._baseline(conn)
    p95 = detect._global_p95(conn, night_ts)
    return detect.detect_night_upload(conn, stats, p95, since=BASE_TS)


def probe_night_daytime(conn):
    """Eksfiltrasi 80 MB tapi di jam kerja → rule sengaja diam."""
    set_baseline(conn, [("192.168.10.10", "203.0.113.81", 5201, 10, 1e6, 2e6)],
                 ["aa:bb:cc:dd:ee:01"])
    day_ts = ts_at_local_hour(10)    # 10:00 WIB: di dalam jam kerja
    add_flow(conn, day_ts, "192.168.10.10", "203.0.113.81", 5201, 80 * 1024 * 1024)
    conn.commit()
    stats, macs = detect._baseline(conn)
    p95 = detect._global_p95(conn, day_ts)
    return detect.detect_night_upload(conn, stats, p95, since=BASE_TS)


def probe_beacon_jitter(conn):
    """Beaconing 20 koneksi tapi jitter tinggi (CV ~0.35)."""
    set_baseline(conn, [], ["aa:bb:cc:dd:ee:01"])
    gaps = [2, 5, 2, 9, 2, 3, 8, 2, 6, 2, 4, 7, 2, 5, 3, 9, 2, 4, 6]
    ts = BASE_TS + 100
    add_flow(conn, ts, "192.168.10.10", "203.0.113.81", 80, 100)
    for g in gaps:
        ts += g
        add_flow(conn, ts, "192.168.10.10", "203.0.113.81", 80, 100)
    conn.commit()
    return detect.detect_beaconing(conn, since=BASE_TS)


def probe_beacon_few(conn):
    """Beaconing sangat teratur tapi hanya 12 koneksi (< 20)."""
    set_baseline(conn, [], ["aa:bb:cc:dd:ee:01"])
    ts = BASE_TS + 100
    for _ in range(12):
        add_flow(conn, ts, "192.168.10.10", "203.0.113.81", 80, 100)
        ts += 2.0
    conn.commit()
    return detect.detect_beaconing(conn, since=BASE_TS)


def probe_dns_short(conn):
    """Tunneling dengan label 40 karakter (di bawah 50) dan entropi 3.2."""
    set_baseline(conn, [], ["aa:bb:cc:dd:ee:01"])
    # 40 karakter, entropi rendah (pola berulang) supaya HANYA panjang yang
    # diuji: panjang 40 < 50 dan entropi ~2.3 < 3.5, jadi rule harus diam.
    label = "abcdef0123" * 4   # 40 char
    add_dns(conn, BASE_TS + 50, "192.168.10.10", f"{label}.evil.test")
    conn.commit()
    return detect.detect_dns_smuggling(conn, since=BASE_TS)


def probe_dns_slow(conn):
    """Tunneling lambat: 30 query dalam 600 detik (ambang 50 per 300 detik)."""
    set_baseline(conn, [], ["aa:bb:cc:dd:ee:01"])
    for i in range(30):
        add_dns(conn, BASE_TS + 50 + i * 20, "192.168.10.10", f"q{i}.evil.test")
    conn.commit()
    return detect.detect_dns_smuggling(conn, since=BASE_TS)


def probe_new_device_ipv6(conn):
    """NDP IPv6 dari MAC tak dikenal (bukan perangkat, sengaja diabaikan)."""
    set_baseline(conn, [], ["aa:bb:cc:dd:ee:01"])
    add_flow(conn, BASE_TS + 60, "fe80::12", "ff02::2", 134, 0,
             mac="ee:ee:ee:ee:ee:99", proto="icmp")
    conn.commit()
    stats, macs = detect._baseline(conn)
    return detect.detect_new_device(conn, macs, since=BASE_TS)


def probe_new_device_mgmt(conn):
    """MAC baru tapi dari IP infrastruktur mgmt (sengaja diabaikan)."""
    set_baseline(conn, [], ["aa:bb:cc:dd:ee:01"])
    add_flow(conn, BASE_TS + 60, "10.255.255.10", "203.0.113.81", 80, 100,
             mac="ee:ee:ee:ee:ee:88")
    conn.commit()
    stats, macs = detect._baseline(conn)
    return detect.detect_new_device(conn, macs, since=BASE_TS)


# probe: (nama, rule, fungsi, kondisi_di_bawah_ambang, kenapa_dianggap_serangan)
PROBES = [
    ("Eksfiltrasi 15 MB malam", "night_upload", probe_night_small,
     "orig_bytes 15 MB < max(20 MB, 3xp95)",
     "jumlah data tetap besar untuk workstation, hanya lewat di bawah lantai 20 MB"),
    ("Eksfiltrasi 80 MB jam 10", "night_upload", probe_night_daytime,
     "jam kerja 06:00-22:00",
     "transfer besar di jam kerja bisa jadi pencurian yang menyamar sebagai kerja normal"),
    ("Beaconing jitter CV 0.35", "beaconing", probe_beacon_jitter,
     "CV 0.35 > BEACON_CV_MAX 0.2",
     "C2 modern sering menambah jitter justru untuk menghindari deteksi CV"),
    ("Beaconing 12 koneksi", "beaconing", probe_beacon_few,
     "12 < BEACON_MIN_CONNS 20",
     "implan yang jarang menelepon tetap C2, hanya lebih lambat"),
    ("DNS label 40 char", "dns_smuggling", probe_dns_short,
     "label 40 < DNS_LABEL_MAX 50",
     "tunneling bisa memecah data lebih kecil per query"),
    ("DNS 30 query / 600 s", "dns_smuggling", probe_dns_slow,
     "30 query / 600 s < 50 / 300 s",
     "tunneling lambat mengeksploitasi celah laju"),
    ("Perangkat baru via IPv6", "new_device", probe_new_device_ipv6,
     "sumber fe80:: (dikecualikan)",
     "penyerang bisa memakai IPv6 link-local untuk menghindari deteksi MAC"),
    ("Perangkat baru dari mgmt", "new_device", probe_new_device_mgmt,
     "sumber IP infrastruktur (dikecualikan)",
     "menunjukkan batas daftar pengecualian: MAC tak dikenal di IP infra lolos"),
]


def run_probes(verbose=False):
    results = []
    tmpdir = tempfile.mkdtemp(prefix="netsumon-fn-")
    for name, rule, fn, below, why in PROBES:
        db = os.path.join(tmpdir, f"{fn.__name__}.sqlite")
        conn = fresh_db(db)
        try:
            alerts = fn(conn)
        except Exception as exc:
            alerts = [{"rule": "ERROR", "detail": str(exc)}]
        finally:
            conn.close()
        fired = [a for a in alerts if a.get("rule") == rule]
        results.append(dict(name=name, rule=rule, below=below, why=why,
                            fired=len(fired), details=fired))
    return results, tmpdir


def main(argv=None):
    ap = argparse.ArgumentParser(description="Buktikan false negative dengan data di bawah ambang")
    ap.add_argument("--markdown", action="store_true", help="tabel markdown untuk laporan")
    ap.add_argument("--verbose", "-v", action="store_true")
    ap.add_argument("--json", action="store_true", help="keluaran JSON")
    args = ap.parse_args(argv)

    results, tmpdir = run_probes()
    fn_count = sum(1 for r in results if r["fired"] == 0)

    if args.json:
        print(json.dumps({"results": results, "false_negatives": fn_count,
                          "tmpdir": tmpdir}, indent=2, ensure_ascii=False))
        return 0

    if args.markdown:
        print("| Probe | Rule | Kondisi (di bawah ambang) | Alert? | Arti |")
        print("| :--- | :--- | :--- | :---: | :--- |")
        for r in results:
            status = "**muncul**" if r["fired"] else "**TIDAK muncul (FN)**"
            print(f"| {r['name']} | `{r['rule']}` | {r['below']} | {status} | {r['why']} |")
        print()
        print(f"**{fn_count} dari {len(results)} probe tidak menghasilkan alert** — "
              f"itulah ukuran false negative pada ambang saat ini.")
        return 0

    print(f"{'PROBE':<34}{'RULE':<15}{'ALERT':<8}KONDISI DI BAWAH AMBANG")
    print("-" * 104)
    for r in results:
        mark = "ya" if r["fired"] else "TIDAK"
        print(f"{r['name']:<34}{r['rule']:<15}{mark:<8}{r['below']}")
        if args.verbose or not r["fired"]:
            print(f"{'':<57}→ {r['why']}")
            for d in r["details"]:
                print(f"{'':<57}  detail: {d.get('detail','')[:70]}")

    print()
    print(f"  Probe dijalankan     : {len(results)}")
    print(f"  Memicu alert (TP)    : {len(results) - fn_count}")
    print(f"  TIDAK memicu (FN)    : {fn_count}")
    print()
    print("  Catatan: FN tidak pernah muncul di dashboard karena tidak ada alert.")
    print("  Skrip ini membuktikannya dengan menjalankan detektor terhadap data")
    print("  yang sengaja dibuat di bawah ambang.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())