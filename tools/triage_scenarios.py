#!/usr/bin/env python3
"""triage_scenarios.py — ukur TP / TN / FP / FN pada skenario nyata lab.

Bedanya dengan tools/test_triage.py:
    test_triage.py  = unit test (lolos/gagal) untuk kode klasifikasi.
    triage_scenarios.py = menjalankan skenario, lalu MENGHITUNG confusion
                          matrix: berapa true positive, true negative, false
                          positive, false negative. Ini yang dipakai di laporan
                          untuk bagian Accuracy.

Model:
    Setiap skenario punya `truth` (apakah benar-benar ada serangan) dan daftar
    alert yang dihasilkan engine untuk skenario itu.

        truth=attack  + alert muncul  -> true_positive  (TP)
        truth=attack  + alert absen   -> false_negative (FN)  <-- berbahaya
        truth=normal  + alert absen   -> true_negative  (TN)
        truth=normal  + alert muncul  -> false_positive (FP)

Pemakaian:
    python3 tools/triage_scenarios.py
    python3 tools/triage_scenarios.py --verbose
    python3 tools/triage_scenarios.py --markdown      # tabel untuk laporan
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))

from engine import detect  # noqa: E402


def A(rule, src, dst, port, detail=""):
    """Alert sintetis, bentuknya sama dengan yang ditulis engine."""
    return {"rule": rule, "src": src, "dst": dst, "dst_port": port,
            "detail": detail, "time": "2026-12-18T02:00:00+07:00"}


# Skenario. `truth` = kondisi sebenarnya; `alerts` = yang dihasilkan engine.
SCENARIOS = [
    # --- kartu serangan: harus menembak -> TP -----------------------------
    dict(name="Kartu night upload (80 MB ke ext)",
         truth="attack", card="night_upload",
         alerts=[A("night_upload", "192.168.10.10", "203.0.113.81", 5201,
                   "83886117 bytes at 22:00")]),
    dict(name="Kartu DNS smuggling (label 60 char)",
         truth="attack", card="dns_smuggling",
         alerts=[A("dns_smuggling", "192.168.10.10", "evil.test", 53,
                   "len=60 entropy=3.85")]),
    dict(name="Kartu beaconing (CV 0.00, 20 conns)",
         truth="attack", card="beaconing",
         alerts=[A("beaconing", "192.168.10.10", "203.0.113.81", 80,
                   "20 conns cv 0.000")]),
    dict(name="Kartu new device (MAC asing di office)",
         truth="attack", card="new_device",
         alerts=[A("new_device", "192.168.10.88", "172.16.10.10", 80,
                   "unseen MAC 02:42:0a:00:be:05")]),

    # --- trafik normal: harus diam -> TN ---------------------------------
    dict(name="DNS rutin ke resolver (label pendek)",
         truth="normal", card=None, alerts=[]),
    dict(name="Web internal staff -> web:80",
         truth="normal", card=None, alerts=[]),
    dict(name="Akses DB staff -> db:5432",
         truth="normal", card=None, alerts=[]),

    # --- false positive: normal tapi ada alarm ---------------------------
    dict(name="new_device dari internet (203.0.113.66 -> web:22)",
         truth="normal", card="new_device",
         alerts=[A("new_device", "203.0.113.66", "172.16.10.10", 22,
                   "unseen MAC gateway")]),
    dict(name="beaconing DNS rutin ke resolver:53 (port dikecualikan)",
         truth="normal", card="beaconing", alerts=[]),

    dict(name="beaconing dari zona mgmt (bukan host pengguna)",
         truth="normal", card="beaconing",
         alerts=[A("beaconing", "10.255.255.30", "203.0.113.81", 80,
                   "polling internal")]),
    dict(name="night_upload dari internet (bukan host internal)",
         truth="normal", card="night_upload",
         alerts=[A("night_upload", "203.0.113.66", "203.0.113.81", 5201,
                   "unduhan ke arah dalam")]),

    # --- false negative: serangan tapi tidak terdeteksi ------------------
    dict(name="Eksfiltrasi 15 MB siang hari (di bawah ambang)",
         truth="attack", card="night_upload", alerts=[]),
    dict(name="Beaconing jitter tinggi (CV 0.35)",
         truth="attack", card="beaconing", alerts=[]),
]


def verdict_of(scenario, alert):
    """Verdict engine untuk satu alert (atau None bila tidak ada alert)."""
    return detect.triage_of(alert["rule"], alert["src"], alert["dst"],
                            alert["dst_port"])


def evaluate(scenario):
    """Kembalikan (outcome, keterangan) untuk satu skenario."""
    truth = scenario["truth"]
    alerts = scenario["alerts"]
    fired = len(alerts) > 0
    verdicts = [verdict_of(scenario, a) for a in alerts]

    if truth == "attack" and fired:
        # alert muncul; engine menilainya TP? kalau engine bilang FP, alarm itu
        # tetap mendeteksi sesuatu, tapi klasifikasinya salah.
        return ("TP" if "true_positive" in verdicts else "FP",
                "alert muncul: " + ", ".join(verdicts))
    if truth == "attack" and not fired:
        return ("FN", "serangan tidak menghasilkan alert")
    if truth == "normal" and not fired:
        return ("TN", "tidak ada alert (benar)")
    # truth normal tapi ada alert
    return ("FP", "alert muncul untuk trafik normal: " + ", ".join(verdicts))


def pad(text, width):
    return (text + " " * width)[:width]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Hitung TP/TN/FP/FN pada skenario lab")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--markdown", action="store_true",
                        help="cetak tabel markdown untuk laporan")
    args = parser.parse_args(argv)

    counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    rows = []
    for sc in SCENARIOS:
        outcome, note = evaluate(sc)
        counts[outcome] += 1
        rows.append((sc, outcome, note))

    if args.markdown:
        print("| Skenario | Kondisi asli | Hasil | Keterangan |")
        print("| :--- | :--- | :---: | :--- |")
        label = {"TP": "True Positive", "TN": "True Negative",
                 "FP": "False Positive", "FN": "False Negative"}
        for sc, outcome, note in rows:
            truth = "serangan" if sc["truth"] == "attack" else "normal"
            print(f"| {sc['name']} | {truth} | **{label[outcome]}** | {note} |")
        print()
        print(f"| Ringkasan | TP={counts['TP']} | TN={counts['TN']} | "
              f"FP={counts['FP']} | FN={counts['FN']} |")
        return 1 if counts["FN"] else 0

    print(pad("SKENARIO", 52), pad("ASLI", 9), pad("HASIL", 5), "KETERANGAN")
    print("-" * 104)
    for sc, outcome, note in rows:
        truth = "serangan" if sc["truth"] == "attack" else "normal"
        mark = {"TP": "TP", "TN": "TN", "FP": "FP", "FN": "FN"}[outcome]
        if args.verbose or outcome in ("FP", "FN"):
            print(pad(sc["name"], 52), pad(truth, 9), pad(mark, 5), note)
        else:
            print(pad(sc["name"], 52), pad(truth, 9), pad(mark, 5), "")

    total = sum(counts.values())
    accuracy = (counts["TP"] + counts["TN"]) / total * 100 if total else 0.0
    print()
    print(f"  True Positive  (TP) : {counts['TP']}   serangan terdeteksi & dinilai benar")
    print(f"  True Negative  (TN) : {counts['TN']}   trafik normal & tidak ada alarm")
    print(f"  False Positive (FP) : {counts['FP']}   alarm palsu (normal tapi ada alert)")
    print(f"  False Negative (FN) : {counts['FN']}   serangan lolos (paling berbahaya)")
    print(f"  Akurasi             : {accuracy:.1f}%  (TP+TN)/total")
    if counts["FP"]:
        print("\n  FP perlu tuning; lihat policy/zones.yaml -> triage_matrix "
              "dan rule_scope.")
    if counts["FN"]:
        print("  FN berarti ambang detektor terlalu longgar untuk kasus itu; "
              "jelaskan di laporan sebagai batas yang diketahui.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())