#!/usr/bin/env python3
"""test_triage.py — uji klasifikasi TP/FP/TN/FN tanpa menyentuh lab.

Menguji `tools/auto_triage.py` terhadap alert sintetis yang mewakili setiap
konteks di `policy/zones.yaml`:

  TP  alert muncul di konteks expected_alert:true
  FP  alert muncul di konteks expected_alert:false  (alarm palsu)
  TN  konteks expected_alert:false dan tidak ada alert  -> diuji sebagai matriks
  FN  konteks expected_alert:true  dan tidak ada alert  -> diuji sebagai matriks

Pemakaian:
    python3 tools/test_triage.py
    python3 tools/test_triage.py --verbose
"""
import argparse
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import auto_triage  # noqa: E402

POLICY = auto_triage.load_policy(ROOT / "policy" / "zones.yaml")
NETS = auto_triage.build_networks(POLICY["zones"])


def alert(rule, src, dst, port=80, attck="T0000"):
    return {"rule": rule, "src": src, "dst": dst, "dst_port": port,
            "attck": attck, "time": "2026-12-18T02:00:00+07:00"}


class TestClassification(unittest.TestCase):
    """Klasifikasi satu alert terhadap matriks policy."""

    # --- true positive: alert memang harus muncul -------------------------
    def test_tp_night_upload_office_to_internet(self):
        r = auto_triage.classify(alert("night_upload", "192.168.10.10", "203.0.113.81", 5201), POLICY, NETS)
        self.assertEqual(r["verdict"], "true_positive")
        self.assertEqual((r["src_zone"], r["dst_zone"]), ("office", "internet"))

    def test_tp_beaconing_office_to_internet(self):
        r = auto_triage.classify(alert("beaconing", "192.168.10.10", "203.0.113.81", 80), POLICY, NETS)
        self.assertEqual(r["verdict"], "true_positive")

    def test_tp_new_device_office_to_dmz(self):
        r = auto_triage.classify(alert("new_device", "192.168.10.88", "172.16.10.10", 80), POLICY, NETS)
        self.assertEqual(r["verdict"], "true_positive")

    def test_tp_dns_smuggling_office_to_resolver(self):
        r = auto_triage.classify(alert("dns_smuggling", "192.168.10.10", "evil.test", 53), POLICY, NETS)
        self.assertEqual(r["verdict"], "true_positive")
        self.assertEqual(r["dst_zone"], "dmz", "domain DNS harus dipetakan ke zona resolver")

    # --- false positive: alert muncul padahal seharusnya diam -------------
    def test_fp_new_device_from_internet(self):
        """Kasus nyata di lab: 203.0.113.66 -> web:22 terdeteksi sebagai MAC baru."""
        r = auto_triage.classify(alert("new_device", "203.0.113.66", "172.16.10.10", 22), POLICY, NETS)
        self.assertEqual(r["verdict"], "false_positive")
        self.assertEqual(r["src_zone"], "internet")

    def test_fp_night_upload_from_internet(self):
        r = auto_triage.classify(alert("night_upload", "203.0.113.66", "203.0.113.81", 5201), POLICY, NETS)
        self.assertEqual(r["verdict"], "false_positive")

    # --- di luar matriks: tidak boleh diam-diam jadi TP/FP ----------------
    def test_unknown_context_is_unresolved(self):
        r = auto_triage.classify(alert("beaconing", "203.0.113.66", "203.0.113.81", 80), POLICY, NETS)
        self.assertIsNone(r["verdict"], "konteks tanpa baris matriks harus ditandai, bukan ditebak")

    # --- pemetaan zona ----------------------------------------------------
    def test_zone_domain_falls_back_to_resolver_zone(self):
        r = auto_triage.classify(alert("dns_smuggling", "192.168.10.10", "anything.test", 53), POLICY, NETS)
        self.assertEqual(r["dst_zone"], "dmz")

    def test_ipv6_is_unknown_zone(self):
        r = auto_triage.classify(alert("new_device", "fe80::1", "ff02::2", 134), POLICY, NETS)
        self.assertEqual(r["src_zone"], "unknown")


class TestMatrixCoverage(unittest.TestCase):
    """Matriks policy harus konsisten: setiap rule punya konteks TP dan non-TP."""

    def test_every_rule_has_a_true_positive_row(self):
        rules = {r.get("rule") for r in POLICY["triage_matrix"] if r.get("expected_alert")}
        for rule in ("night_upload", "dns_smuggling", "beaconing", "new_device"):
            self.assertIn(rule, rules, f"{rule} tidak punya konteks true_positive")

    def test_every_rule_has_a_silent_row(self):
        """Konteks yang harus diam = dasar TN dan sumber FP."""
        silent = {r.get("rule") for r in POLICY["triage_matrix"] if not r.get("expected_alert")}
        for rule in ("night_upload", "dns_smuggling", "beaconing", "new_device"):
            self.assertIn(rule, silent, f"{rule} tidak punya konteks expected_alert:false")

    def test_silent_contexts_are_not_reported_as_tp(self):
        """Setiap baris expected_alert:false harus menghasilkan false_positive bila alert muncul."""
        for row in POLICY["triage_matrix"]:
            if row.get("expected_alert"):
                continue
            if row.get("rule") == "*" or row.get("src_zone") in ("*", "any"):
                continue
            src = {"office": "192.168.10.10", "dmz": "172.16.10.10",
                   "data": "172.16.20.10", "internet": "203.0.113.66",
                   "mgmt": "10.255.255.30"}.get(row["src_zone"])
            dst = {"office": "192.168.10.10", "dmz": "172.16.10.10",
                   "data": "172.16.20.10", "internet": "203.0.113.81",
                   "mgmt": "10.255.255.30", "any": "203.0.113.81"}.get(row["dst_zone"])
            if not src or not dst:
                continue
            port = 53 if row.get("rule") == "dns_smuggling" else 80
            result = auto_triage.classify(alert(row["rule"], src, dst, port), POLICY, NETS)
            self.assertEqual(result["verdict"], "false_positive",
                             f"{row['rule']} {row['src_zone']}->{row['dst_zone']} "
                             f"seharusnya false_positive, dapat {result['verdict']}")


class TestCoverageReport(unittest.TestCase):
    """Laporan FN: konteks TP yang belum terlihat."""

    def test_full_coverage_reports_nothing_missing(self):
        alerts = [
            alert("night_upload", "192.168.10.10", "203.0.113.81", 5201),
            alert("dns_smuggling", "192.168.10.10", "evil.test", 53),
            alert("beaconing", "192.168.10.10", "203.0.113.81", 80),
            alert("new_device", "192.168.10.88", "172.16.10.10", 80),
        ]
        missing = auto_triage.coverage(POLICY, alerts, NETS)
        covered = {(m["rule"], m["src_zone"]) for m in missing}
        self.assertNotIn(("beaconing", "office"), covered)
        self.assertNotIn(("dns_smuggling", "office"), covered)

    def test_no_alerts_reports_all_tp_contexts_missing(self):
        missing = auto_triage.coverage(POLICY, [], NETS)
        self.assertGreater(len(missing), 0, "tanpa alert, konteks TP harus dilaporkan belum diuji")


def main():
    parser = argparse.ArgumentParser(description="Uji auto_triage terhadap matriks policy")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()
    verbosity = 2 if args.verbose else 1
    unittest.main(argv=[sys.argv[0]], verbosity=verbosity, exit=True)


if __name__ == "__main__":
    main()