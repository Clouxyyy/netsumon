import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import baseline, config, detect, store  # noqa: E402

SAMPLE = os.path.join(ROOT, "tests", "sample")


def sample(name):
    return os.path.join(SAMPLE, name)


class EngineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "test.sqlite")
        self.conn = store.connect(self.db)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _ingest_normal(self):
        return store.ingest(self.conn, sample("conn.normal.log"), sample("dns.normal.log"))

    def _ingest_attack(self):
        return store.ingest(self.conn, sample("conn.attack.log"), sample("dns.attack.log"))

    def _insert_flow(self, ts, uid, src, dst, port, orig, mac):
        self.conn.execute(
            "INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (ts, uid, src, dst, port, "tcp", "ssl", 1.0, orig, 100, mac),
        )

    def test_work_hours_use_explicit_timezone(self):
        # 1797447600 is 2026-12-17 02:00 in Asia/Jakarta (19:00 UTC the day before).
        self.assertEqual(detect.hour_of(1797447600.0), 2)
        self.assertTrue(detect.local_time(1797447600.0).isoformat().startswith("2026-12-17T02:00"))
        self.assertEqual(config.TIMEZONE.key, "Asia/Jakarta")

    def test_ingest_is_idempotent(self):
        first = self._ingest_normal()
        self.assertEqual((first["flows"], first["dns"], first["skipped"]), (40, 40, 0))
        second = self._ingest_normal()
        self.assertEqual((second["flows"], second["dns"]), (0, 0))
        self.assertEqual(second["skipped"], 80)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM flows").fetchone()[0], 40)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM dns").fetchone()[0], 40)

    def test_baseline_requires_freeze_and_protects_frozen(self):
        self._ingest_normal()
        baseline.build(self.conn)
        self.assertFalse(baseline.is_frozen(self.conn))

        baseline.build(self.conn, freeze=True)
        self.assertTrue(baseline.is_frozen(self.conn))

        with self.assertRaises(baseline.BaselineFrozen):
            baseline.build(self.conn, freeze=True)
        self.assertTrue(baseline.is_frozen(self.conn))

        baseline.build(self.conn, freeze=True, force=True)
        self.assertTrue(baseline.is_frozen(self.conn))

    def test_detect_refuses_unfrozen_baseline(self):
        self._ingest_normal()
        with self.assertRaises(SystemExit):
            detect.run(self.conn)

    def test_learning_data_never_alerts(self):
        self._ingest_normal()
        baseline.build(self.conn, freeze=True)
        self.assertEqual(detect.run(self.conn), [])

    def test_new_device_alerts_once_per_mac(self):
        start = 1797397200.0
        for i in range(4):
            self._insert_flow(
                start + i * config.COOLDOWN_SECONDS * 2, f"u{i}",
                "10.0.0.99", "10.0.0.20", 22, 100, "BB:BB:BB:BB:BB:02",
            )
        self._insert_flow(start, "known", "10.0.0.10", "10.0.0.20", 22, 100, "aa:aa:aa:aa:aa:01")
        alerts = detect.detect_new_device(self.conn, {"aa:aa:aa:aa:aa:01"})
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "new_device")
        self.assertIn("bb:bb:bb:bb:bb:02", alerts[0]["detail"])
        self.assertIn("4 flows", alerts[0]["detail"])

    def test_base_domain_keeps_two_label_suffix(self):
        self.assertEqual(detect.base_domain("mail.its.ac.id"), "its.ac.id")
        self.assertEqual(detect.base_domain("a.b.example.com"), "example.com")
        self.assertEqual(detect.base_domain("www.its.ac.id."), "its.ac.id")
        self.assertEqual(detect.base_domain("MAIL.ITS.AC.ID"), "its.ac.id")
        self.assertEqual(detect.base_domain("ac.id"), "ac.id")
        self.assertEqual(detect.base_domain("localhost"), "localhost")

    def test_sample_traffic_yields_four_alerts(self):
        self._ingest_normal()
        baseline.build(self.conn, freeze=True)
        self._ingest_attack()
        alerts = detect.run(self.conn)
        rules = sorted(alert["rule"] for alert in alerts)
        self.assertEqual(
            rules,
            ["beaconing", "dns_smuggling", "new_device", "night_upload"],
        )
        self.assertEqual(detect.run(self.conn), alerts)


if __name__ == "__main__":
    unittest.main()
