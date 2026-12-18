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

    def test_parse_conn_tolerates_zeek_dash_values(self):
        parsed = store.parse_conn({"ts": "-", "duration": "-", "orig_bytes": "-"})
        self.assertEqual(parsed[0], 0.0)
        self.assertEqual(parsed[7], 0.0)
        self.assertEqual(parsed[8], 0)

    def test_ingest_skips_sources_from_env(self):
        self._ignore = config.IGNORE_SRC_IPS
        config.IGNORE_SRC_IPS = {"10.10.4.2"}
        self.addCleanup(lambda: setattr(config, "IGNORE_SRC_IPS", self._ignore))
        path = os.path.join(self.tmp.name, "router.log")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('{"ts":1,"uid":"r1","id.orig_h":"10.10.4.2","id.resp_h":"8.8.8.8","id.resp_p":53,"orig_bytes":10}\n')
            handle.write('{"ts":2,"uid":"r2","id.orig_h":"10.0.0.10","id.resp_h":"8.8.8.8","id.resp_p":53,"orig_bytes":10}\n')
        result = store.ingest(self.conn, conn_path=path)
        self.assertEqual(result["flows"], 1)
        self.assertEqual(result["ignored"], 1)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM flows").fetchone()[0], 1)

    def test_dns_resolver_copies_are_ignored(self):
        self._ingest_normal()
        baseline.build(self.conn, freeze=True)
        self.conn.execute(
            "INSERT INTO dns VALUES (?,?,?,?,?,?,?)",
            (1797447601.0, "dns-resolver-1", "172.16.10.53", "8.8.8.8",
             os.urandom(30).hex() + ".evil.test", "A", "NOERROR"),
        )
        self.conn.commit()
        self.assertEqual(detect.detect_dns_smuggling(self.conn, since=1797447600.5), [])

    def test_new_device_ignores_infrastructure_sources(self):
        self._ingest_normal()
        baseline.build(self.conn, freeze=True)
        self.conn.execute(
            "INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (1797447601.0, "infra-1", "172.16.10.53", "8.8.8.8", 53, "udp", "dns",
             0.1, 60, 60, "de:ad:be:ef:00:01"),
        )
        self.conn.commit()
        self.assertEqual(detect.detect_new_device(self.conn, set(), since=1797447600.5), [])

    def test_beaconing_fires_again_on_a_second_run(self):
        """Dua run beacon terpisah jeda panjang harus masing-masing menembak.

        Bug lama: CV dihitung atas seluruh riwayat sejak freeze, jadi gap besar
        antar-run menenggelamkan sinyal dan run kedua tidak pernah menembak.
        """
        base = 1_000_000.0
        self._ingest_normal()
        baseline.build(self.conn, freeze=True)
        # run 1: 21 koneksi tiap 10 s
        for i in range(21):
            self._insert_flow(base + i * 10.0, f"br1-{i}", "10.0.0.10",
                              "198.51.100.7", 443, 10, "aa:aa:aa:aa:aa:01")
        # jeda 3 jam, lalu run 2: 21 koneksi tiap 10 s
        for i in range(21):
            self._insert_flow(base + 3 * 3600.0 + i * 10.0, f"br2-{i}", "10.0.0.10",
                              "198.51.100.7", 443, 10, "aa:aa:aa:aa:aa:01")
        self.conn.commit()
        alerts = detect.detect_beaconing(self.conn, since=base - 1)
        self.assertEqual(len(alerts), 2, "tiap run beacon harus menembak sekali")
        self.assertTrue(all(a["detail"].startswith("20 conns in") or
                            "conns in" in a["detail"] for a in alerts))

    def test_force_without_freeze_is_refused(self):
        self._ingest_normal()
        with self.assertRaises(ValueError):
            baseline.build(self.conn, force=True)
        self.assertFalse(baseline.is_frozen(self.conn))

    def test_dedup_collapses_same_bucket(self):
        alerts = [
            {"rule": "beaconing", "ts": 1000.0, "src": "10.0.0.10", "dst": "198.51.100.7"},
            {"rule": "beaconing", "ts": 1010.0, "src": "10.0.0.10", "dst": "198.51.100.7"},
            {"rule": "beaconing", "ts": 1000.0 + config.COOLDOWN_SECONDS, "src": "10.0.0.10", "dst": "198.51.100.7"},
        ]
        unique = detect.dedup(alerts)
        self.assertEqual(len(unique), 2)

    def test_night_upload_ignores_work_hours(self):
        from datetime import datetime
        day = datetime(2026, 12, 16, 10, 0, tzinfo=config.TIMEZONE).timestamp()
        night = datetime(2026, 12, 16, 2, 0, tzinfo=config.TIMEZONE).timestamp()
        self._insert_flow(day, "d1", "10.0.0.10", "203.0.113.9", 443, 60_000_000, "aa:aa:aa:aa:aa:01")
        self._insert_flow(night, "n1", "10.0.0.10", "203.0.113.9", 443, 60_000_000, "aa:aa:aa:aa:aa:01")
        alerts = detect.detect_night_upload(self.conn, {}, 0.0)
        self.assertEqual(len(alerts), 1)
        self.assertAlmostEqual(alerts[0]["ts"], night, places=3)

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



class ThreatIntelAndDetectorExtraTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "extra.sqlite")
        self.conn = store.connect(self.db)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_dns_smuggling_and_attck_label(self):
        self.conn.execute(
            "INSERT INTO dns VALUES (?,?,?,?,?,?,?)",
            (1000.0, "d0", "10.0.0.10", "10.0.0.1", "www.its.ac.id", "A", "NOERROR"),
        )
        self.assertEqual(detect.detect_dns_smuggling(self.conn), [])
        long_label = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6"
        self.conn.execute(
            "INSERT INTO dns VALUES (?,?,?,?,?,?,?)",
            (1010.0, "d1", "10.0.0.10", "10.0.0.1", f"{long_label}.evil.test", "A", "NOERROR"),
        )
        alerts = detect.detect_dns_smuggling(self.conn)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["attck"], "T1048.003")

    def test_beaconing_and_all_attck_labels(self):
        for i in range(config.BEACON_MIN_CONNS - 1):
            self.conn.execute(
                "INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (2000.0 + i * 10, f"b{i}", "10.0.0.10", "198.51.100.7", 443,
                 "tcp", "ssl", 1.0, 200, 100, "aa:aa:aa:aa:aa:01"),
            )
        self.assertEqual(detect.detect_beaconing(self.conn), [])
        last_i = config.BEACON_MIN_CONNS - 1
        self.conn.execute(
            "INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (2000.0 + last_i * 10, f"b{last_i}", "10.0.0.10", "198.51.100.7", 443,
             "tcp", "ssl", 1.0, 200, 100, "aa:aa:aa:aa:aa:01"),
        )
        alerts = detect.detect_beaconing(self.conn)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["attck"], "T1071")

        store.reset(self.conn)
        store.ingest(self.conn, sample("conn.normal.log"), sample("dns.normal.log"))
        baseline.build(self.conn, freeze=True)
        store.ingest(self.conn, sample("conn.attack.log"), sample("dns.attack.log"))
        by_rule = {a["rule"]: a["attck"] for a in detect.run(self.conn)}
        self.assertEqual(by_rule, config.ATTACK_MAP)


if __name__ == "__main__":
    unittest.main()


def _ts_at_wib_hour(hour):
    """Epoch untuk jam lokal Asia/Jakarta tertentu (zona kebijakan engine)."""
    from datetime import datetime
    from zoneinfo import ZoneInfo
    day = datetime(2027, 1, 15, tzinfo=ZoneInfo("Asia/Jakarta")).date()
    return datetime(day.year, day.month, day.day, hour, tzinfo=ZoneInfo("Asia/Jakarta")).timestamp()


class SeverityEscalationTest(unittest.TestCase):
    """Severity `critical` hanya untuk bukti yang jauh lebih kuat."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "sev.sqlite")
        self.conn = store.connect(self.db)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_night_upload_normal_stays_high(self):
        alerts = detect.detect_night_upload(
            _conn_with(self, [(_ts_at_wib_hour(3), "192.168.10.10",
                               "203.0.113.81", 5201, 25 * 1024 * 1024)]),
            {}, 0.0, since=_ts_at_wib_hour(0) - 3600)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "high")

    def test_night_upload_huge_becomes_critical(self):
        alerts = detect.detect_night_upload(
            _conn_with(self, [(_ts_at_wib_hour(3), "192.168.10.10",
                               "203.0.113.81", 5201,
                               config.CRITICAL_UPLOAD_BYTES + 1)]),
            {}, 0.0, since=_ts_at_wib_hour(0) - 3600)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "critical")

    def test_new_device_to_data_tier_is_critical(self):
        alerts = detect.detect_new_device(
            _conn_with(self, [(_ts_at_wib_hour(3), "192.168.10.88",
                               "172.16.20.10", 5432, 100)],
                        mac="02:42:0a:00:be:99"),
            set(), since=_ts_at_wib_hour(0) - 3600)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "critical")
        self.assertIn("lateral movement", alerts[0]["detail"])

    def test_new_device_normal_stays_medium(self):
        alerts = detect.detect_new_device(
            _conn_with(self, [(_ts_at_wib_hour(3), "192.168.10.88",
                               "172.16.10.10", 80, 100)],
                        mac="02:42:0a:00:be:98"),
            set(), since=_ts_at_wib_hour(0) - 3600)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "medium")

    def test_dns_burst_becomes_critical(self):
        conn = store.connect(os.path.join(self.tmp.name, "dns.sqlite"))
        try:
            base = _ts_at_wib_hour(10)
            for i in range(config.CRITICAL_DNS_RATE + 5):
                conn.execute("INSERT OR IGNORE INTO dns VALUES (?,?,?,?,?,?,?)",
                             (base + i, f"d{i}", "192.168.10.10",
                              "172.16.10.53", f"q{i}.evil.test", "A", "NOERROR"))
            conn.commit()
            alerts = detect.detect_dns_smuggling(conn, since=base - 10)
            crit = [a for a in alerts if a["severity"] == "critical"]
            self.assertTrue(crit, "laju query ekstrem harus naik ke critical")
        finally:
            conn.close()


def _conn_with(case, rows, mac="aa:bb:cc:dd:ee:01"):
    """DB sementara berisi flows (ts, src, dst, port, orig) untuk uji detektor."""
    conn = store.connect(os.path.join(case.tmp.name, f"x{len(rows)}-{id(rows)}.sqlite"))
    for ts, src, dst, port, orig in rows:
        conn.execute("INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                     (ts, f"u-{ts}-{src}", src, dst, port, "tcp", "http",
                      1.0, orig, 0, mac))
    conn.commit()
    return conn
