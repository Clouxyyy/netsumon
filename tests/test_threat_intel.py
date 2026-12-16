import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def _load(name, rel_path):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


enrich_mod = _load("ti_enrich", "threat-intel/enrich.py")
cdb_mod = _load("ti_build_cdb", "threat-intel/build_cdb.py")


class ThreatIntelTest(unittest.TestCase):
    def test_degrades_without_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(enrich_mod, "SNAPSHOT_DIR", Path(tmp)), \
                 mock.patch.object(enrich_mod, "ENV_PATH", Path(tmp) / ".env"), \
                 mock.patch.dict(os.environ, {}, clear=True):
                res = enrich_mod.enrich("1.1.1.1", refresh=True)
                self.assertFalse(res["malicious"])
                self.assertTrue(all(not item["ok"] for item in res["results"]))

    def test_enrich_and_cdb(self):
        alerts = [
            {"rule": "night_upload", "dst": "203.0.113.9", "dst_port": 443},
            {"rule": "dns_smuggling", "dst": "evil.test", "dst_port": 53},
            {"rule": "new_device", "dst": "10.0.0.20", "dst_port": 22},
        ]
        enriched = enrich_mod.enrich_alerts(alerts, refresh=False)
        self.assertTrue(enriched[0]["threat_intel"]["malicious"])
        self.assertEqual(enriched[1]["threat_intel"]["skipped"], "domain, not IP")
        self.assertEqual(enriched[2]["threat_intel"]["skipped"], "internal/non-routable IP")

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "alienvault-reputation"
            entries = cdb_mod.build_cdb(ROOT / "threat-intel" / "snapshots", out_file)
            ips = [line.split(":", 1)[0] for line in entries]
            self.assertIn("203.0.113.9", ips)
            self.assertNotIn("8.8.8.8", ips)


if __name__ == "__main__":
    unittest.main()
