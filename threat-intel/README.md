# threat-intel/ — Threat Intel & ATT&CK (M5)

Tujuan: enrichment IP eksternal (OTX/AbuseIPDB) + snapshot + label ATT&CK.

## Struktur

| File | Isi |
| :--- | :--- |
| `enrich.py` | lookup OTX + AbuseIPDB, cache ke `snapshots/`, degrade tanpa key |
| `build_cdb.py` | **(buat)** snapshot → CDB list untuk Wazuh |

## Cara pakai

```bash
# buat file ../.env sendiri (jangan pernah di-commit), isi:
#   OTX_API_KEY=...
#   ABUSEIPDB_API_KEY=...
python3 threat-intel/enrich.py --ip 8.8.8.8
python3 threat-intel/enrich.py --alerts alerts.jsonl --out alerts.enriched.jsonl
```

## Checklist M5

- [ ] Uji tanpa key → `ok:false` + `reason`, **tidak crash** (sudah teruji).
- [ ] Buat snapshot ke `snapshots/<ip>.json` sebelum demo (agar offline-safe).
- [ ] `build_cdb.py`: snapshot → `siem/wazuh/alienvault-reputation` (format `ip:desc`).
- [ ] `threat-intel/README.md`: cara isi `.env`, rate limit, snapshot.
- [ ] **Bantuan M3:** tulis `tests/test_engine.py` + validasi label ATT&CK.

## Pemetaan ATT&CK (dipakai engine)

| Kartu | Teknik |
| :--- | :--- |
| Night upload | T1041 |
| DNS smuggling | T1048.003 |
| Beaconing | T1071 |
| New device | T1200 |
