# engine/ — Baseline & Anomaly Engine (M3)

Tujuan: baca log Zeek → simpan → baseline → deteksi 4 kartu → alert JSON + ATT&CK.

## Struktur

| File | Isi |
| :--- | :--- |
| `store.py` | SQLite schema, parse `conn.log`/`dns.log`, ingest, reset |
| `baseline.py` | hitung p95 per `(src,dst,port)`, daftar MAC, freeze |
| `detect.py` | 4 detektor + dedup + label ATT&CK |
| `config.py` | semua ambang (env-overridable) |
| `cli.py` | `ingest` / `baseline --freeze` / `detect` / `reset` |

## Alur

```bash
python3 -m engine.cli reset
python3 -m engine.cli ingest --conn tests/sample/conn.normal.log --dns tests/sample/dns.normal.log
python3 -m engine.cli baseline --freeze
python3 -m engine.cli ingest --conn tests/sample/conn.attack.log --dns tests/sample/dns.attack.log
python3 -m engine.cli detect --out alerts.jsonl
```

## Checklist M3 (kerjakan di atas kerangka ini)

- [ ] Pastikan 4 detektor menghasilkan **tepat 1 alert** per kartu di data contoh.
- [ ] Tambah `tests/test_engine.py` (unit test tiap detektor).
- [ ] Cek tidak false-positive di `tests/sample/*.normal.log`.
- [ ] Pertajam threshold bila perlu (ubah `config.py` **dan** `docs/security-policy.md`).
- [ ] Tulis `engine/README.md` (file ini) sesuai implementasi akhir.

## Yang harus bisa dijelaskan (nilai individu)

- Rumus CV beaconing: `cv = stdev(gaps) / mean(gaps)`, ambang `< 0.2`.
- Entropi Shannon label DNS, ambang `> 3.5` atau panjang `> 50`.
- Kenapa kartu *New device* memakai **MAC**, bukan IP.
- Kenapa baseline harus di-*freeze* sebelum kartu dijalankan.
