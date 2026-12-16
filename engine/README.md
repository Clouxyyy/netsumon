# engine/ — Baseline & Anomaly Engine (M3)

Tujuan: baca log Zeek → simpan → baseline → deteksi 4 kartu → alert JSON + ATT&CK.

## Struktur

| File | Isi |
| :--- | :--- |
| `store.py` | SQLite schema, parse `conn.log`/`dns.log`, ingest, reset |
| `baseline.py` | hitung p95 per `(src,dst,port)`, daftar MAC, preview / freeze / `--force` |
| `detect.py` | 4 detektor + dedup + label ATT&CK |
| `config.py` | semua ambang (env-overridable) |
| `cli.py` | `ingest` / `baseline [--freeze] [--force]` / `detect` / `reset` |

## Alur

```bash
rm -f engine/netsumon.sqlite   # mulai bersih (atau: python3 -m engine.cli reset)
python3 -m engine.cli ingest --conn tests/sample/conn.normal.log --dns tests/sample/dns.normal.log
python3 -m engine.cli baseline            # opsional: preview, belum dikunci
python3 -m engine.cli baseline --freeze   # kunci baseline; wajib sebelum detect
python3 -m engine.cli ingest --conn tests/sample/conn.attack.log --dns tests/sample/dns.attack.log
python3 -m engine.cli detect --out alerts.jsonl
```

## Perilaku penting

| Hal | Perilaku |
| :--- | :--- |
| Zona waktu | Jam kerja dinilai di `NETSUMON_TZ` (default `Asia/Jakarta`), bukan jam mesin. Hasil sama di laptop, CI (UTC), dan VM Azure (UTC). |
| Ingest ulang | Idempoten: `conn.log` unik per `uid`, `dns.log` per `(uid, ts, query)`. Duplikat dilewati dan dilaporkan sebagai `skipped_duplicates`. |
| Freeze | `baseline` tanpa flag hanya preview. Baseline yang sudah di-*freeze* tidak bisa ditimpa kecuali dengan `--force`, karena re-freeze setelah kartu akan menyerap serangan sebagai "normal". |
| Jendela deteksi | Hanya trafik **setelah** `freeze_ts` yang diperiksa. Data learning tidak pernah memicu alert. |
| New device | Satu alert per MAC baru (sighting pertama), MAC dibandingkan dalam huruf kecil. |
| Domain DNS | Suffix dua-label (`ac.id`, `co.id`, `co.uk`, ...) dipertahankan: `mail.its.ac.id` → `its.ac.id`. Tambah suffix lain via `NETSUMON_EXTRA_SUFFIXES`. |

## Checklist M3 (kerjakan di atas kerangka ini)

- [x] Pastikan 4 detektor menghasilkan **tepat 1 alert** per kartu di data contoh (diuji di TZ UTC, Asia/Jakarta, America/New_York).
- [ ] Tambah `tests/test_engine.py` (unit test tiap detektor).
- [x] Cek tidak false-positive di `tests/sample/*.normal.log` (0 alert).
- [ ] Pertajam threshold bila perlu (ubah `config.py` **dan** `docs/security-policy.md`).
- [ ] Tulis `engine/README.md` (file ini) sesuai implementasi akhir.

## Yang harus bisa dijelaskan (nilai individu)

- Rumus CV beaconing: `cv = stdev(gaps) / mean(gaps)`, ambang `< 0.2`.
- Entropi Shannon label DNS, ambang `> 3.5` atau panjang `> 50`.
- Kenapa kartu *New device* memakai **MAC**, bukan IP.
- Kenapa baseline harus di-*freeze* sebelum kartu dijalankan.
