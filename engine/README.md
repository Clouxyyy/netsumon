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
| Sumber diabaikan | `NETSUMON_IGNORE_SRC_IPS` melewati baris dengan `id.orig_h` tertentu. Default **kosong** karena v2 menangkap pra-NAT; isi hanya untuk capture gaya v1 yang menghasilkan salinan post-NAT. |

## Runtime live (container `engine`)

Di VM, engine jalan terus di zona `mgmt` (`10.255.255.30`) dan membaca log Zeek
read-only dari `sensor/logs`:

```bash
docker compose logs -f engine          # ingest tiap 10 s, alert muncul di sini
docker exec engine sh /app/tools/engine_cycle.sh freeze   # kunci baseline
docker exec engine sh /app/tools/engine_cycle.sh detect   # satu siklus deteksi
cat data/alerts.jsonl                  # alert yang sudah ditulis
```

`engine/watch.py` idempoten: re-ingest aman (`uid` unik), dan alert yang sama tidak
ditulis dua kali walau container restart. `/data/alerts.jsonl` adalah kontrak untuk M4.

## Skema SQLite (`store.py`)

| Tabel | Kolom | Fungsi |
| :--- | :--- | :--- |
| `flows` | `ts, uid, src_ip, dst_ip, dst_port, proto, service, duration, orig_bytes, resp_bytes, src_mac` | Satu baris per koneksi dari `conn.log`; `src_mac` berasal dari `orig_l2_addr`. |
| `dns` | `ts, uid, src_ip, dst_ip, query, qtype, rcode` | Satu baris per query dari `dns.log`. |
| `baseline_stats` | `src_ip, dst_ip, dst_port, n, mean_orig, p95_orig` | Statistik per pair saat baseline dibangun; primary key pair. |
| `known_macs` | `mac` | Daftar MAC yang dilihat saat baseline; pembanding kartu *New device*. |
| `meta` | `key, value` | Status: `frozen=1`, `freeze_ts` (epoch terakhir data learning), `frozen_at` (waktu freeze). |

Index:

- `idx_flows_pair (src_ip, dst_ip, dst_port, ts)` — lookup pair + filter `ts > freeze_ts` di semua detektor.
- `idx_dns_src (src_ip, ts)` — filter query DNS per sumber setelah freeze.
- `uq_flows_uid (uid)` dan `uq_dns_event (uid, ts, query)` — unique index untuk ingest idempoten; uid kosong disimpan `NULL` (SQLite menganggap `NULL` berbeda, baris tanpa uid tidak di-dedup).

## Contoh output

```text
$ python3 -m engine.cli baseline --freeze
baseline flows=40 pairs=1 macs=1 frozen=True
$ python3 -m engine.cli detect
2026-12-16T11:00:00+07:00 dns_smuggling       10.0.0.10 -> evil.test:53 [T1048.003] label='00c921ff486ce5ff48e06de7372b9aa5acbbf6af' len=60 entropy=3.91
2026-12-16T12:04:00+07:00 beaconing           10.0.0.10 -> 198.51.100.7:443 [T1071] 25 conns, mean gap 10.0s, cv 0.000
2026-12-16T13:00:00+07:00 new_device          10.0.0.99 -> 10.0.0.20:22 [T1200] unseen MAC bb:bb:bb:bb:bb:02 first seen; 1 flows from 10.0.0.99
2026-12-17T02:00:00+07:00 night_upload        10.0.0.10 -> 203.0.113.9:443 [T1041] 60000000 bytes at 02:00 (threshold 20971520)
total alerts=4
```

`detect --out alerts.jsonl` menulis satu objek JSON per baris dengan field `rule, ts, time, src, dst, dst_port, severity, attck, detail, triage, threat_intel`.

## Checklist M3 (kerjakan di atas kerangka ini)

- [x] Pastikan 4 detektor menghasilkan **tepat 1 alert** per kartu di data contoh (diuji di TZ UTC, Asia/Jakarta, America/New_York).
- [x] Tambah `tests/test_engine.py` (unit test tiap detektor).
- [x] Cek tidak false-positive di `tests/sample/*.normal.log` (0 alert).
- [ ] Pertajam threshold bila perlu (ubah `config.py` **dan** `docs/security-policy.md`).
- [x] Tulis `engine/README.md` (file ini) sesuai implementasi akhir.

## Yang harus bisa dijelaskan (nilai individu)

- Rumus CV beaconing: `cv = pstdev(gaps) / mean(gaps)`, ambang `< 0.2`.
- Entropi Shannon label DNS, ambang `> 3.5` atau panjang `> 50`.
- Kenapa kartu *New device* memakai **MAC**, bukan IP.
- Kenapa baseline harus di-*freeze* sebelum kartu dijalankan.
