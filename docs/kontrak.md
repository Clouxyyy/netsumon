# Kontrak antar-modul — Network Flow Watch

Satu halaman acuan agar semua modul bisa dikerjakan paralel tanpa saling menunggu.
Kalau ada perubahan format, ubah file ini dulu dan kabari semua anggota.

## 1. Alur data

```text
Zeek (M2)  --conn.log/dns.log JSON-->  engine (M3)  --alerts.jsonl-->  M4 dashboard, M5 threat-intel, M6 laporan
```

## 2. Log dari sensor (M2 -> M3)

File: `conn.log` dan `dns.log`, JSON satu objek per baris (`LogAscii::use_json = T`).
Field yang dipakai engine:

| File | Field | Arti |
| :--- | :--- | :--- |
| conn | `ts` | epoch detik (float) |
| conn | `uid` | ID unik koneksi (dipakai untuk ingest idempoten) |
| conn | `id.orig_h`, `id.resp_h` | IP sumber / tujuan |
| conn | `id.resp_p` | port tujuan |
| conn | `proto`, `service` | protokol / layanan |
| conn | `duration` | durasi (boleh `"-"` / null -> jadi 0) |
| conn | `orig_bytes`, `resp_bytes` | byte keluar / masuk (boleh `"-"` -> 0) |
| conn | `orig_l2_addr` | MAC sumber (butuh `@load policy/protocols/conn/mac-logging`) |
| dns | `ts`, `uid`, `id.orig_h`, `id.resp_h` | sama seperti di atas |
| dns | `query`, `qtype_name`, `rcode_name` | nama query dan tipe/rcode |

Contoh baris conn:

```json
{"ts":1797390000.0,"uid":"C1797390000000","id.orig_h":"10.10.4.10","id.resp_h":"10.10.2.10","id.resp_p":80,"proto":"tcp","service":"http","duration":1.0,"orig_bytes":1200,"resp_bytes":8000,"orig_l2_addr":"aa:aa:aa:aa:aa:01"}
```

Catatan:
- Zeek di netns router melihat paket setelah NAT juga; baris dengan sumber IP router
  (`10.10.1.2`–`10.10.4.2`) dilewati saat ingest (`NETSUMON_IGNORE_SRC_IPS`).
- Query DNS dari klien harus lewat router/resolver lab (bukan `127.0.0.11` Docker)
  agar tercatat di `dns.log`.

## 3. Alert dari engine (M3 -> M4/M5/M6)

Perintah: `python3 -m engine.cli detect --out alerts.jsonl` (satu objek JSON per baris).
Skema resmi ada di `schema/alert.schema.json`, validasi dengan
`python3 tools/validate_alerts.py alerts.jsonl`.

| Field | Tipe | Arti |
| :--- | :--- | :--- |
| `rule` | string | `night_upload` \| `dns_smuggling` \| `beaconing` \| `new_device` |
| `ts` | number | epoch detik kejadian |
| `time` | string | ISO 8601 di zona `Asia/Jakarta` (`2026-12-16T11:00:00+07:00`) |
| `src`, `dst` | string | IP sumber / tujuan (untuk DNS: domain tujuan) |
| `dst_port` | int | port tujuan (53 untuk DNS) |
| `severity` | string | `high` \| `medium` |
| `attck` | string | `T1041`, `T1048.003`, `T1071`, `T1200` |
| `detail` | string | ringkasan angka (byte, entropy, CV, MAC) |
| `triage` | string | `pending` -> `true_positive` \| `false_positive` \| `benign_but_expected` |
| `threat_intel` | object/null | diisi M5 (`enrich.py`), `null` bila belum |

Contoh:

```json
{"rule": "beaconing", "ts": 1797397440.0, "time": "2026-12-16T12:04:00+07:00", "src": "10.0.0.10", "dst": "198.51.100.7", "dst_port": 443, "severity": "high", "attck": "T1071", "detail": "25 conns, mean gap 10.0s, cv 0.000", "triage": "pending", "threat_intel": null}
```

Triage note (format di dashboard/laporan): `alert | verdict | alasan | ATT&CK | TI`.

## 4. Lab (M1 -> semua)

| Zona | Subnet | Host |
| :--- | :--- | :--- |
| internet | `10.10.1.0/24` | router `.2`, zeek `.3` |
| dmz | `10.10.2.0/24` | router `.2`, zeek `.3`, web `.10` (:80) |
| data | `10.10.3.0/24` | router `.2`, zeek `.3`, db `.10` (:5432) |
| office | `10.10.4.0/24` | router `.2`, zeek `.3`, staff `.10`, ntopng `.11` (:3000) |

Peta subnet -> zona dan matriks alur yang diizinkan ada di `policy/zones.yaml`.

## 5. Perintah baku

```bash
python3 -m engine.cli ingest --conn <conn.log> --dns <dns.log>
python3 -m engine.cli baseline --freeze
python3 -m engine.cli detect --out alerts.jsonl
tests/run_demo.sh
```

- `baseline` tanpa `--freeze` hanya preview; baseline beku hanya bisa diganti dengan
  `baseline --freeze --force` (menyerap semua data yang sudah di-ingest).
- `detect` hanya memeriksa trafik setelah `freeze_ts`.

## 6. Threshold (ringkas, detail di `docs/security-policy.md`)

| Kartu | Rule | Ambang |
| :--- | :--- | :--- |
| Night upload | `night_upload` | `orig_bytes >= max(20 MB, 3 x p95)` di luar 06:00–22:00 WIB |
| DNS smuggling | `dns_smuggling` | label > 50 char atau entropy > 3.5 atau > 50 query/300 s per (src, domain) |
| Beaconing | `beaconing` | >= 20 koneksi, CV `pstdev(gaps)/mean < 0.2` |
| New device | `new_device` | MAC belum ada di baseline, setelah freeze; satu alert per MAC |

Dedup: satu alert per `(rule, src, dst)` per bucket 15 menit (`COOLDOWN_SECONDS = 900`).
