# Progress — Network Flow Watch

> Dihasilkan dari GitHub Issues. Jangan edit manual; jalankan
> `scripts/progress.sh --write`. Sumber kebenaran: Issues + Project board.

**Total:** 43 · **Done:** 13 · **In Progress:** 0 · **Todo:** 30

`███░░░░░░░` **30%** selesai

## Ringkasan per modul

| Modul | Total | Done | In Progress | Todo | Progress |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `infra` | 6 | 6 | 0 | 0 | `██████████` 100% |
| `sensor` | 6 | 0 | 0 | 6 | `░░░░░░░░░░` 0% |
| `engine` | 7 | 7 | 0 | 0 | `██████████` 100% |
| `siem` | 6 | 0 | 0 | 6 | `░░░░░░░░░░` 0% |
| `threat-intel` | 5 | 0 | 0 | 5 | `░░░░░░░░░░` 0% |
| `tests` | 8 | 1 | 0 | 7 | `█░░░░░░░░░` 12% |
| `docs` | 11 | 2 | 0 | 9 | `█░░░░░░░░░` 18% |
| `integration` | 4 | 0 | 0 | 4 | `░░░░░░░░░░` 0% |

## Papan (Todo / In Progress / Done)

| Todo (30) | In Progress (0) | Done (13) |
| :--- | :--- | :--- |
| #7 sensor: aktifkan JSON logging untuk conn.log dan dns.log |  | #1 infra: provision Azure VM B2s (plain Ubuntu, SSH key, static IP) |
| #8 sensor: load policy DNS + rotasi log |  | #2 infra: lengkapi docker-compose 4 zona + container router |
| #9 sensor: validasi field conn.log yang dipakai engine |  | #3 infra: aktifkan IP forwarding + NAT di router |
| #10 sensor: validasi field dns.log yang dipakai engine |  | #4 infra: verifikasi konektivitas lintas zona (staff -> web) |
| #11 sensor: dokumentasikan rotasi log dan budget disk |  | #5 infra: aktifkan NTP (chrony) dan dokumentasikan |
| #12 sensor: simpan sampel conn/dns (bukan pcap) |  | #6 infra: catatan mekanisme sensor di Docker + blind spot intra-zona |
| #20 siem: putuskan Opsi 1 (Loki) vs Opsi 2 (Wazuh) + alasan |  | #13 engine: review dan dokumentasikan skema flow store |
| #21 siem: setup stack dashboard |  | #14 engine: verifikasi baseline freeze (p95 + daftar MAC) |
| #23 siem: panel who-talks-to-whom + tren baseline |  | #15 engine: implementasi 4 detektor dengan ambang numerik |
| #25 siem: sambungkan alert (alerts.jsonl atau rule 100100) |  | #16 engine: dedup/cooldown alert per rule/src/dst |
| #27 siem: definisikan format triage note |  | #17 engine: unit test tiap detektor |
| #29 siem: README + screenshot setup |  | #18 engine: pastikan tidak false-positive di data normal |
| #31 threat-intel: verifikasi enrichment degrade tanpa API key |  | #19 engine: tulis README alur ingest-baseline-detect |
| #33 threat-intel: snapshot hasil lookup sebelum demo |  |  |
| #35 threat-intel: build_cdb.py (snapshot -> CDB list Wazuh) |  |  |
| #37 threat-intel: dokumentasikan env var dan rate limit |  |  |
| #39 threat-intel: map alert ke ATT&CK |  |  |
| #41 threat-intel: tulis unit test engine (dukung M3) |  |  |
| #43 tests: skrip kartu live night upload |  |  |
| #45 tests: skrip kartu live DNS smuggling |  |  |
| #47 tests: skrip kartu live beaconing |  |  |
| #49 tests: skrip kartu live new device |  |  |
| #51 tests: finalisasi security-policy (ambang + ekspektasi) |  |  |
| #53 tests: tabel validasi satu alert per kartu |  |  |
| #55 docs: draf laporan PDF + bukti |  |  |
| #57 docs: infra README + screenshot (dukung M1) |  |  |
| #59 integration: merge semua PR dan deploy ke Azure |  |  |
| #61 integration: learning 60 menit lalu freeze baseline di live |  |  |
| #63 integration: jalankan 4 kartu live + ambil bukti |  |  |
| #65 integration: gladi demo + tiap anggota bisa jelaskan modulnya |  |  |

> Board hidup: GitHub → Projects → netsumon.
