# Progress — Network Flow Watch

> Dihasilkan dari GitHub Issues. Jangan edit manual; jalankan
> `scripts/progress.sh --write`. Sumber kebenaran: Issues + Project board.

**Total:** 48 · **Done:** 39 · **In Progress:** 0 · **Todo:** 9

`████████░░` **81%** selesai

## Ringkasan per modul

| Modul | Total | Done | In Progress | Todo | Progress |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `infra` | 8 | 6 | 0 | 2 | `███████░░░` 75% |
| `sensor` | 6 | 6 | 0 | 0 | `██████████` 100% |
| `engine` | 8 | 8 | 0 | 0 | `██████████` 100% |
| `siem` | 7 | 6 | 0 | 1 | `████████░░` 85% |
| `threat-intel` | 5 | 5 | 0 | 0 | `██████████` 100% |
| `tests` | 8 | 7 | 0 | 1 | `████████░░` 87% |
| `docs` | 14 | 8 | 0 | 6 | `█████░░░░░` 57% |
| `integration` | 4 | 2 | 0 | 2 | `█████░░░░░` 50% |

## Papan (Todo / In Progress / Done)

| Todo (9) | In Progress (0) | Done (39) |
| :--- | :--- | :--- |
| #29 siem: README + screenshot setup |  | #1 infra: provision Azure VM B2s (plain Ubuntu, SSH key, static IP) |
| #53 tests: tabel validasi satu alert per kartu |  | #2 infra: lengkapi docker-compose 4 zona + container router |
| #55 docs: draf laporan PDF + bukti |  | #3 infra: aktifkan IP forwarding + NAT di router |
| #57 docs: infra README + screenshot (dukung M1) |  | #4 infra: verifikasi konektivitas lintas zona (staff -> web) |
| #59 integration: merge semua PR dan deploy ke Azure |  | #5 infra: aktifkan NTP (chrony) dan dokumentasikan |
| #65 integration: gladi demo + tiap anggota bisa jelaskan modulnya |  | #6 infra: catatan mekanisme sensor di Docker + blind spot intra-zona |
| #89 infra: nmap dnsresolve di verify.sh butuh dnsmasq di container pemanggil |  | #7 sensor: aktifkan JSON logging untuk conn.log dan dns.log |
| #90 infra: data/ dan sensor/logs/ dimiliki root, butuh dokumentasi cleanup |  | #8 sensor: load policy DNS + rotasi log |
| #92 docs: selaraskan panduan (Wazuh) dengan Loki |  | #9 sensor: validasi field conn.log yang dipakai engine |

> Board hidup: GitHub → Projects → netsumon.
