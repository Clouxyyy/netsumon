# siem/ — Dashboard & Alerting (M4)

Tujuan: dashboard *who-talks-to-whom* + alert + triage note.

## Hari 1: pilih SATU opsi (catat alasannya di sini)

| Opsi | Isi | VM | Setup |
| :--- | :--- | :--- | :--- |
| **1** | Loki + Grafana + ntopng | `B2s` (4 GB) | cepat |
| **2** | Wazuh (CDB list + active response) | `B2ms` (8 GB) | lebih lama |

## Struktur

- `wazuh/local_rules.xml` — rule `100100` (threat-intel via CDB) + `100110`.
- `loki-grafana/` — isi dengan `docker-compose.yml` + dashboard JSON (Opsi 1).

## Checklist M4

- [ ] Opsi dipilih + alasan ditulis.
- [ ] Panel: top talkers, byte per zona, alert terbaru, tren baseline vs aktual.
- [ ] Import `alerts.jsonl` (Opsi 1) atau kirim ke Wazuh (Opsi 2).
- [ ] Format *triage note*: `alert | verdict | alasan | ATT&CK | TI`.
- [ ] `siem/README.md` + screenshot setup.

## Catatan

- Loki/Grafana **tidak** punya graf alur bawaan → tetap butuh **ntopng** untuk
  *who-talks-to-whom*.

## Keputusan M4: Opsi 1 (Loki + Grafana + ntopng)

Alasan: waktu pengerjaan singkat, stack lebih ringan dari Wazuh (cukup VM `B2s`), dan
graf *who-talks-to-whom* sudah dilayani ntopng (UI di port 3000, sudah ada di
`docker-compose.yml`). Grafana dipasang di port 3001 supaya tidak bentrok dengan ntopng.
Enrichment threat intel dikerjakan engine/M5 (bukan fitur Loki).
