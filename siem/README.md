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
