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


## Menjalankan stack dashboard

```bash
cd siem/loki-grafana
mkdir -p data
# alert dari engine M3 (kontrak docs/kontrak.md §3):
python3 -m engine.cli detect --out siem/loki-grafana/data/alerts.jsonl   # dari root repo
docker compose up -d
```

- Grafana: `http://localhost:3001` (admin/admin), dashboard **Network Flow Watch**.
- ntopng: `http://<ip-vm>:3000` (dari docker-compose.yml root).
- Di VM, Promtail membaca `sensor/logs/conn*.log` dan `sensor/logs/current/conn*.log`.
  Untuk uji lokal tanpa Zeek, pakai `siem/loki-grafana/.env` berisi `ZEEK_LOGS=./testdata`.
- Alert lama (> 3 jam) muncul ±1–2 menit setelah masuk (Loki harus flush dulu).
- Panel "aktual vs 1 jam sebelumnya" adalah pembanding sederhana. Baseline resmi
  (p95 per pasangan src/dst/port) ada di database engine (`baseline_stats`), bukan di Loki.

## Format Triage Note

Engine menulis `triage: pending`. Verdict diputuskan manusia dan dicatat per alert.

| Kolom | Isi |
| :--- | :--- |
| Alert | rule + src → dst + waktu |
| Verdict | `pending` / `true_positive` / `false_positive` / `benign_but_expected` |
| Alasan | bukti: potongan log, byte count, nilai entropy/CV |
| ATT&CK | teknik MITRE (field `attck`, dipetakan M5) |
| TI | hasil threat intel IP (field `threat_intel`, diisi M5) |
| Oleh / Kapan | siapa yang triage, dan kapan |

Contoh:

| Alert | Verdict | Alasan | ATT&CK | TI |
| :--- | :--- | :--- | :--- | :--- |
| night_upload 10.0.0.10 → 203.0.113.9 02:00 | true_positive | 60 MB keluar jam 02:00 WIB, di atas ambang 20 MiB | T1041 | (isi M5) |
