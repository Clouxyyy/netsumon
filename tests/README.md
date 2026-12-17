# tests/ — Simulation, Testing & Docs (M6)

Tujuan: skrip simulasi 4 kartu + validasi TP/FP + laporan.

## Fixture (sudah ada)

`gen_sample.py` menghasilkan log sintetis: `sample/conn.normal.log`, `dns.normal.log`
(baseline) dan `conn.attack.log`, `dns.attack.log` (4 kartu). Jalankan:

```bash
python3 tests/gen_sample.py
```

## Skrip kartu **live** (buat di `tests/cards/`)

| File | Kartu | Alat |
| :--- | :--- | :--- |
| `night_upload.sh` | Night upload | `iperf3` / `scp` file 50–100 MB |
| `dns_smuggling.py` | DNS smuggling | query hex panjang ke `evil.test` |
| `beaconing.sh` | Beaconing | `curl` tiap 10 s ke satu IP |
| `new_device.sh` | New device | jalankan container baru di Office LAN |


Semua kartu mengambil target dari environment variable supaya bisa dipakai di lab v2:

| Variabel | Default | Dipakai |
| :--- | :--- | :--- |
| `TARGET_IP` | `203.0.113.81` (`ext`) | night upload, beaconing |
| `TARGET_PORT` | `5201` / `80` | night upload, beaconing |
| `DNS_RESOLVER` | `172.16.10.53` | dns smuggling |
| `NEW_MAC` / `NEW_IP` | `02:42:0a:00:be:03` / `192.168.10.88` | new device |

`night_upload.sh` menolak menembak kalau dijalankan pada 06:00-22:00 (memang begitu
kebijakannya); untuk uji cepat, ubah jam container seperti petunjuk di skrip.
`new_device.sh` butuh `--cap-add NET_ADMIN` agar bisa menambah rute lewat `rtr`;
tanpa itu trafiknya tidak melewati sensor.


## Urutan validasi (wajib)

1. Jalankan trafik **normal ≥ 60 menit**.
2. `python3 -m engine.cli ingest ...normal...`
3. `python3 -m engine.cli baseline --freeze`
4. Baru jalankan kartu → ingest → `detect`.
5. Tiap kartu harus menghasilkan **tepat 1** alert. Isi tabel bukti.

Atau satu perintah (memakai sampel):

```bash
tests/run_demo.sh
```

Script menjalankan reset → ingest normal → `baseline --freeze` → detect (harus 0 alert) →
ingest attack → detect (harus 4 alert) → validasi `tools/validate_alerts.py`.

## Checklist M6

- [ ] 4 skrip kartu live berfungsi.
- [ ] `docs/security-policy.md` final (cocok dengan `engine/config.py`).
- [ ] Tabel bukti: kartu → perintah → alert → triage.
- [ ] Laporan PDF di `docs/report/`.
