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


## Cara menjalankan 4 skrip kartu (live di VM Azure)

| Kartu | Perintah (dijalankan dari host VM) | Catatan |
| :--- | :--- | :--- |
| **Night upload** | `bash tests/cards/night_upload.sh` | Otomatis `docker exec staff iperf3 ...`. Jalankan di luar 06:00–22:00 WIB (atau ubah jam container untuk uji cepat). |
| **DNS smuggling** | `docker exec -i staff python3 - < tests/cards/dns_smuggling.py` | Mengirim query UDP langsung ke resolver lab `172.16.10.53` (bukan `127.0.0.11`). |
| **Beaconing** | `docker exec -i staff sh < tests/cards/beaconing.sh` | 25 koneksi HTTP teratur tiap 10 detik ke `203.0.113.81:80` (CV < 0.2). |
| **New device** | `bash tests/cards/new_device.sh` | Menjalankan container baru `intruder` (`02:42:0a:00:be:03`) di `netsumon_office` lalu akses lintas zona ke `web` (`172.16.10.10`). |

## Urutan validasi (wajib)

1. Jalankan trafik **normal ≥ 60 menit** (fase *learning*).
2. `python3 -m engine.cli ingest --conn <conn.log> --dns <dns.log>`
3. `python3 -m engine.cli baseline --freeze`
4. Pastikan deteksi pada data normal menghasilkan **0 alert**: `python3 -m engine.cli detect`
5. Baru jalankan 4 kartu satu per satu → `ingest` → `detect --out alerts.jsonl`.
6. Validasi skema: `python3 tools/validate_alerts.py alerts.jsonl`.
7. Tiap kartu harus menghasilkan **tepat 1** alert (total 4 alert). Isi tabel bukti di `docs/report/report.md`.

### Kenapa baseline harus di-*freeze* sebelum kartu dijalankan?

Fase *learning* bertujuan merekam pola trafik normal sebagai acuan (`p95` volume upload per pasangan host + daftar MAC perangkat resmi). Jika baseline **tidak di-freeze** (atau di-freeze ulang *setelah* kartu serangan dijalankan):
- **Polusi statistik (`night_upload`):** transfer besar 80 MB dari kartu serangan akan ikut masuk hitungan baseline, menaikkan nilai `p95` sehingga ambang `3 x p95` melonjak dan serangan dianggap "normal" (*false negative*).
- **Polusi daftar MAC (`new_device`):** alamat MAC penyusup (`02:42:0a:00:be:03`) akan tersimpan sebagai perangkat resmi di baseline, sehingga tidak akan pernah memicu alert `new_device`.
- **Batas waktu deteksi (`freeze_ts`):** `engine` hanya mengevaluasi trafik yang terjadi *setelah* stempel waktu `freeze_ts`; tanpa freeze, tidak ada batas tegas antara fase belajar dan fase pemantauan.

Atau jalankan validasi offline satu perintah (memakai fixture sampel):

```bash
tests/run_demo.sh
```

Script menjalankan reset → ingest normal → `baseline --freeze` → detect (harus 0 alert) →
ingest attack → detect (harus 4 alert) → validasi `tools/validate_alerts.py`.

## Checklist M6

- [x] 4 skrip kartu live siap di `tests/cards/`.
- [x] `docs/security-policy.md` final (sinkron dengan `engine/config.py`).
- [x] Validasi offline 1 alert per kartu lulus (`tests/sample/` + unit test).
- [ ] Validasi live di VM Azure + tabel bukti lengkap (menunggu integrasi live).
- [ ] Laporan PDF final di `docs/report/` (draf siap di `docs/report/report.md`).
