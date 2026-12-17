# scripts/demo/ — skrip gladi demo

Semua skrip dijalankan **di VM** (butuh `docker`, `nsenter`, `tc`, `nft`, dan file milik root).

```bash
cd ~/netsumon
sudo bash scripts/demo/demo.sh        # menu interaktif
```

## Skrip

| Skrip | Fungsi | Mengubah data? |
| :--- | :--- | :--- |
| `0-check.sh` | Pre-flight: docker, container, mirror `mon0p`, nft, baseline, SIEM, ntopng, port | tidak |
| `1-reset.sh` | Hapus `data/*`, `sensor/logs/*`, volume Loki + posisi Promtail, lalu `infra/up.sh` | **ya** |
| `2-setup.sh` | `infra/up.sh` + `verify.sh` + SIEM + fix ntopng + learning + `baseline --freeze` | ya (baseline) |
| `3-attack.sh` | Jalankan kartu lalu tunggu alert muncul | ya (alert) |
| `9-status.sh` | Satu tampilan: container, baseline, alert per rule, layanan, validasi | tidak |
| `demo.sh` | Menu interaktif dari semua di atas | ikut pilihan |

## Urutan demo normal

```bash
sudo bash scripts/demo/1-reset.sh                 # kembali ke nol
sudo LEARNING_MIN=5 bash scripts/demo/2-setup.sh  # learning cepat (default 60 menit)
sudo bash scripts/demo/3-attack.sh beaconing
sudo bash scripts/demo/3-attack.sh dns
sudo NIGHT_FORCE=1 bash scripts/demo/3-attack.sh night
sudo bash scripts/demo/3-attack.sh newdevice
sudo bash scripts/demo/9-status.sh
```

Atau sekaligus:

```bash
sudo bash scripts/demo/3-attack.sh all
```

## Variabel environment

| Variabel | Default | Arti |
| :--- | :--- | :--- |
| `DEMO_YES=1` | `0` | Lewati semua konfirmasi `[y/N]` |
| `KEEP_EVIDENCE=1` | `0` | Saat reset, salin `alerts.jsonl` ke `docs/evidence/` dulu |
| `LEARNING_MIN` | `60` | Menit trafik normal untuk baseline |
| `NIGHT_FORCE=1` | `0` | Jalankan night upload siang hari dengan override `WORK_START=17 WORK_END=23` |

## Catatan penting

- **`night_upload` butuh jam di luar 06:00–22:00 WIB.** Untuk demo siang, pakai
  `NIGHT_FORCE=1`; skrip akan mencetak peringatan bahwa override dipakai.
  Jangan mengubah jam container (`date -s` ditolak tanpa `CAP_SYS_TIME`), dan jangan
  memakai `NETSUMON_TZ=Etc/GMT+6` (membuat offset `time` jadi `-06:00` dan validator gagal).
- **`1-reset.sh` menghapus data.** Semua alert dan log Zeek lama hilang; Loki mulai kosong.
- **ntopng** di-recreate oleh `2-setup.sh` karena `ntopng-redis` menempel ke container
  `sensor` yang lama; tanpa ini `:3000` mati (`Connection refused`).
- **Akses browser** dari laptop lewat tunnel SSH; `0-check.sh`, `9-status.sh`, dan
  `demo.sh` mencetak perintahnya.
