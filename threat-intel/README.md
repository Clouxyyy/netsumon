# threat-intel/ — Threat Intel & MITRE ATT&CK (M5)

Modul ini memperkaya (*enrich*) alert anomali dengan reputasi IP eksternal dari **AlienVault OTX** dan **AbuseIPDB**, menyediakan *snapshot* lokal agar demo tahan gangguan jaringan/rate limit, serta memetakan setiap skenario deteksi ke **MITRE ATT&CK**.

## Struktur File

| File / Folder | Fungsi |
| :--- | :--- |
| `enrich.py` | Lookup reputasi IP ke OTX & AbuseIPDB, auto-load `.env`, cache ke `snapshots/`, dan *degrade* aman bila API key kosong |
| `build_cdb.py` | Mengonversi hasil JSON di `snapshots/` menjadi CDB list (`ip:desc`) di `siem/wazuh/alienvault-reputation` |
| `snapshots/` | Cache hasil lookup JSON per IP (`<ip>.json`) untuk mode offline saat demo |

## Konfigurasi `.env` dan Rate Limit API

1. Buat file `.env` di root repositori (`../.env`). **Jangan pernah commit `.env` ke Git.**
~~~env
OTX_API_KEY=isi_api_key_alienvault_otx_anda
ABUSEIPDB_API_KEY=isi_api_key_abuseipdb_anda
~~~
2. Jika kedua key kosong, `enrich.py` tetap berjalan normal tanpa crash (`"ok": false`).
3. **Batas Rate Limit (Free Tier):**
   - **AlienVault OTX:** umumnya ~10.000 request/jam untuk akun terautentikasi.
   - **AbuseIPDB (Free Plan):** maksimal **1.000 pengecekan/hari** pada endpoint `/api/v2/check`.
   - `enrich.py` membaca `snapshots/<ip>.json` secara default kecuali diberi flag `--refresh`.

## Alur Snapshot & Wazuh CDB Sebelum Demo

~~~bash
python3 threat-intel/enrich.py --ip 203.0.113.9
python3 threat-intel/enrich.py --alerts alerts.jsonl --out alerts.enriched.jsonl
python3 threat-intel/build_cdb.py
~~~

## Pemetaan MITRE ATT&CK

| Kartu Skenario | Rule ID | Taktik | Teknik | Keterangan |
| :--- | :--- | :--- | :--- | :--- |
| **Night upload** | `night_upload` | Exfiltration | `T1041` | Exfiltration Over C2 Channel (`orig_bytes` besar di luar 06:00–22:00) |
| **DNS smuggling** | `dns_smuggling` | Exfiltration | `T1048.003` | Exfiltration Over Unencrypted Non-C2 Protocol (label/entropi/rate DNS tinggi) |
| **Beaconing** | `beaconing` | Command and Control | `T1071` | Application Layer Protocol (koneksi periodik C2 dengan CV < 0.2) |
| **New device** | `new_device` | Initial Access | `T1200` | Hardware Additions (alamat MAC baru di luar *baseline*) |
