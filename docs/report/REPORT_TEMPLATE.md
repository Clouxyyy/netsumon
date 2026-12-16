# Laporan — Network Flow Watch (Idea 7)

> Template. Ganti isi `[...]`. Setiap temuan **wajib** ada bukti.

## 1. Pendahuluan & Tujuan
[Masalah pemantauan trafik, ruang lingkup, tujuan proyek.]

## 2. Arsitektur & Infrastruktur Azure
- Diagram 4 zona + router + sensor + mgmt + threat intel.
- Spesifikasi VM (`B2s`/`B2ms`) + region.
- **Mekanisme sensor di Docker** + blind spot intra-zona.

## 3. Implementasi Modul
- Sensor (Zeek/JSON): [kolom yang dipakai, rotasi]
- Baseline & Anomaly Engine: [4 detektor, rumus]
- Dashboard/SIEM: [opsi yang dipilih, panel]
- Threat Intel + ATT&CK: [sumber, snapshot, pemetaan]

## 4. Kebijakan Keamanan & Ambang
[Ringkas `docs/security-policy.md`.]

## 5. Hasil Pengujian & Bukti

### Baseline
[Screenshot dashboard + ringkasan trafik normal.]

### Kartu 1 — Night upload
| Item | Isi |
| :--- | :--- |
| Perintah simulasi | `[cmd]` |
| Alert | `[time, src, dst, bytes]` |
| Bukti | [screenshot + potongan conn.log] |
| Threat intel | [hasil OTX/AbuseIPDB] |
| ATT&CK | T1041 |
| Triage | True positive — [alasan] |

### Kartu 2 — DNS smuggling
[Idem. ATT&CK T1048.003.]

### Kartu 3 — Beaconing
[Idem. ATT&CK T1071.]

### Kartu 4 — New device
[Idem. ATT&CK T1200.]

## 6. Pembagian Kerja & Kesimpulan
[Tabel 6 anggota + `git log` ringkas + evaluasi.]
