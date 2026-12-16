# Panduan Lengkap Final Project: Network Flow Watch (Idea 7)

**Mata Kuliah:** Network Security (ET234302) — Institut Teknologi Sepuluh Nopember (ITS)  
**Topik Proyek:** Idea 7 — **Network Flow Watch** (*"Know who talks to whom, and when it changes"*)  
**Materi Acuan:** Week 13 (*Security Technologies & Network Security Data*) & Week 14 (*Alerts, Threat Intelligence & Vulnerability Assessment*)  
**Jumlah Anggota:** 6 Orang  
**Target Selesai:** Kamis, 17 Desember 2026 (Siang) | **Presentasi:** Jumat, 18 Desember 2026 (Week 16)

> **Prinsip kerja proyek ini:** *See the traffic → record it → baseline it → alert on change → enrich → triage.*
> Setiap klaim di laporan harus punya bukti (log, screenshot, query). "Berjalan" saja tidak cukup; harus **terbukti**.

---

## 1. Gambaran Umum Proyek

**Network Flow Watch** adalah sistem pemantauan lalu lintas jaringan yang mencatat seluruh aliran komunikasi antar-zona (*who talks to whom, how much*), membangun *baseline* pola trafik normal, lalu mendeteksi dan memunculkan *alert* secara otomatis ketika terjadi perubahan atau anomali.

Setiap *alert* yang muncul tidak dibiarkan mentah, melainkan:
1. Diverifikasi kebenarannya (*True Positive* vs *False Positive*) dengan **triage note**.
2. Diperkaya (*enriched*) dengan **Threat Intelligence** (reputasi IP eksternal) dan dipetakan ke teknik **MITRE ATT&CK**.

**Definisi "selesai" (Definition of Done):**
- 4 kartu wajib memicu *alert* yang **bisa diulang** (deterministik) saat demo.
- Tiap *alert* punya *triage note* + hasil *threat intel* + label ATT&CK.
- Dashboard menampilkan *who-talks-to-whom* dan tren *baseline* vs aktual.

---

## 2. Arsitektur Sistem & Infrastruktur Azure

### A. Arsitektur Jaringan (Sesuai Slide Week 15)

```text
                     ┌───────────────────────────────┐
                     │           INTERNET            │
                     └───────────────┬───────────────┘
                                     │
   ┌───────────┐   ┌───────────┐   ┌─┴─────────┐   ┌────────────┐
   │    DMZ    │   │ DATA ZONE │   │ OFFICE LAN│   │ zona lain  │
   └─────┬─────┘   └─────┬─────┘   └─────┬─────┘   └─────┬──────┘
         │               │               │               │
         └───────────────┴───────┬───────┴───────────────┘
                                 │  semua trafik ANTAR-zona lewat sini
                     ┌───────────┴────────────┐
                     │  ROUTER & FIREWALL     │  container router (choke point)
                     │  + SENSOR (Zeek)       │  Zeek inline / attach ke semua bridge
                     └───────────┬────────────┘
                                 │ conn.log / dns.log (JSON)
                                 ▼
                     ┌────────────────────────┐        ┌──────────────────────────────┐
                     │       MGMT ZONE        │◄───────│ Threat Intel                  │
                     │ 1. Flow store          │        │ (OTX / AbuseIPDB, snapshot)   │
                     │ 2. Baseline engine     │        └──────────────────────────────┘
                     │ 3. Dashboard + alert   │
                     └────────────────────────┘
```

> ⚠️ **Realita Docker (WAJIB dibaca):** Di satu VM, "port mirroring" ala switch fisik **tidak ada**. Docker memakai Linux bridge per network. Jadi sensor **tidak** otomatis melihat salinan trafik. Pilih salah satu:
> 1. **Attach container Zeek ke keempat bridge zona** (`internet`, `dmz`, `data`, `office`) → Zeek melihat trafik yang melewati tiap bridge.
> 2. **Jalankan Zeek di dalam container router** (inline) → melihat semua trafik yang dirutekan antar-bridge (paling bersih untuk "antar-zona").
>
> **Blind spot yang harus ditulis di laporan:** trafik **intra-zona** (2 container di bridge yang sama) tidak melewati router, jadi tidak terlihat oleh sensor-di-router. Ini penting untuk kartu *New device* — pastikan device baru berkomunikasi **lintas zona** agar tertangkap.

### B. Komponen Utama yang Harus Dibangun

1. **Zona & Router:** 4 zona (`Internet`, `DMZ`, `Data zone`, `Office LAN`) sebagai *custom bridge networks* Docker + satu container `router` (mis. image Alpine/Ubuntu dengan `iptables`/`nftables` + IP forwarding). Semua rute antar-zona lewat router.
2. **Sensor:** **Zeek** (wajib, karena menghasilkan `conn.log` & `dns.log` berformat JSON) di router atau di semua bridge. Suricata **opsional** sebagai pelengkap *signature alert*.
3. **Flow store + Baseline & Anomaly Engine:** skrip Python yang membaca `conn.log`/`dns.log` JSON, menyimpan flow ke SQLite/Postgres, mempelajari baseline `(src, dst, dst_port, orig_bytes, interval, src_mac)`, dan menandai penyimpangan.
4. **Dashboard *Who-Talks-to-Whom* & Alerts.** Pilih **satu** opsi di Hari 1 (jangan campur):
   - **Opsi 1 — Ringan (VM `B2s`, 4 GB):** **Loki + Grafana** untuk log + **ntopng** (atau panel Grafana dari tabel flow di SQLite/Postgres) untuk graf *who-talks-to-whom*. Catatan: Loki/Grafana **tidak** punya graf alur bawaan — komponen graf tetap perlu.
   - **Opsi 2 — Lengkap (VM `B2ms`, 8 GB):** **Wazuh** (sesuai slide Week 13/14, punya *CDB list* + *active response* `firewall-drop`). Wazuh juga bukan tool graf — tetap pasangkan **ntopng** untuk visual alur.
5. **Threat Intelligence & Triage Note:** cek IP eksternal ke **AlienVault OTX** dan/atau **AbuseIPDB**, lalu tulis *triage note* (TP/FP + alasan) per *alert*.
   - Di **Wazuh**: pakai *CDB list* + rule `100100` + *active response*.
   - Di **Loki/Grafana**: enrichment dikerjakan oleh **engine Python** (bukan fitur bawaan), lalu hasilnya ditulis ke log/dashboard.

> **Keputusan Hari 1:** Opsi 1 vs Opsi 2 mengubah siapa pemilik `siem/` vs `engine/` dan cara integrasi threat intel. Putuskan sebelum coding paralel dimulai.

### C. Aturan Azure for Students
> Spesifikasi lengkap + prosedur Stop/Resize/Deallocate ada di
> [`infra/README.md`](../infra/README.md). Ringkasnya:

- Gunakan **1 akun Azure for Students** milik salah satu anggota (kredit USD 100, 12 bulan).
- Pilih image **plain Ubuntu** (jangan beli image berbayar di Marketplace).
- **Wajib Stop (Deallocate) VM lewat Azure Portal** bila tidak dipakai. `sudo shutdown` di Ubuntu **tidak** menghentikan tagihan.
- Estimasi biaya di *Indonesia Central*:
  - `B2s` (2 vCPU, 4 GB RAM): ~USD 0.048/jam (~USD 8/minggu).
  - `B2ms` (2 vCPU, 8 GB RAM): ~USD 0.095/jam (~USD 16/minggu).
  - *Tips:* mulai `B2s`; jika RAM kurang saat pasang Wazuh, *Stop* → *Resize* ke `B2ms` (disk tetap).

---

## 3. Empat Skenario Uji Wajib (*Cards Only for Idea 7*)

Saat demo Week 16, sistem wajib mendeteksi dan memunculkan *alert* + *triage note* untuk 4 skenario berikut. **Ambang dibuat numerik** agar *Accuracy* bisa dinilai objektif (sesuaikan setelah baseline terbentuk).

| No | Card | Deskripsi | Simulasi (alat) | Aturan Deteksi Awal (tuning) |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Night upload** | Eksfiltrasi data besar / di luar jam kerja. | `iperf3` / `scp` / `curl -T` file 50–100 MB dari `Data`/`Office` ke `Internet`. | `orig_bytes` per `(src,dst)` **> 3× p95 baseline** **dan** di luar jam 06:00–22:00 **dan** total **> 20 MB**. |
| **2** | **DNS smuggling** | Data disembunyikan di query DNS (*tunneling*). | Skrip Python mengirim query `<base32/hex>.evil.test`; atau `dnscat2` (server di Internet). | Panjang label **> 50 char** **atau** entropi Shannon subdomain **> 3.5** **atau** query/5 menit per `(src, domain)` **> 50**. |
| **3** | **Beaconing** | Komunikasi periodik ke C2 (interval teratur). | Loop `curl`/TCP tiap ~10 s ke satu IP eksternal. | **≥ 20 koneksi** ke `dst` sama dengan **koefisien variasi inter-arrival < 0.2** (jitter rendah). |
| **4** | **New device** | Perangkat/IP baru tak ada di baseline. | Jalankan container/host baru di `Office LAN`/`DMZ`, lalu komunikasi **lintas zona**. | **MAC** (`src_mac` di `conn.log` / DHCP) belum ada di baseline **setelah fase learning ditutup**. |

### Aturan penting supaya tidak *false positive* saat demo
- **Fase learning:** jalankan trafik normal **≥ 60 menit**, hitung baseline (p95, rata-rata, daftar MAC), lalu **freeze**. Baru jalankan kartu. Catat urutan ini di laporan.
- **Identitas device pakai MAC, bukan IP.** IP berubah karena DHCP → kalau pakai IP, device lama bisa dianggap "baru".
- **Dedup / cooldown alert:** satu alert per `(rule, src, dst, bucket 5 menit)`, cooldown 15 menit. Tanpa ini, satu anomali bisa membanjiri dashboard dan menurunkan nilai.
- **Jam sistem:** pastikan NTP aktif (`chrony`/`systemd-timesyncd`). Deteksi beaconing dan korelasi waktu bergantung pada clock yang sinkron.
- **Snapshot feed TI sebelum demo:** simpan hasil OTX/AbuseIPDB ke file lokal agar tidak kena rate-limit/offline saat presentasi.

---

## 4. Pembagian Tugas (6 Anggota) & Struktur Repo

Setiap anggota memegang **folder dan branch terpisah** agar kontribusi di `git log` terbaca jelas dan merata.

| Anggota | Peran | Tanggung Jawab Utama | Folder & Branch |
| :--- | :--- | :--- | :--- |
| **1** | **Azure Infra & Network** | VM Azure, Docker Compose, 4 zona + container router/firewall, **mekanisme sensor (attach semua bridge / inline)**, NTP. | `infra/` (`feat/azure-infra`) |
| **2** | **Network Sensor (Zeek)** | Instalasi Zeek, **output JSON** (`LogAscii::use_json`), `conn.log`/`dns.log`, validasi penangkapan + dokumentasi blind spot. | `sensor/` (`feat/zeek-sensor`) |
| **3** | **Baseline & Anomaly Engine** | Flow store (SQLite/Postgres), baseline + detektor 4 kartu (ambang numerik), dedup/cooldown. | `engine/` (`feat/anomaly-engine`) |
| **4** | **Dashboard & Alerting** | Wazuh **atau** Loki+Grafana **+ ntopng** (graf *who-talks-to-whom*), custom rules, format *triage note*. | `siem/` (`feat/dashboard-siem`) |
| **5** | **Threat Intel & ATT&CK** | Integrasi OTX/AbuseIPDB (cache + snapshot), CDB list (jika Wazuh), pemetaan alert → MITRE ATT&CK. | `threat-intel/` (`feat/threat-intel`) |
| **6** | **Simulation, Testing & Docs** | Skrip simulasi baseline + 4 kartu, validasi TP/FP, **`docs/security-policy.md`**, `README.md`, laporan PDF. | `tests/`, `docs/` (`feat/sim-and-docs`) |

> **Pemilik *security policy*:** Anggota 6 (utama) dibantu Anggota 3. Rubrik *Accuracy* menilai "alert sesuai kebijakan", jadi kebijakannya harus **ada sebagai deliverable**, bukan hanya di kepala.

### Struktur Folder Repositori
```text
network-flow-watch/
├── .gitignore            # .env, *.pcap, keys, venv
├── README.md
├── infra/                # docker-compose.yml, definisi 4 network, router/firewall
├── sensor/               # local.zeek (JSON logging), cara attach ke bridge
├── engine/               # flow store + baseline + 4 detektor + dedup
├── siem/                 # Wazuh rules/CDB  ATAU  Loki+Grafana+ntopng
├── threat-intel/         # skrip enrichment OTX/AbuseIPDB + snapshot feed
├── tests/                # simulasi baseline & 4 kartu (iperf3, dnscat2, curl loop)
└── docs/                 # security-policy.md, diagram, screenshot, draf PDF
```

---

## 5. Timeline Sprint 3 Hari (Target Selesai Kamis Siang)

| Hari / Tanggal | Fase | Target Utama | Aktivitas Tim |
| :--- | :--- | :--- | :--- |
| **Senin, 14 Des** | **Fase 1: Setup & Fondasi** | Repo, Tracker, VM, **keputusan Opsi 1/2** | Buat *private repo*, invite anggota + `Arrizki16`, GitHub Projects + Issues. **Putuskan dashboard (Loki vs Wazuh)** & mekanisme sensor. Sepakati skema JSON `conn.log`/`dns.log`. Anggota 1 buat VM; Anggota 6 tulis kerangka `security-policy.md`. |
| **Selasa, 15 Des** | **Fase 2: Build Paralel** | Semua modul jadi | Kerja paralel di branch. Anggota 3–6 kerja dari **sampel JSON** tiruan tanpa menunggu Azure. Anggota 5 siapkan **snapshot feed TI**. |
| **Rabu, 16 Des** | **Fase 3: Integrasi & Uji** | Sistem *live* + 4 kartu terbukti | Merge PR pagi, deploy, sambungkan alur. Jalankan **learning 60 menit → freeze → 4 kartu**, ambil screenshot + potongan log tiap temuan. |
| **Kamis, 17 Des (Pagi–Siang)** | **Fase 4: Freeze & Laporan** | Deliverables beres | *Code freeze*, rapikan README + `security-policy.md`, selesaikan **1 PDF**, cek `git log` semua anggota. |
| **Kamis, 17 Des (Sore–Malam)** | **Persiapan Demo** | Siap presentasi | Gladi *live*, bagi materi bicara, latih tiap anggota menjelaskan kodenya (*Level of Understanding*). |
| **Jumat, 18 Des** | **Demo Day (Week 16)** | Presentasi Final | Demo *live* + Q&A. |

---

## 6. Aturan Git & GitHub Projects

1. **Identitas Git benar:** jalankan `git config user.name` & `git config user.email` (sesuai akun GitHub) sebelum commit pertama.
2. **Pull Request:** jangan push langsung ke `main`. Branch per modul, kaitkan Issue (`Closes #<nomor>`), *merge* dengan **Merge commit** (jangan *squash* gabungan kerja orang lain).
3. **Commit bertahap:** 3–5 commit kecil bermakna per anggota, format *Conventional Commits*:
   - `feat(sensor): enable json logging for conn.log and dns.log`
   - `feat(engine): add beaconing and dns smuggling detector`
   - `test(sim): add bash script for night upload simulation`
4. **Keamanan repo:** jangan commit `.env`, API key, private key SSH, atau `.pcap` besar (masukkan `.gitignore`). **Jangan** commit kredensial lab bersama.

---

## 7. Yang Harus Dikumpulkan (*Deliverables*) & Rubrik

### Item Wajib (Per Kelompok)
1. **Project:** sistem berjalan *live* di **Azure**.
2. **Report:** **1 file PDF** per kelompok.
3. **Private GitHub repo:** invite akun **`Arrizki16`** (cek kapitalisasi persis).
4. *(Tambahan disarankan)* **`docs/security-policy.md`** — kebijakan + ambang deteksi + ekspektasi TP/FP per kartu.

### Rubrik Penilaian (Total 100 Poin) + Bukti yang Dikumpulkan

| Komponen | Bobot | Fokus | Bukti yang harus ada |
| :--- | :---: | :--- | :--- |
| **Program Execution** | **30** | Sistem *live* di Azure saat demo | Screenshot dashboard live, log real-time, akses VM |
| **Accuracy** | **20** | Tiap kartu & alert sesuai *security policy* | Tabel kartu→alert→triage (TP/FP) + potongan log |
| **Level of Understanding** | **20** | **Individu:** jelaskan modul & kodenya | Tiap anggota bisa tunjuk file & jelaskan alur |
| **Report** | **15** | Jelas, terstruktur, tiap temuan ada bukti | PDF dengan screenshot + log + query |
| **Subjective Points** | **15** | Usaha & kerja sama tim | `git log` merata, PR, Issues |

---

## 8. Saran Struktur Laporan PDF

1. **Pendahuluan & Tujuan:** masalah pemantauan trafik + ruang lingkup.
2. **Arsitektur & Infrastruktur:** diagram 4 zona + router + sensor + mgmt + TI; **jelaskan mekanisme sensor di Docker** dan blind spot-nya.
3. **Implementasi Modul:** Sensor (Zeek/JSON), Flow store & Baseline Engine, Dashboard/SIEM, Threat Intel + ATT&CK.
4. **Kebijakan Keamanan & Ambang Deteksi:** ringkas isi `security-policy.md` (tabel ambang + ekspektasi).
5. **Hasil Pengujian & Bukti:** baseline (trafik normal) lalu 4 kartu; sertakan **perintah simulasi**, screenshot, potongan `conn.log`/`dns.log`, hasil TI, ATT&CK, triage note.
6. **Pembagian Kerja & Kesimpulan.**

---

## 9. Referensi & Repo Acuan (terverifikasi)

**Sensor & deteksi jaringan**
- Zeek — https://github.com/zeek/zeek · dokumentasi: https://docs.zeek.org
- Suricata — https://github.com/OISF/suricata · rule updater: https://github.com/OISF/suricata-update
- ET Open rules — https://rules.emergingthreats.net/open/
- **RITA** (beaconing + DNS tunneling scoring, acuan metode) — https://github.com/activecm/rita
- JA3 TLS fingerprint — https://github.com/salesforce/ja3
- nfdump / nfcapd (NetFlow) — https://github.com/phaag/nfdump
- Arkime (full packet) — https://github.com/arkime/arkime

**Dashboard / SIEM / visualisasi alur**
- Wazuh — https://github.com/wazuh/wazuh · docs: https://documentation.wazuh.com
- Grafana Loki — https://github.com/grafana/loki · Grafana: https://grafana.com
- ntopng (graf *who-talks-to-whom*) — https://github.com/ntop/ntopng
- Security Onion (referensi arsitektur NSM lengkap) — https://github.com/Security-Onion-Solutions/securityonion
- DetectionLab (referensi lab deteksi otomatis) — https://github.com/clong/DetectionLab

**Threat Intelligence & ATT&CK**
- MITRE ATT&CK STIX — https://github.com/mitre-attack/attack-stix-data
- CISA KEV (mirror) — https://github.com/cisagov/kev-data · sumber: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- EPSS (FIRST) — https://www.first.org/epss/ · data: https://epss.cyentia.com/epss_scores-current.csv.gz
- AlienVault OTX SDK — https://github.com/AlienVault-OTX/OTX-Python-SDK
- AbuseIPDB API — https://docs.abuseipdb.com/

**Simulasi & infrastruktur**
- dnscat2 (simulasi DNS tunneling) — https://github.com/iagox86/dnscat2
- iperf3 (simulasi transfer besar) — https://github.com/esnet/iperf
- tcpreplay (replay pcap) — https://github.com/appneta/tcpreplay
- Docker networking — https://docs.docker.com/engine/network/ · Compose: https://docs.docker.com/compose/

**Repo lab/komunitas sebagai inspirasi implementasi** (metadata dicek 14 Des 2026 — **baca catatan kualitasnya**)
- **bluenetita/wazuh-zeek-lab** — https://github.com/bluenetita/wazuh-zeek-lab — Zeek + Wazuh di Proxmox. Konsepnya paling dekat dengan kombinasi Week 13/14, **tapi**: 0 star, tanpa lisensi, lab pribadi. Pakai sebagai *inspirasi alur*, jangan dianggap acuan baku.
- **Hatim-Bousseta/SOC-LAB** — https://github.com/Hatim-Bousseta/SOC-LAB — MIT, Wazuh+ELK+Zeek+pfSense+Snort+TheHive+Cortex+MISP+Shuffle. **Berat** (bukan untuk `B2s`). Ambil **hanya bagian integrasi Zeek→Wazuh**; sisanya berlebihan untuk proyek ini.
- **domo-monster/HomeSecurityAssistant** — https://github.com/domo-monster/HomeSecurityAssistant — Apache-2.0, Python, NetFlow/IPFIX + enrichment TI. **Caveat:** ini *custom component Home Assistant*, bukan stack standalone. Berguna untuk **logika** pemisahan internal/eksternal + enrichment, bukan untuk di-deploy langsung.
- **danucalovj/Splunk-Netflow-Analyzer** — https://github.com/danucalovj/Splunk-Netflow-Analyzer — pipeline NetFlow→Logstash→Splunk. **Stale (terakhir 2018), tanpa lisensi.** Hanya contoh konsep pipeline; jangan pakai versi usangnya.
- **bad-antics/nullsec-flowtrace** — https://github.com/bad-antics/nullsec-flowtrace — "Haskell flow analyzer + ATT&CK mapping". **Peringatan: repo ~10 KB, praktis skeleton/kosong (1 star, tanpa lisensi).** Deskripsinya jauh melebihi isinya — **jangan** dijadikan acuan teknis; paling banter untuk ide pemetaan ATT&CK.
- **activecm/rita** — https://github.com/activecm/rita — (lihat grup Sensor di atas) ini yang paling matang untuk beaconing/DNS-tunneling; pakai sebagai **acuan metode skoring**, bukan dependency.

**Standar & acuan materi**
- NIST SP 800-150 (threat information sharing) — https://csrc.nist.gov/pubs/sp/800/150/final
- FIRST CVSS v3.1 — https://www.first.org/cvss/
- PCI DSS — https://www.pcisecuritystandards.org

---

## 10. Lampiran: Potongan Konfigurasi Contoh

**Zeek — output JSON (`sensor/local.zeek`)**
```zeek
redef LogAscii::use_json = T;
@load policy/protocols/conn/known-hosts
@load policy/protocols/conn/known-services
```

**Docker Compose — 4 zona (kerangka)**
```yaml
services:
  router:   { build: ./router, networks: [internet, dmz, data, office], privileged: true }
  zeek:     { image: zeek/zeek, networks: [internet, dmz, data, office], volumes: ["./sensor:/sensor"] }
  web:      { image: nginx,    networks: [dmz] }
  db:       { image: postgres, networks: [data] }
  staff:    { image: alpine,   networks: [office] }

networks:
  internet: {}
  dmz:      {}
  data:     {}
  office:   {}
```

**Deteksi beaconing (pseudo-Python, koefisien variasi)**
```python
import statistics
def is_beacon(times, min_conns=20, cv_max=0.2):
    if len(times) < min_conns:
        return False
    gaps = [b - a for a, b in zip(times, times[1:])]
    mean = statistics.mean(gaps)
    if mean == 0:
        return False
    cv = statistics.pstdev(gaps) / mean
    return cv < cv_max
```

**Checklist operasional sebelum demo**
- [ ] NTP sinkron di semua container (`chronyc tracking`).
- [ ] Rotasi log Zeek aktif; disk VM dipantau (`df -h`).
- [ ] Snapshot feed TI tersimpan lokal; API key di `.env` (tidak di-commit).
- [ ] Baseline sudah di-*freeze*; daftar MAC tersimpan.
- [ ] Dedup/cooldown alert aktif; dashboard tidak banjir.
- [ ] Semua 4 kartu diuji ulang dari kondisi bersih (reset → learning → kartu).
