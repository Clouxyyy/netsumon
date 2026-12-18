# Laporan Final Project: Network Flow Watch (Idea 7)

**Mata Kuliah:** Network Security (ET234302), Institut Teknologi Sepuluh Nopember (ITS)  
**Topik:** Idea 7, Network Flow Watch (*"Know who talks to whom, and when it changes"*)  
**Repositori:** `github.com/Clouxyyy/netsumon`  
**Tanggal:** Desember 2026

---

## 1. Pendahuluan dan Tujuan

### 1.1 Latar Belakang
Keamanan jaringan tidak cukup hanya mengandalkan firewall atau antivirus yang mengenali pola serangan lama. Di banyak kasus nyata, aktivitas berbahaya justru lewat jalur komunikasi yang sekilas tampak normal. Contohnya adalah pengiriman file besar keluar kantor di tengah malam, penyelundupan data melalui alamat domain DNS yang acak, komputer terinfeksi yang rutin menghubungi server luar secara teratur, atau perangkat asing yang tiba-tiba masuk ke jaringan kantor. Tanpa catatan kebiasaan normal (*baseline*), aktivitas seperti itu mudah terlewat.

### 1.2 Tujuan Proyek
Proyek **Network Flow Watch** dibuat untuk memantau siapa saja yang saling berkomunikasi di dalam jaringan, mencatat pola normalnya, lalu membunyikan peringatan (*alert*) secara otomatis ketika ada perubahan yang mencurigakan. Alur kerjanya mengikuti enam langkah berurutan:

> **Melihat trafik -> Mencatat ke log -> Membuat baseline normal -> Memunculkan alert saat berubah -> Memperkaya dengan Threat Intel -> Melakukan triage**

Target penyelesaian proyek ini meliputi:
1. Mencatat seluruh aliran komunikasi antar-zona dalam format JSON (`conn.log` dan `dns.log`).
2. Membekukan (*freeze*) kebiasaan normal jaringan, lalu mendeteksi empat skenario uji wajib (*Night upload*, *DNS smuggling*, *Beaconing*, dan *New device*) dengan hasil tepat 1 alert per skenario dalam satu sesi uji dan 0 alert pada kondisi normal.
3. Melengkapi setiap alert dengan pengecekan reputasi IP (Threat Intelligence dari AlienVault OTX dan AbuseIPDB), label teknik MITRE ATT&CK, serta catatan evaluasi (*triage note*).
4. Menampilkan peta komunikasi antar-host (*who-talks-to-whom*) dan ringkasan alert melalui dashboard web.

---

## 2. Arsitektur dan Infrastruktur Azure

### 2.1 Pembagian Zona Jaringan (Arsitektur v2)
Jaringan lab dibagi menjadi beberapa segmen terpisah agar tidak semua mesin berada di satu ruangan yang sama. Pada arsitektur v2, fungsi penerjemah alamat NAT (`edge`) dipisahkan dari router dan firewall (`rtr`). Sementara itu, sensor Zeek diletakkan secara pasif di segmen manajemen (`mgmt`) untuk menerima salinan trafik dari `rtr` melalui jalur mirror `mon0p` sebelum trafik terkena NAT maupun firewall.

| Zona / Segmen | Subnet | Host Utama | Peran di Lab |
| :--- | :--- | :--- | :--- |
| **Internet** | `203.0.113.0/24` | `edge` (`.1`), `attacker` (`.66`), `inet` (`.80`), `ext` (`.81`) | Simulasi dunia luar dan server tujuan eksternal (`evil.test`) |
| **Transit** | `10.255.0.0/29` | `rtr` (`.1`), `edge` (`.2`) | Jalur penghubung antara router internal dan gateway edge |
| **Office LAN** | `192.168.10.0/24` | `rtr` (`.1`), `staff` (`.10`) | Jaringan komputer karyawan tempat skenario uji dijalankan |
| **DMZ** | `172.16.10.0/24` | `rtr` (`.1`), `web` (`.10`), `dns` (`.53`) | Area layanan web dan server resolver DNS internal lab |
| **Data Zone** | `172.16.20.0/24` | `rtr` (`.1`), `db` (`.10`) | Area penyimpanan basis data PostgreSQL |
| **Mgmt Zone** | `10.255.255.0/24` | `rtr` (`.2`), `sensor` (`.10`), `engine` (`.30`) | Area khusus pemantauan (Zeek, ntopng, engine, dashboard) |

```text
  [Internet 203.0.113.0/24] <-> [edge (NAT)] <-> (transit) <-> [rtr (routing + firewall)]
                                                                 |      |       |
                                                   +-------------+      |       +---------------+
                                                   v                    v                       v
                                             [Office LAN]      [DMZ & Data Zone]       (mirror SPAN)
                                            192.168.10/24     172.16.10 / 172.16.20    [mon0 -> mon0p]
                                                                                                v
                                                                                  [Mgmt Zone 10.255.255.0/24]
                                                                                  Zeek -> Engine -> TI -> Dashboard
```

### 2.2 Spesifikasi VM Azure dan Pengelolaan Biaya
Seluruh sistem dijalankan pada satu VM Azure for Students dengan tipe **Standard `B2s`** (2 vCPU, 4 GB RAM, penyimpanan 64 GB Standard SSD), menggunakan sistem operasi Ubuntu Server standar di region Indonesia Central, alamat IP publik statis, login berbasis SSH key, dan sinkronisasi waktu `chrony` (NTP). Untuk menjaga agar kredit Azure tidak habis, VM selalu dimatikan melalui menu **Stop (Deallocate)** di Azure Portal hingga berstatus `Stopped (deallocated)`, bukan sekadar `sudo shutdown` dari dalam Ubuntu.

### 2.3 Pertimbangan Memakai 1 VM di Lab Dibandingkan Produksi
Kami menggunakan 1 VM Azure `B2s` untuk seluruh lab karena beberapa alasan praktis:
1. Segmentasi antar-zona tetap berjalan nyata lewat jaringan bridge Docker yang terpisah, sehingga setiap trafik antar-zona wajib melewati satu pintu utama (`rtr`) yang dijaga firewall.
2. Pilihan dashboard kami ringan (Loki, Grafana, dan ntopng tanpa Wazuh), sehingga RAM 4 GB sudah cukup dan berjalan stabil.
3. Seluruh lingkungan mudah dibangun ulang dengan satu skrip (`infra/up.sh`), mudah diverifikasi (`infra/verify.sh`), dan hemat biaya kredit Azure for Students.

Kami juga menyadari bahwa untuk kebutuhan perusahaan atau produksi nyata, pemisahan ke minimal 2 server atau lebih jauh lebih disarankan (memisahkan server operasional dari server pemantauan di `mgmt`). Dengan pemisahan mesin fisik, jika satu server operasional diretas, penyerang tidak bisa langsung menghapus log atau mematikan dashboard pemantauan.

### 2.4 Cara Kerja Sensor di Docker dan Keterbatasan (*Blind Spot*)
Karena Docker tidak memiliki fitur *port mirroring* fisik seperti switch jaringan, arsitektur v2 menyalin trafik yang masuk ke interface router `rtr` menggunakan `tc mirred` menuju pasangan interface virtual (`mon0` ke `mon0p`) yang dibaca oleh Zeek dan ntopng. Keuntungannya, alamat IP dan alamat MAC asli pengirim tetap utuh sebelum terkena NAT.

Keterbatasan yang perlu dicatat adalah trafik di dalam satu zona yang sama (*intra-zona*, misalnya antar dua perangkat di Office LAN) langsung diteruskan oleh bridge Docker tanpa melewati `rtr`, sehingga tidak terekam oleh sensor. Oleh karena itu, pengujian kartu *New device* dirancang agar perangkat baru mengakses server di zona lain (dari Office LAN ke server web di DMZ).

**Bukti Operasional Infrastruktur, NTP, dan Firewall (`docker compose ps`, `chronyc tracking`, `ping` diblokir, `curl HTTP 200 OK`):**
![Status Container, Sinkronisasi NTP, dan Verifikasi Firewall](screenshots/infra-01-ps-chrony-fw.png)

---

## 3. Implementasi Tiap Modul

| Modul | Penanggung Jawab | Ringkasan Pekerjaan |
| :--- | :--- | :--- |
| **Infra dan Firewall** (`infra/`, `docker-compose.yml`) | M1 (`@zaro`) | Membangun 6 segmen jaringan Docker, container `edge` (NAT), `rtr` (routing dan firewall *default-deny* dengan log `FW-DROP`), skrip `up.sh` dan `verify.sh`, serta NTP `chrony`. |
| **Sensor Jaringan** (`sensor/`) | M2 (`@Naeriz`) | Mengonfigurasi Zeek pada interface `mon0p` agar menghasilkan `conn.log` dan `dns.log` berformat JSON, mengaktifkan pencatatan MAC (`orig_l2_addr`), serta mengatur rotasi log per jam. |
| **Baseline dan Anomaly Engine** (`engine/`) | M3 (`@Clouxyyy`) | Membuat penyimpanan aliran data di SQLite (`store.py`), mekanisme kunci baseline (`baseline.py`), 4 detektor anomali (`detect.py`) dengan cooldown 15 menit, validasi skema (`tools/validate_alerts.py`), dan triage awal berbasis policy. |
| **Dashboard dan Alerting** (`siem/`) | M4 (`@fill`) | Menerapkan stack ringan **Loki, Promtail, Grafana** (port `3001`, 18 panel berbahasa Indonesia) untuk menampilkan alert dan tren trafik, dipadukan dengan **ntopng** (port `3000`) untuk peta komunikasi *who-talks-to-whom*. |
| **Threat Intel dan ATT&CK** (`threat-intel/`) | M5 (`@Bila`) | Menyambungkan pengecekan reputasi IP ke AlienVault OTX dan AbuseIPDB lengkap dengan cache lokal, penanganan aman tanpa API key, serta pemetaan label MITRE ATT&CK (`T1041`, `T1048.003`, `T1071`, `T1200`). |
| **Simulasi, Pengujian, dan Dokumentasi** (`tests/`, `docs/`) | M6 (`@mallikha`) | Melengkapi aturan di `docs/security-policy.md` dan `policy/zones.yaml`, panduan uji `tests/README.md`, validasi offline dan live untuk 4 kartu, perbaikan skema `enrich.py`, dokumentasi `infra/README.md`, serta menyusun laporan PDF ini. |

---

## 4. Kebijakan Keamanan dan Ambang Deteksi

Aturan deteksi ditulis di `docs/security-policy.md` dan `policy/zones.yaml`, serta disinkronkan langsung dengan konfigurasi `engine/config.py`:

| Skenario (Kartu) | Rule ID | MITRE ATT&CK | Syarat Alert Muncul | Ekspektasi Triage |
| :--- | :--- | :--- | :--- | :--- |
| **Night upload** | `night_upload` | `T1041` | Ukuran kirim >= 20 MB dan >= 3 kali batas normal `p95`, terjadi di luar jam 06:00 sampai 22:00 WIB | True Positive |
| **DNS smuggling** | `dns_smuggling` | `T1048.003` | Panjang subdomain > 50 huruf, atau skor keacakan (entropi Shannon) > 3.5, atau > 50 permintaan dalam 300 detik | True Positive |
| **Beaconing** | `beaconing` | `T1071` | Minimal 20 koneksi ke tujuan yang sama dalam rentang 1 jam (3600 detik) dengan jeda waktu sangat teratur (`CV < 0.2`) | True Positive |
| **New device** | `new_device` | `T1200` | Muncul alamat MAC (`orig_l2_addr`) yang belum ada di daftar baseline setelah baseline dikunci | True Positive |

**Aturan Segmentasi Per Zona, Pencegahan Alarm Palsu, dan Prosedur Freeze:**
- **Firewall per zona (`policy/zones.yaml` dan `infra/firewall.nft`):** router `rtr` menerapkan kebijakan *default-deny* (semua trafik lintas zona ditolak kecuali yang diizinkan secara eksplisit). Alur seperti `internet` ke `office`/`data`, semua zona data ke `mgmt`, serta `ping` (ICMP) lintas zona otomatis ditolak dan dicatat sebagai `FW-DROP`.
- **Cakupan aturan per zona dan matriks triage:** `night_upload` dan `beaconing` berlaku untuk sumber internal (`office`, `data`, `dmz`) menuju `internet`; `dns_smuggling` mengecualikan IP server DNS lab (`172.16.10.53`) agar pelaku tetap mengarah ke klien pengirim; sedangkan `new_device` hanya sah untuk sumber di `office`.
- **Anti-spam alert (dedup):** maksimal 1 alert per kombinasi aturan, pengirim, dan tujuan setiap 15 menit (900 detik). Khusus `new_device`, alert hanya muncul sekali saat MAC baru pertama kali terlihat.
- **Alasan baseline wajib di-freeze sebelum uji serangan:** pada fase belajar (*learning*), sistem mencatat kebiasaan normal (`p95` ukuran upload dan daftar MAC resmi). Jika baseline tidak dikunci sebelum serangan dijalankan, trafik serangan 80 MB akan ikut menaikkan batas normal dan MAC penyusup akan tercatat sebagai perangkat resmi, sehingga alarm gagal berbunyi.
- **Format catatan triage:** `alert | verdict | alasan | ATT&CK | TI`, dengan status `pending`, `true_positive`, `false_positive`, atau `benign_but_expected`.

---

## 5. Hasil Pengujian dan Bukti

### 5.1 Pengujian Offline (Unit Test dan Data Sampel)
Sebelum dan sesudah pembaruan kebijakan, pengujian otomatis dijalankan pada repositori lokal:
- **Unit test (`unittest`):** **20 dari 20 pengujian lulus (`OK`)**, mencakup deteksi 4 kartu, perlindungan baseline beku, jendela geser (*sliding window*) beaconing, deduplikasi, dan penanganan Threat Intel.
- **Data sampel normal (`tests/sample/*.normal.log`):** setelah `baseline --freeze`, deteksi menghasilkan **0 alert** (tidak ada alarm palsu).
- **Data sampel 4 kartu (`tests/sample/*.attack.log`):** deteksi menghasilkan **tepat 4 alert** (1 alert per kartu) dan lulus pengecekan skema (`OK: 4 alerts valid`).

| No | Kartu | Rule ID | Jumlah Alert | Pengirim -> Tujuan | ATT&CK | Ringkasan Bukti (`detail`) | Verdict |
| :---: | :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| 1 | **Night upload** | `night_upload` | **1** | `10.0.0.10 -> 203.0.113.9:443` | `T1041` | `60000000 bytes at 02:00 (threshold 20971520)` | True Positive |
| 2 | **DNS smuggling** | `dns_smuggling` | **1** | `10.0.0.10 -> evil.test:53` | `T1048.003` | `label='00c921ff...acbbf6af' len=60 entropy=3.91` | True Positive |
| 3 | **Beaconing** | `beaconing` | **1** | `10.0.0.10 -> 198.51.100.7:443` | `T1071` | `20 conns in 3600s, mean gap 10.0s, cv 0.000` | True Positive |
| 4 | **New device** | `new_device` | **1** | `10.0.0.99 -> 10.0.0.20:22` | `T1200` | `unseen MAC bb:bb:bb:bb:bb:02 first seen; 1 flows` | True Positive |

---

### 5.2 Pengujian Live di VM Azure (`vm-netsumon-1`)

#### Ringkasan Kondisi Lab Saat Pengujian
- **Status layanan (`docker compose ps`):** 13 container utama (`rtr`, `edge`, `sensor`, `ntopng`, `ntopng-redis`, `engine`, `staff`, `web`, `dns`, `db`, `inet`, `ext`, `attacker`) dan 3 container dashboard (`siem-loki`, `siem-promtail`, `siem-grafana`) berjalan stabil.
- **Waktu sistem (`chronyc tracking`):** tersinkronisasi pada Stratum 1 dengan selisih 0.000000364 detik.
- **Status baseline:** terkonfirmasi terkunci (`frozen = True`).
- **Verifikasi firewall:** perintah `ping` dari `staff` ke `web` terblokir 100% sesuai kebijakan *default-deny*, sedangkan akses web `curl -sI http://172.16.10.10/` berhasil mendapat balasan `HTTP/1.1 200 OK` dari nginx.
- **Temuan QA dan perbaikan sebelum demo:** saat validasi awal, ditemukan dua hal penting. Pertama, `threat-intel/enrich.py` sempat tidak menyertakan field `checked_at` dan `results` ketika melewati IP internal, sehingga sempat gagal di `validate_alerts.py`; masalah ini sudah diperbaiki melalui PR #100 dan langsung terlihat terisi rapi di Grafana. Kedua, muncul contoh *False Positive* nyata saat `attacker` (`203.0.113.66` dari zona `internet`) mengakses `web` (`172.16.10.10:22`) dan memicu `new_device`. Sesuai kebijakan per zona di `policy/zones.yaml` (`new_device` hanya untuk zona `office`), temuan tersebut diklasifikasikan sebagai **False Positive** dan dapat dicegah dengan menyetel `NETSUMON_NEW_DEVICE_PREFIXES=192.168.10.`.

#### Kartu 1: Night upload
| Item | Hasil Pengujian Live |
| :--- | :--- |
| Perintah simulasi | `bash tests/cards/night_upload.sh` (`iperf3 -c 203.0.113.81 -p 5201 -n 80M` dari `staff` pada jam malam) |
| Alert (`alerts.jsonl`) | `2026-12-17T22:02:25+07:00`, `192.168.10.10 -> 203.0.113.81:5201`, `83886117 bytes at 22:00 (threshold 20971520)` |
| Potongan `conn.log` | `{"ts":1797498775.063353,"uid":"CaWiTzKRrpgzm1oq6","id.orig_h":"192.168.10.10","id.resp_h":"203.0.113.81","id.resp_p":5201,"proto":"tcp","orig_bytes":83886117,"orig_l2_addr":"0e:bb:6a:06:2a:4d"}` |
| Threat Intel | `203.0.113.81` diperiksa ke OTX (`ok: true`, `pulses: 0`) dan AbuseIPDB (`ok: true`, `score: 0`), status `malicious: false` (wajar karena IP dokumentasi lab RFC 5737) |
| MITRE ATT&CK | `T1041` |
| Triage Note | `night_upload \| true_positive \| transfer keluar 83,886,117 bytes (80 MB) pukul 22:02 WIB melebihi ambang 20 MB dan 3x p95 \| T1041 \| OTX ok:true (0), AbuseIPDB ok:true (0)` |

#### Kartu 2: DNS smuggling
| Item | Hasil Pengujian Live |
| :--- | :--- |
| Perintah simulasi | `docker exec -i staff python3 - < tests/cards/dns_smuggling.py` (30 query acak 60 huruf ke `evil.test` lewat `172.16.10.53`) |
| Alert (`alerts.jsonl`) | `2026-12-17T21:24:47+07:00`, `192.168.10.10 -> evil.test:53`, `label='54c87ead64dff18a9f4b05edf215de74b079798b' len=60 entropy=3.85` (dan terverifikasi ulang pada `2026-12-18T08:41:18+07:00` dengan `entropy=3.91` serta `triage: true_positive`) |
| Potongan `dns.log` | `{"ts":1797496752.898965,"uid":"CLiatU1dWmUWvArWcl","id.orig_h":"192.168.10.10","id.resp_h":"172.16.10.53","id.resp_p":53,"proto":"udp","query":"19b95aa696e3377e1013e67e78a45447207cfd57650473cbd3d21901e807.evil.test","rcode_name":"NOERROR","answers":["203.0.113.81"]}` |
| Threat Intel | `evil.test` dilewati otomatis (`skipped: "domain, not IP"`, `checked_at` dan `results: []` terisi valid, `malicious: false`) |
| MITRE ATT&CK | `T1048.003` |
| Triage Note | `dns_smuggling \| true_positive \| subdomain acak 60 huruf (di atas batas 50) dan entropi Shannon 3.85 sampai 3.91 (di atas batas 3.5) ke evil.test \| T1048.003 \| skipped (domain lab)` |

#### Kartu 3: Beaconing
| Item | Hasil Pengujian Live |
| :--- | :--- |
| Perintah simulasi | `docker exec -i -e INTERVAL=2 staff sh < tests/cards/beaconing.sh` (25 koneksi HTTP berulang ke `203.0.113.81:80`) |
| Alert (`alerts.jsonl`) | `2026-12-17T21:26:50+07:00`, `192.168.10.10 -> 203.0.113.81:80`, `20 conns in 3600s, mean gap 2.0s, cv 0.000` |
| Potongan `conn.log` | 3 sampel koneksi berurutan (`conn.2026-12-17-08-00-00.log`): `ts=1797496598.70` (`uid=CkDwzz3UKcqKBHvfae`), `ts=1797496600.72` (`uid=C9IcA62EjWAHMFfh4d`), `ts=1797496602.74` (`uid=CJO8H44MpQPguvXjOl`), jeda stabil 2.0 detik (`CV = 0.000 < 0.2`) |
| Threat Intel | `203.0.113.81` diperiksa ke OTX (`ok: true`, `pulses: 0`) dan AbuseIPDB (`ok: true`, `score: 0`), `malicious: false` |
| MITRE ATT&CK | `T1071` |
| Triage Note | `beaconing \| true_positive \| 20 koneksi periodik dalam window 3600s ke 203.0.113.81:80 dengan mean gap 2.0s dan CV 0.000 (< 0.2) \| T1071 \| OTX ok:true (0), AbuseIPDB ok:true (0)` |

#### Kartu 4: New device
| Item | Hasil Pengujian Live |
| :--- | :--- |
| Perintah simulasi | `NEW_MAC=02:42:0a:00:be:05 bash tests/cards/new_device.sh` (container baru `intruder` di Office LAN mengakses `http://172.16.10.10/` di DMZ) |
| Alert (`alerts.jsonl`) | `2026-12-17T21:26:04+07:00`, `192.168.10.88 -> 172.16.10.10:80`, `unseen MAC 02:42:0a:00:be:05 first seen; 1 flows from 192.168.10.88` |
| Potongan `conn.log` | `{"ts":1797498712.334582,"uid":"CqR6Fm1FuHKqCbgrf","id.orig_h":"192.168.10.88","id.resp_h":"172.16.10.10","id.resp_p":80,"proto":"tcp","service":"http","orig_bytes":88,"orig_l2_addr":"02:42:0a:00:be:03"}` (sesi 16:11 WIB; pengujian ulang pukul 21:26 WIB dengan MAC `02:42:0a:00:be:05` juga berhasil terhubung dengan status `REACHED`) |
| Threat Intel | `172.16.10.10` dilewati otomatis (`skipped: "internal/non-routable IP"`, `malicious: false`) |
| MITRE ATT&CK | `T1200` |
| Triage Note | `new_device \| true_positive \| perangkat baru dengan MAC 02:42:0a:00:be:05 mengakses server web lintas zona (Office ke DMZ) setelah baseline dikunci \| T1200 \| skipped (internal IP)` |

**Bukti Terminal: Baseline Terkunci (`frozen = True`), Validasi `OK: 4 alerts valid`, dan Potongan Log Asli Zeek (`conn.log` dan `dns.log`):**

![Validasi Baseline Terkunci dan Skema 4 Alert](screenshots/live-01-frozen-validate.jpg)

![Potongan Log Asli Zeek conn.log dan dns.log untuk 4 Kartu](screenshots/live-02-zeek-logs.jpg)

### 5.3 Bukti Visual Dashboard Live (Grafana dan ntopng)

**1. Grafana: Ringkasan Alert, JSON Alert Terbaru (`triage: true_positive`, `checked_at` dan `results: []`), Top Talkers, dan Data Keluar per Zona (240 MiB):**
![Tampilan Atas Dashboard Grafana](screenshots/grafana-01-overview.png)

**2. Grafana: Tren Lalu Lintas Keluar Sekarang vs 1 Jam Lalu (terlihat lonjakan 80 MiB saat `night_upload`):**
![Grafik Tren Lalu Lintas Keluar di Grafana](screenshots/grafana-02-traffic-trend.png)

**3. Grafana: Panel Status Triage, Sebaran ATT&CK, Severity, Zona Tujuan, Top Tujuan, Top Port, Protokol, Status Koneksi, MAC, Threat Intel, dan DNS rcode:**
![Panel Statistik dan Klasifikasi Alert di Grafana](screenshots/grafana-03-panels-middle.png)

**4. Grafana: Tabel `Detail alert` (menampilkan 4 kartu lengkap beserta verdict `true_positive` dan contoh `false_positive` otomatis dari `policy/zones.yaml`):**
![Tabel Detail Alert di Grafana](screenshots/grafana-04-detail-alert.png)

**5. ntopng: Peta *Who-Talks-to-Whom* (`Top Flow Talkers` menunjukkan aliran HTTP dari `192.168.10.10` ke `172.16.10.10` di DMZ dan `203.0.113.81` di Internet):**
![Graf Who-Talks-to-Whom di ntopng](screenshots/ntopng-01-top-flow-talkers.jpg)

---

## 6. Pembagian Kerja dan Kesimpulan

### 6.1 Pembagian Kerja Tim (6 Anggota)

| Anggota | Handle GitHub | Peran | Folder dan Deliverable Utama |
| :--- | :--- | :--- | :--- |
| **M1** | `@zaro` | Azure Infra & Network | `infra/`, `docker-compose.yml` (VM Azure, arsitektur v2, firewall `nftables`, mirror `tc mirred`) |
| **M2** | `@Naeriz` | Network Sensor (Zeek) | `sensor/` (`local.zeek` JSON, `mac-logging`, rotasi log, sampel log) |
| **M3** | `@Clouxyyy` | Baseline & Anomaly Engine | `engine/` (SQLite flow store, baseline freeze, 4 detektor, dedup, `validate_alerts.py`) |
| **M4** | `@fill` | Dashboard & Alerting | `siem/` (Loki + Promtail + Grafana 18 panel, `ntopng`, format triage note) |
| **M5** | `@Bila` | Threat Intel & ATT&CK | `threat-intel/` (`enrich.py`, integrasi OTX/AbuseIPDB + cache, pemetaan MITRE ATT&CK) |
| **M6** | `@mallikha` | Simulation, Testing & Docs | `tests/`, `docs/` (`security-policy.md`, `policy/zones.yaml`, validasi 4 kartu, laporan PDF, bantuan `infra/README.md`) |

### 6.2 Kesimpulan
Sistem **Network Flow Watch** berhasil dijalankan secara *live* di VM Azure `B2s` dengan arsitektur v2 yang memisahkan zona operasional dan zona manajemen. Keempat skenario wajib (*Night upload*, *DNS smuggling*, *Beaconing*, dan *New device*) terdeteksi sesuai kebijakan keamanan tanpa alarm palsu pada data normal, lengkap dengan bukti log Zeek JSON, pengecekan reputasi Threat Intel (OTX dan AbuseIPDB), label MITRE ATT&CK, visualisasi *who-talks-to-whom* di ntopng, serta dashboard 18 panel di Grafana. Keterbatasan seperti *blind spot* trafik intra-zona di Docker dan pemisahan multi-VM untuk lingkungan produksi telah didokumentasikan secara jelas sebagai acuan pengembangan berikutnya.
