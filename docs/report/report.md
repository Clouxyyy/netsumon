# Laporan Final Project — Network Flow Watch (Idea 7)

**Mata Kuliah:** Network Security (ET234302) — Institut Teknologi Sepuluh Nopember (ITS)  
**Topik:** Idea 7 — *Network Flow Watch ("Know who talks to whom, and when it changes")*  
**Repositori:** `github.com/Clouxyyy/netsumon`  
**Tanggal:** Desember 2026

---

## 1. Pendahuluan & Tujuan

### 1.1 Latar Belakang
Pemantauan keamanan jaringan modern tidak cukup hanya mengandalkan *signature* serangan yang sudah dikenal. Banyak aktivitas berbahaya — seperti eksfiltrasi data di luar jam kerja, *DNS tunneling*, komunikasi *Command and Control (C2)* periodik (*beaconing*), hingga perangkat asing yang terhubung ke jaringan internal — tampak seperti trafik biasa apabila tidak dibandingkan dengan pola komunikasi normal (*baseline*).

### 1.2 Tujuan & Prinsip Kerja
Proyek **Network Flow Watch** membangun sistem pemantauan lalu lintas antar-zona secara *end-to-end* mengikuti prinsip:

> **See the traffic → Record it → Baseline it → Alert on change → Enrich → Triage**

Target utama (*Definition of Done*):
1. Mencatat seluruh aliran komunikasi antar-zona (*who talks to whom, how much*) dalam format JSON terstruktur (`conn.log` dan `dns.log`).
2. Membangun dan mengunci (*freeze*) *baseline* pola trafik normal, lalu mendeteksi 4 skenario uji wajib (*Night upload*, *DNS smuggling*, *Beaconing*, *New device*) secara deterministik (**tepat 1 alert per kartu**, **0 alert** pada trafik normal).
3. Memperkaya setiap alert dengan **Threat Intelligence** (OTX / AbuseIPDB) dan pemetaan teknik **MITRE ATT&CK**, serta menyertakan **triage note** (*True Positive* / *False Positive*).
4. Menyajikan visualisasi *who-talks-to-whom* dan status alert pada dashboard.

---

## 2. Arsitektur & Infrastruktur Azure

### 2.1 Topologi Jaringan (Arsitektur v2)
Sistem mengadopsi **Arsitektur v2** yang memisahkan *data plane* (4 zona operasional) dari *management plane* (`mgmt`), memisahkan NAT (`edge`) dari routing + firewall (`rtr`), serta menjalankan sensor Zeek secara *out-of-band* lewat mirror `tc mirred` menuju satu interface monitor (`mon0p`) sebelum NAT dan sebelum firewall.

| Zona / Segmen | Subnet | Host Utama | Peran |
| :--- | :--- | :--- | :--- |
| **Internet** | `203.0.113.0/24` | `edge` (`.1`), `attacker` (`.66`), `inet` (`.80`), `ext` (`.81`) | Simulasi dunia luar & server target eksternal (`evil.test`) |
| **Transit** | `10.255.0.0/29` | `rtr` (`.1`), `edge` (`.2`) | Jalur penghubung antara router internal dan edge NAT |
| **Office LAN** | `192.168.10.0/24` | `rtr` (`.1`), `staff` (`.10`) | Workstation karyawan (sumber simulasi kartu) |
| **DMZ** | `172.16.10.0/24` | `rtr` (`.1`), `web` (`.10`), `dns` (`.53`) | Layanan publik & resolver DNS internal lab |
| **Data Zone** | `172.16.20.0/24` | `rtr` (`.1`), `db` (`.10`) | Server basis data sensitif (PostgreSQL) |
| **Mgmt Zone** | `10.255.255.0/24` | `rtr` (`.2`), `sensor` (`.10`), `ntopng` (`.21`), `engine` (`.30`) | Pengumpulan log, baseline engine, dashboard, dan TI |

```text
  [Internet 203.0.113.0/24] ── [edge (SNAT/DNAT)] ──(transit)── [rtr (routing + nftables)]
                                                                   │       │        │
                                                    ┌──────────────┤       │        └──────────────┐
                                                    ▼              ▼       ▼                       ▼
                                              [Office LAN]      [DMZ]  [Data Zone]           (tc mirred / SPAN)
                                              192.168.10/24  172.16.10 172.16.20             [mon0 -> mon0p]
                                                                                                   ▼
                                                                                     [Mgmt Zone 10.255.255.0/24]
                                                                                     Zeek -> Engine -> TI -> Dashboard
```

### 2.2 Spesifikasi VM Azure & Manajemen Biaya
- **Platform:** 1 VM Azure for Students — **Standard `B2s`** (2 vCPU, 4 GB RAM, 64 GB Standard SSD), Ubuntu Server plain, region *Indonesia Central*, Static Public IP, autentikasi SSH key, dan sinkronisasi waktu `chrony` (NTP).
- **Kepatuhan Billing:** VM selalu dimatikan melalui **Azure Portal → Stop (Deallocate)** hingga status **`Stopped (deallocated)`** (bukan `sudo shutdown` di OS) untuk menghentikan penagihan kredit.

### 2.3 Justifikasi 1 VM (Skala Lab) vs Multi-VM (Produksi)
Penggunaan **1 VM Azure `B2s`** dengan isolasi multi-zona Docker dipilih secara sadar untuk skala lab karena:
1. **Segmentasi jaringan tetap nyata:** keempat zona trafik berada pada *custom Docker bridge* dan subnet terpisah; komunikasi lintas zona wajib melalui *choke point* `rtr` dengan aturan *default-deny* (`nftables`).
2. **Stack ringan (tanpa Wazuh):** kombinasi Zeek, engine Python/SQLite, `ntopng`, dan dashboard ringan berjalan stabil pada RAM 4 GB tanpa memerlukan VM tambahan.
3. **Efisiensi kredit & reproduktibilitas:** seluruh lab dapat dibangun ulang secara deterministik melalui `sudo bash infra/up.sh` dan diverifikasi melalui `sudo bash infra/verify.sh`.

**Trade-off terhadap lingkungan produksi:** Pada jaringan produksi nyata, idealnya infrastruktur dipisah minimal menjadi **2 VM/server** (memisahkan zona operasional/*data plane* dari `Mgmt zone` untuk SIEM/engine/log) atau per zona, guna memperkecil *blast radius* jika salah satu host dikompromikan serta menghindari perebutan resource antara aplikasi dan pemantauan.

### 2.4 Mekanisme Sensor di Docker & *Blind Spot* Intra-Zona
Docker tidak memiliki *port mirroring* fisik ala switch. Oleh karena itu, arsitektur v2 menggunakan `tc mirred` pada seluruh interface data ingress `rtr` yang meneruskan salinan paket ke pasangan `veth` (`mon0` → `mon0p`) di dalam network namespace `sensor`.
- **Keunggulan:** salinan diambil **pre-NAT** dan **pre-firewall** (IP asli klien utuh, tidak ada duplikasi paket post-NAT, header Ethernet/MAC `orig_l2_addr` utuh).
- **Blind spot yang terdokumentasi:** trafik **intra-zona** (dua container dalam bridge/subnet yang sama) langsung diteruskan oleh Linux bridge tanpa melewati `rtr`, sehingga tidak terlihat oleh sensor. Oleh karena itu, pengujian kartu *New device* wajib melakukan komunikasi **lintas zona** (`office → dmz`).

**Bukti Operasional Infrastruktur, NTP & Firewall (`docker compose ps`, `chronyc tracking`, `ping` di-drop vs `curl HTTP 200 OK`):**
![Infra Status, NTP, and Firewall Verification](screenshots/infra-01-ps-chrony-fw.png)

---

## 3. Implementasi Modul

| Modul | Pemilik | Ringkasan Implementasi |
| :--- | :--- | :--- |
| **Infra & Firewall** (`infra/`, `docker-compose.yml`) | M1 (`@zaro`) | 6 network Docker, `edge` (NAT `edge.nft`), `rtr` (routing + `firewall.nft` *default-deny* + `FW-DROP` logging), `up.sh`, `verify.sh`, NTP `chrony`. |
| **Network Sensor** (`sensor/`) | M2 (`@Naeriz`) | Zeek membaca interface `mon0p` dengan `LogAscii::use_json = T`, `@load policy/protocols/conn/mac-logging` (memastikan `orig_l2_addr` terisi), rotasi log, dan dokumentasi budget disk. |
| **Baseline & Anomaly Engine** (`engine/`) | M3 (`@Clouxyyy`) | SQLite flow store (`store.py`, ingest idempoten berdasarkan `uid`), baseline freeze (`baseline.py`: `p95` byte per pasangan + daftar MAC + `freeze_ts`), 4 detektor (`detect.py`) dengan *sliding window* beaconing (`3600 s`) dan dedup/cooldown (`900 s`), validasi skema (`tools/validate_alerts.py`). |
| **Dashboard & Alerting** (`siem/`) | M4 (`@fill`) | **Opsi 1 (tanpa Wazuh):** **Loki + Promtail + Grafana** (`:3001`, dashboard *Network Flow Watch* membaca `data/alerts.jsonl` & `sensor/logs/conn*.log`) + **ntopng** (`:3000` + Redis sidecar) untuk graf *who-talks-to-whom*, serta format baku *triage note*. |
| **Threat Intel & ATT&CK** (`threat-intel/`) | M5 (`@Bila`) | `enrich.py` untuk lookup IP eksternal ke AlienVault OTX / AbuseIPDB dengan cache, *graceful degradation* tanpa API key, snapshot lokal sebelum demo, dan pemetaan MITRE ATT&CK (`T1041`, `T1048.003`, `T1071`, `T1200`). |
| **Simulation, Testing & Docs** (`tests/`, `docs/`) | M6 (`@mallikha`) | Fixture `gen_sample.py`, 4 skrip simulasi live (`tests/cards/`), `docs/security-policy.md`, `tests/README.md`, bantuan `infra/README.md`, validasi 1 alert per kartu, dan laporan ini. |

---

## 4. Kebijakan Keamanan & Ambang Deteksi

Ringkasan dari [`docs/security-policy.md`](../security-policy.md) yang tersinkronisasi penuh dengan `engine/config.py`:

| Kartu | Rule ID | MITRE ATT&CK | Ambang Deteksi | Ekspektasi Triage |
| :--- | :--- | :--- | :--- | :--- |
| **Night upload** | `night_upload` | `T1041` | `orig_bytes >= max(20 MB, 3 x p95)` **dan** di luar jam `06:00–22:00` WIB (`Asia/Jakarta`) | True Positive |
| **DNS smuggling** | `dns_smuggling` | `T1048.003` | Panjang label `> 50` **atau** entropi Shannon `> 3.5` **atau** `> 50` query / `300 s` per `(src, registrable_domain)` | True Positive |
| **Beaconing** | `beaconing` | `T1071` | `>= 20` koneksi ke `dst` sama dalam *sliding window* `3600 s` dengan inter-arrival CV `< 0.2` | True Positive |
| **New device** | `new_device` | `T1200` | MAC sumber (`orig_l2_addr`) belum ada di baseline setelah `freeze_ts` | True Positive |

**Kebijakan Segmentasi & Cakupan Rule Per Zona (`policy/zones.yaml` v2 & `infra/firewall.nft`):**
- **Properti Zona & Prinsip Firewall:** setiap zona memiliki `trust_level`, `role`, status `mirrored` (`mgmt` tidak di-mirror), dan daftar host; `rtr` menegakkan *default-deny* (`policy drop` + log `FW-DROP`) untuk seluruh `denied_flows` terstruktur (`internet → office/data`, seluruh zona data → `mgmt`, serta ICMP lintas zona).
- **Cakupan `rule × zona` & Matriks Triage TP/FP:**
  - `night_upload` & `beaconing`: sah untuk `src_zone ∈ {office, data, dmz}` → `dst_zone = internet`.
  - `dns_smuggling`: sah untuk `src_zone ∈ {office, data, dmz}` → `dst_zone ∈ {dmz, internet}` (resolver `172.16.10.53` dikecualikan).
  - `new_device`: sah **hanya** untuk `src_zone = office` → lintas zona (`dmz`/`data`/`internet`). Alert `new_device` yang berasal dari `internet` (seperti temuan live `203.0.113.66 → 172.16.10.10:22` jam `20:31:29 WIB`) diklasifikasikan secara deterministik sebagai **False Positive** dan dapat dicegah melalui tuning `NETSUMON_NEW_DEVICE_PREFIXES=192.168.10.`.

**Kebijakan Anti-Flood, Pengecualian & Freeze:**
- **Dedup/Cooldown:** 1 alert per `(rule, src, dst)` per bucket **15 menit** (`COOLDOWN_SECONDS = 900`); khusus `new_device` hanya 1 alert per MAC baru pada kemunculan pertama.
- **Pengecualian False Positive:** multi-label public suffix (`.ac.id`, `.co.id`, dll.), pengecualian sumber resolver DNS (`172.16.10.53`), dan pengecualian IP infrastruktur (`rtr`, `edge`, `sensor`, `engine`, `dns`) pada `new_device`.
- **Prosedur Baseline Freeze:** trafik normal dijalankan `>= 60 menit` → `ingest` → `baseline --freeze`. Baseline **tidak boleh di-freeze ulang** setelah simulasi kartu dimulai agar nilai `p95` dan daftar MAC tidak terpolusi oleh trafik serangan.
- **Format Triage Note:** `alert | verdict | alasan | ATT&CK | TI`.

---

## 5. Hasil Pengujian & Bukti

### 5.1 Validasi Offline (Unit Test & Fixture `tests/sample/`)

Pengujian terotomatisasi telah dijalankan secara lokal pada branch `feat/sim-and-docs` untuk memverifikasi ketepatan 4 detektor dan kesesuaian skema JSON:
- **Unit test (`python -m unittest discover -s tests -p "test_*.py" -v`):** **20/20 lulus (`OK`)**.
- **Trafik normal (`conn.normal.log`, `dns.normal.log`, 40 flow + 40 DNS):** setelah `baseline --freeze`, perintah `detect` menghasilkan **`total alerts=0`** (0 *false positive*).
- **Trafik 4 kartu (`conn.attack.log`, `dns.attack.log`, 27 flow + 30 DNS):** perintah `detect` menghasilkan **`total alerts=4`** (**tepat 1 alert per kartu**) dan lulus validasi skema **`OK: 4 alerts valid`** (`tools/validate_alerts.py`).

| No | Kartu | Rule ID | Jumlah Alert | Sumber → Tujuan | ATT&CK | Bukti Ringkas (`detail`) | Verdict |
| :---: | :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| 1 | **Night upload** | `night_upload` | **1** | `10.0.0.10 -> 203.0.113.9:443` | `T1041` | `60000000 bytes at 02:00 (threshold 20971520)` | True Positive |
| 2 | **DNS smuggling** | `dns_smuggling` | **1** | `10.0.0.10 -> evil.test:53` | `T1048.003` | `label='00c921ff...acbbf6af' len=60 entropy=3.91` | True Positive |
| 3 | **Beaconing** | `beaconing` | **1** | `10.0.0.10 -> 198.51.100.7:443` | `T1071` | `20 conns in 3600s, mean gap 10.0s, cv 0.000` | True Positive |
| 4 | **New device** | `new_device` | **1** | `10.0.0.99 -> 10.0.0.20:22` | `T1200` | `unseen MAC bb:bb:bb:bb:bb:02 first seen; 1 flows` | True Positive |

---

### 5.2 Validasi Live di VM Azure (`vm-netsumon-1`)

#### Kondisi Operasional & Baseline Live
- **Status Container (`docker compose ps`):** **13/13 container `Up`** (`rtr`, `edge`, `sensor` port `:3000`, `ntopng`, `ntopng-redis`, `engine`, `staff`, `web`, `dns`, `db`, `inet`, `ext`, `attacker`).
- **Sinkronisasi Waktu (`chronyc tracking`):** Stratum `1`, offset `0.000000364 s` (sinkron).
- **Status Baseline (`baseline.is_frozen`):** **`frozen = True`** pada `/data/netsumon.sqlite`.
- **Verifikasi Firewall:** `staff -> web` ICMP `ping` diblokir (`100% packet loss`, *default-deny* `nftables`), sedangkan akses HTTP port 80 diizinkan sesuai `infra/firewall.nft`.
- **Temuan QA & Perbaikan:** Pengujian `python3 tools/validate_alerts.py data/alerts.jsonl` menemukan ketidaksesuaian skema pada `threat-intel/enrich.py` saat me-skip IP internal (`missing checked_at; missing results`), yang kemudian langsung diperbaiki pada branch `feat/sim-and-docs` (`validate errors: []`, 20/20 unit test lulus).

#### Kartu 1 — Night upload
| Item | Isi |
| :--- | :--- |
| Perintah simulasi | `bash tests/cards/night_upload.sh` (`iperf3 -c 203.0.113.81 -p 5201 -n 80M` dari `staff`, dijalankan asli pada jam malam WIB) |
| Alert (`alerts.jsonl`) | `2026-12-17T22:02:25+07:00` · `192.168.10.10 -> 203.0.113.81:5201` · `83886117 bytes at 22:00 (threshold 20971520)` |
| Bukti `conn.log` | `{"ts":1797498775.063353,"uid":"CaWiTzKRrpgzm1oq6","id.orig_h":"192.168.10.10","id.resp_h":"203.0.113.81","id.resp_p":5201,"proto":"tcp","orig_bytes":83886117,"orig_l2_addr":"0e:bb:6a:06:2a:4d"}` *(transfer iperf3 80.0 MBytes, 671 Mbits/s)* |
| Threat Intel | `203.0.113.81` — OTX: `ok: true, pulses: 0`; AbuseIPDB: `ok: true, score: 0` (`malicious: false`, RFC 5737 IP lab) |
| MITRE ATT&CK | `T1041` |
| Triage Note | `night_upload \| true_positive \| transfer outbound 83,886,117 bytes (~80 MB) pada 22:02 WIB (di luar 06:00-22:00 & > 20 MB / 3x p95) \| T1041 \| OTX ok:true (0 pulses), AbuseIPDB ok:true (score 0)` |

#### Kartu 2 — DNS smuggling
| Item | Isi |
| :--- | :--- |
| Perintah simulasi | `docker exec -i staff python3 - < tests/cards/dns_smuggling.py` (30 query hex 60 karakter ke `evil.test` via `172.16.10.53`) |
| Alert (`alerts.jsonl`) | `2026-12-17T21:24:47+07:00` · `192.168.10.10 -> evil.test:53` · `label='54c87ead64dff18a9f4b05edf215de74b079798b' len=60 entropy=3.85` |
| Bukti `dns.log` | `{"ts":1797496752.898965,"uid":"CLiatU1dWmUWvArWcl","id.orig_h":"192.168.10.10","id.resp_h":"172.16.10.53","id.resp_p":53,"proto":"udp","query":"19b95aa696e3377e1013e67e78a45447207cfd57650473cbd3d21901e807.evil.test","rcode_name":"NOERROR","answers":["203.0.113.81"]}` |
| Threat Intel | `evil.test` — `skipped: "domain, not IP"`, `malicious: false` |
| MITRE ATT&CK | `T1048.003` |
| Triage Note | `dns_smuggling \| true_positive \| subdomain acak 60 char (len > 50) & entropi Shannon 3.85 (> 3.5) ke evil.test \| T1048.003 \| skipped (domain lab)` |

#### Kartu 3 — Beaconing
| Item | Isi |
| :--- | :--- |
| Perintah simulasi | `docker exec -i -e INTERVAL=2 staff sh < tests/cards/beaconing.sh` (25 koneksi HTTP berkala ke `203.0.113.81:80`) |
| Alert (`alerts.jsonl`) | `2026-12-17T21:26:50+07:00` · `192.168.10.10 -> 203.0.113.81:80` · `20 conns in 3600s, mean gap 2.0s, cv 0.000` |
| Bukti `conn.log` | 3 sampel berurutan (`conn.2026-12-17-08-00-00.log`): `ts=1797496598.70` (`uid=CkDwzz3UKcqKBHvfae`), `ts=1797496600.72` (`uid=C9IcA62EjWAHMFfh4d`), `ts=1797496602.74` (`uid=CJO8H44MpQPguvXjOl`) — interval sangat konstan (`CV = 0.000 < 0.2`) |
| Threat Intel | `203.0.113.81` — OTX: `ok: true, pulses: 0`; AbuseIPDB: `ok: true, score: 0` (`malicious: false`, RFC 5737 IP lab) |
| MITRE ATT&CK | `T1071` |
| Triage Note | `beaconing \| true_positive \| 20 koneksi periodik dalam window 3600s ke 203.0.113.81:80 dengan mean gap 2.0s & CV 0.000 (< 0.2) \| T1071 \| OTX ok:true (0 pulses), AbuseIPDB ok:true (score 0)` |

#### Kartu 4 — New device
| Item | Isi |
| :--- | :--- |
| Perintah simulasi | `NEW_MAC=02:42:0a:00:be:05 bash tests/cards/new_device.sh` (container `intruder` `192.168.10.88` / MAC `02:42:0a:00:be:05` di `netsumon_office` → `http://172.16.10.10/`) |
| Alert (`alerts.jsonl`) | `2026-12-17T21:26:04+07:00` · `192.168.10.88 -> 172.16.10.10:80` · `unseen MAC 02:42:0a:00:be:05 first seen; 1 flows from 192.168.10.88` |
| Bukti `conn.log` | `{"ts":1797498712.334582,"uid":"CqR6Fm1FuHKqCbgrf","id.orig_h":"192.168.10.88","id.resp_h":"172.16.10.10","id.resp_p":80,"proto":"tcp","service":"http","orig_bytes":88,"orig_l2_addr":"02:42:0a:00:be:03"}` *(sesi 16:11 WIB; sesi 21:26 WIB dengan MAC `02:42:0a:00:be:05` menghasilkan status `REACHED`)* |
| Threat Intel | `172.16.10.10` — `skipped: "internal/non-routable IP"`, `malicious: false` |
| MITRE ATT&CK | `T1200` |
| Triage Note | `new_device \| true_positive \| MAC baru 02:42:0a:00:be:05 berkomunikasi lintas zona (Office -> DMZ) setelah baseline freeze \| T1200 \| skipped (internal IP)` |

**Bukti Terminal — Baseline `frozen = True`, Validasi `OK: 4 alerts valid`, dan Potongan Log Asli Zeek (`conn.log` & `dns.log`) untuk 4 Kartu:**

![Baseline Frozen and Alert Schema Validation](screenshots/live-01-frozen-validate.jpg)

![Zeek conn.log and dns.log Excerpts for Four Cards](screenshots/live-02-zeek-logs.jpg)

### 5.3 Bukti Visual Dashboard Live (Grafana & ntopng)

**1. Grafana — Ringkasan Alert, JSON Alert Terbaru (`triage: true_positive`), Top Talkers & Byte per Zona:**
![Grafana Overview & Latest Alert](screenshots/grafana-01-overview.png)

**2. Grafana — Tren Lalu Lintas Keluar: Sekarang vs 1 Jam Lalu (lonjakan 80 MiB saat `night_upload`):**
![Grafana Traffic Trend](screenshots/grafana-02-traffic-trend.png)

**3. Grafana — Panel Triage, Sebaran ATT&CK, Severity, Zona Tujuan, Protokol, Threat Intel & DNS rcode:**
![Grafana Middle Panels](screenshots/grafana-03-panels-middle.png)

**4. Grafana — Tabel `Detail alert` (4 kartu dengan verdict `true_positive` & `false_positive` otomatis dari `policy/zones.yaml`):**
![Grafana Detail Alert Table](screenshots/grafana-04-detail-alert.png)

**5. ntopng — Graf *Who-Talks-to-Whom* (`Top Flow Talkers`: `192.168.10.10` → `172.16.10.10` DMZ & `203.0.113.81` Internet via HTTP):**
![ntopng Top Flow Talkers](screenshots/ntopng-01-top-flow-talkers.jpg)

---

## 6. Pembagian Kerja & Kesimpulan

### 6.1 Pembagian Kerja Tim (6 Anggota)

| Anggota | Handle GitHub | Peran | Folder / Deliverable Utama |
| :--- | :--- | :--- | :--- |
| **M1** | `@zaro` | Azure Infra & Network | `infra/`, `docker-compose.yml` (VM Azure, arsitektur v2, firewall `nftables`, `tc mirred`) |
| **M2** | `@Naeriz` | Network Sensor (Zeek) | `sensor/` (`local.zeek` JSON, `mac-logging`, rotasi log, sampel log) |
| **M3** | `@Clouxyyy` | Baseline & Anomaly Engine | `engine/` (SQLite flow store, baseline freeze, 4 detektor, dedup, `validate_alerts.py`) |
| **M4** | `@fill` | Dashboard & Alerting | `siem/` (dashboard *who-talks-to-whom*, `ntopng`, panel alert & triage note) |
| **M5** | `@Bila` | Threat Intel & ATT&CK | `threat-intel/` (`enrich.py`, snapshot OTX/AbuseIPDB, pemetaan MITRE ATT&CK, unit test) |
| **M6** | `@mallikha` | Simulation, Testing & Docs | `tests/`, `docs/` (skrip 4 kartu, `security-policy.md`, validasi, laporan PDF, bantu `infra/README.md`) |

*(Ringkasan `git log --author` masing-masing anggota dilampirkan sebelum export PDF final.)*

### 6.2 Kesimpulan
Sistem **Network Flow Watch** berhasil mengimplementasikan pemantauan lalu lintas antar-zona berbasis Zeek JSON, *baseline freeze*, dan deteksi otomatis untuk keempat skenario wajib (*Night upload*, *DNS smuggling*, *Beaconing*, *New device*) dengan **0 false positive** pada data normal dan **tepat 1 alert per kartu** pada data uji, lengkap dengan pemetaan MITRE ATT&CK dan skema *triage note*. Pemisahan *data plane* dan *management plane* pada arsitektur v2 memberikan visibilitas pre-NAT yang bersih di atas satu VM Azure `B2s`, sementara keterbatasan *blind spot* intra-zona dan pemisahan multi-VM untuk skala produksi telah didokumentasikan secara transparan sebagai bahan pengembangan lanjutan.
