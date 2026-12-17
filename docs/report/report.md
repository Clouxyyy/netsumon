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

*(Lampiran screenshot infra dari `docs/report/screenshots/`: `infra-01-azure-vm.png`, `infra-02-deallocated.png`, `infra-03-verify-sh.png`, `infra-04-chrony-route.png` — diisi setelah pengambilan bukti live bersama M1.)*

---

## 3. Implementasi Modul

| Modul | Pemilik | Ringkasan Implementasi |
| :--- | :--- | :--- |
| **Infra & Firewall** (`infra/`, `docker-compose.yml`) | M1 (`@zaro`) | 6 network Docker, `edge` (NAT `edge.nft`), `rtr` (routing + `firewall.nft` *default-deny* + `FW-DROP` logging), `up.sh`, `verify.sh`, NTP `chrony`. |
| **Network Sensor** (`sensor/`) | M2 (`@Naeriz`) | Zeek membaca interface `mon0p` dengan `LogAscii::use_json = T`, `@load policy/protocols/conn/mac-logging` (memastikan `orig_l2_addr` terisi), rotasi log, dan dokumentasi budget disk. |
| **Baseline & Anomaly Engine** (`engine/`) | M3 (`@Clouxyyy`) | SQLite flow store (`store.py`, ingest idempoten berdasarkan `uid`), baseline freeze (`baseline.py`: `p95` byte per pasangan + daftar MAC + `freeze_ts`), 4 detektor (`detect.py`) dengan *sliding window* beaconing (`3600 s`) dan dedup/cooldown (`900 s`), validasi skema (`tools/validate_alerts.py`). |
| **Dashboard & Alerting** (`siem/`) | M4 (`@fill`) | Stack ringan **tanpa Wazuh**: `ntopng` (`:3000` + Redis sidecar) untuk graf *who-talks-to-whom* dan dashboard alert + *triage note*. *(Detail panel & screenshot dilengkapi setelah integrasi M4).* |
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

### 5.2 Validasi Live di VM Azure (Diisi Saat Integrasi Live)

#### Baseline (Trafik Normal ≥ 60 Menit)
- **Perintah:** `python3 -m engine.cli ingest ...` → `python3 -m engine.cli baseline --freeze` → `python3 -m engine.cli detect`
- **Hasil:** `[isi jumlah flow, jumlah MAC baseline, p95, dan konfirmasi 0 alert]`
- **Bukti:** `[lampirkan screenshot dashboard baseline + output CLI]`

#### Kartu 1 — Night upload
| Item | Isi |
| :--- | :--- |
| Perintah simulasi | `bash tests/cards/night_upload.sh` (`iperf3 -c 203.0.113.81 -p 5201 -n 80M` dari `staff`) |
| Alert (`alerts.jsonl`) | `[tempel baris JSON alert live: time, src, dst, orig_bytes]` |
| Bukti log & visual | `[potongan conn.log + screenshot dashboard]` |
| Threat Intel | `[hasil OTX / AbuseIPDB dari M5]` |
| MITRE ATT&CK | `T1041` |
| Triage Note | `night_upload \| true_positive \| transfer 80 MB di luar jam kerja (> 20 MB & 3x p95) \| T1041 \| [TI]` |

#### Kartu 2 — DNS smuggling
| Item | Isi |
| :--- | :--- |
| Perintah simulasi | `docker exec -i staff python3 - < tests/cards/dns_smuggling.py` (30 query hex 60 char ke `evil.test` via `172.16.10.53`) |
| Alert (`alerts.jsonl`) | `[tempel baris JSON alert live: time, src, dst, len, entropy]` |
| Bukti log & visual | `[potongan dns.log + screenshot dashboard]` |
| Threat Intel | `[hasil OTX / AbuseIPDB / catatan domain lab evil.test]` |
| MITRE ATT&CK | `T1048.003` |
| Triage Note | `dns_smuggling \| true_positive \| label 60 char & entropi > 3.5 ke evil.test \| T1048.003 \| [TI]` |

#### Kartu 3 — Beaconing
| Item | Isi |
| :--- | :--- |
| Perintah simulasi | `docker exec -i staff sh < tests/cards/beaconing.sh` (25 koneksi tiap 10 detik ke `203.0.113.81:80`) |
| Alert (`alerts.jsonl`) | `[tempel baris JSON alert live: time, src, dst, conns, mean gap, cv]` |
| Bukti log & visual | `[potongan conn.log + screenshot dashboard]` |
| Threat Intel | `[hasil OTX / AbuseIPDB dari M5]` |
| MITRE ATT&CK | `T1071` |
| Triage Note | `beaconing \| true_positive \| >= 20 koneksi periodik dengan CV < 0.2 \| T1071 \| [TI]` |

#### Kartu 4 — New device
| Item | Isi |
| :--- | :--- |
| Perintah simulasi | `bash tests/cards/new_device.sh` (container `intruder` MAC `02:42:0a:00:be:03` di `netsumon_office` → `http://172.16.10.10/`) |
| Alert (`alerts.jsonl`) | `[tempel baris JSON alert live: time, src, dst, unseen MAC]` |
| Bukti log & visual | `[potongan conn.log dengan orig_l2_addr + screenshot dashboard]` |
| Threat Intel | `N/A (alamat internal 192.168.10.88)` |
| MITRE ATT&CK | `T1200` |
| Triage Note | `new_device \| true_positive \| MAC baru 02:42:0a:00:be:03 muncul lintas zona setelah freeze \| T1200 \| N/A` |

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
