# Perbandingan dan Penilaian Arsitektur Network Flow Watch (v1 vs v2)

Dokumen ini membandingkan secara menyeluruh dua dokumen arsitektur pada proyek **Network Flow Watch (`netsumon`)**:

- **Arsitektur v1:** [`arsitektur.md`](file:///home/zaro/04_KJK/netsumon/docs/arsitektur.md) — desain awal berbasis 4 zona Docker dengan sensor Zeek menumpang *network namespace* (`netns`) container `router`.
- **Arsitektur v2:** [`arsitektur-v2.md`](file:///home/zaro/04_KJK/netsumon/docs/arsitektur-v2.md) — desain final target dengan pemisahan `edge` (NAT), `rtr` (routing + firewall `nftables`), `sensor` (netns terpisah via `tc mirred` + veth `mon0/mon0p`), dan pemisahan segmen manajemen (`mgmt`).

Diagram visual dan Mermaid untuk kedua versi tersedia terpisah di:

- [Diagram Arsitektur v1 (SVG)](file:///home/zaro/04_KJK/netsumon/docs/diagram-arsitektur-v1.svg)
- [Diagram Arsitektur v2 (SVG)](file:///home/zaro/04_KJK/netsumon/docs/diagram-arsitektur-v2.svg)
- [Dokumentasi Diagram Mermaid v1 & v2](file:///home/zaro/04_KJK/netsumon/docs/diagram-arsitektur.md)

---

## 1. Ringkasan Eksekutif

Secara konsep, **v1 dan v2 sama-sama memenuhi pipeline analitik inti** (*Zeek → SQLite Engine → Baseline Freeze → 4 Detektor → `alerts.jsonl` → Dashboard + Threat Intel*), namun keduanya berada pada kelas kematangan rekayasa jaringan yang sangat berbeda:

1. **v1 adalah arsitektur *Minimum Viable Lab* (MVP)** yang dioptimalkan untuk kecepatan setup lewat satu `docker-compose.yml` tanpa skrip host tambahan. Konsekuensinya, v1 memiliki kompromi fundamental pada telemetri (duplikasi trafik pre/post-NAT, header Linux `SLL` dari `-i any` yang berisiko menghilangkan `orig_l2_addr`/MAC asli), tidak menegakkan firewall sama sekali, dan mencampur *data plane* dengan *management/monitoring plane*.
2. **v2 adalah arsitektur *Production-Grade NSM Lab*** yang meniru praktik *network TAP / SPAN* di produksi. Dengan memindahkan NAT ke `edge`, menempatkan mirror `tc mirred` di *ingress* `rtr` (sebelum `nftables`), dan mengalirkan seluruh salinan ke satu *monitor NIC* (`mon0p`) di *namespace* terpisah, v2 menyelesaikan seluruh cacat visibilitas v1 sekaligus menghadirkan bukti penegakan firewall (`FW-DROP`) yang selaras dengan rubrik penilaian.
3. **Dari sisi kesiapan implementasi saat ini (16 Des 2026):** `main` (`docker-compose.yml`, `docs/kontrak.md`, `docs/security-policy.md`) masih mengacu pada skema v1 (`10.10.1–4.0/24`), sedangkan v2 masih berstatus **rancangan target** yang membutuhkan *rework* infrastruktur (`edge`, `rtr`, `infra/up.sh`, `infra/verify.sh`, `infra/firewall.nft`, pembaruan subnet pada kebijakan dan skrip uji).

---

## 2. Matriks Perbandingan Lintas Aspek

| Aspek | Arsitektur v1 (`arsitektur.md`) | Arsitektur v2 (`arsitektur-v2.md`) |
| :--- | :--- | :--- |
| **Tujuan Desain** | Pembuktian konsep *flow monitoring* + 4 detektor secara cepat dalam 1 VM | Visibilitas setara TAP produksi: 1 *choke point*, 1 salinan paket, IP asli, *pre-firewall*, tanpa inline IPS & tanpa pcap |
| **Jumlah Segmen / Network** | 4 zona (`internet`, `dmz`, `data`, `office`) | 6 segmen (`internet`, `transit`, `office`, `dmz`, `data`, `mgmt`) |
| **Skema IP & Gateway** | `10.10.1–4.0/24`; gw Docker `.1`, router `.2` | CIDR terpisah mirip jaringan nyata (`203.0.113.0/24`, `10.255.0.0/29`, `192.168.10.0/24`, `172.16.10.0/24`, `172.16.20.0/24`, `10.255.255.0/24`); gw Docker `.254`/`.6`, router `.1` |
| **Fungsi Routing & NAT** | Disatukan di container `router` (`ip_forward` + `iptables MASQUERADE`) | Dipisah: `edge` (SNAT/DNAT tanpa firewall stateful) dan `rtr` (routing antar-zona + firewall `nftables`) |
| **Penegakan Firewall** | **Tidak ada** (semua trafik antar-zona diteruskan bebas) | **`nftables` (`table inet fw`) `default-deny`** di `rtr` berdasarkan matriks `policy/zones.yaml` + logging `FW-DROP` |
| **Penempatan Sensor** | `zeek` menumpang `network_mode: "service:router"` (netns sama dengan router) | `sensor` memiliki **netns sendiri**, terhubung secara *out-of-band* lewat `veth` `mon0` ↔ `mon0p`, tidak punya IP di zona data |
| **Mekanisme Capture** | `zeek -C -i any` di netns `router` | `tc qdisc clsact` + `tc filter ingress matchall action mirred egress mirror dev mon0` di `rtr` → `zeek -C -i mon0p` |
| **Posisi Capture thd NAT & FW** | **Campuran pre & post-NAT**; tidak ada firewall | **Murni pre-NAT dan pre-firewall** (di *ingress* `rtr` sebelum `nft` & sebelum `edge` SNAT) |
| **Jumlah Salinan Paket** | **2×** untuk trafik keluar (pre-NAT + post-NAT); butuh filter `NETSUMON_IGNORE_SRC_IPS` di engine | **1×** tepat per paket; tidak perlu deduplikasi NAT di engine |
| **Integritas Layer-2 (MAC)** | Buruk/berisiko: `-i any` memakai *cooked Linux SLL header*, `orig_l2_addr` hilang/tidak konsisten | Utuh: satu NIC Ethernet `mon0p`, frame Ethernet asli & `orig_l2_addr` terjaga |
| **Pemisahan Plane** | Tidak ada (`ntopng` di `office`, `zeek` di netns `router`) | Tegas: `sensor`, `ntopng`, `engine`, dan `dashboard` terisolasi di jaringan `mgmt` (`10.255.255.0/24`) |
| **DNS Lab** | Mengarah keluar ke `8.8.8.8` (rentan terlewat jika lewat `127.0.0.11`) | Server DNS internal khusus `dns` (`172.16.10.53`) di DMZ + DNAT port 53 di `edge` |
| **Host Simulasi** | `staff`, `web`, `db`, `sink` (satu endpoint sink di internet) | `staff`, `web`, `db`, `dns`, `attacker` (`.66`), `inet` (`good.test` `.80`), `ext` (`evil.test` `.81`) |
| **Stack Sensor & SIEM** | Zeek + `ntopng` (terpisah di `office`) | Zeek 9 LTS + FoxIO JA4 + `ntopng` (netns `sensor`) + Suricata (opsional, default mati); tanpa pcap & tanpa Loki/Alloy |
| **Engine & 4 Detektor** | SQLite + baseline freeze + 4 detektor + dedup 15 menit (`IGNORE_SRC_IPS` wajib) | Logika engine tetap sama (`IGNORE_SRC_IPS` opsional/tidak lagi dibutuhkan) |
| **Orkestrasi & Lifecycle** | Cukup `docker compose up -d` | Membutuhkan `infra/up.sh` (compose → veth lintas PID → `tc` → `nft` → healthcheck) + `infra/verify.sh` |
| **Ketahanan Restart Container** | Tinggi (otomatis via Docker Compose `restart: unless-stopped`) | **Rentan** bila restart parsial di luar `up.sh` (PID container berubah → `veth` `mon0/mon0p` hilang) |
| **Status Implementasi (`main`)** | Sudah terdefinisi di `docker-compose.yml` (belum diverifikasi ulang di VM setelah merge PR #71/#72) | Masih dokumen desain; perlu rework ~8 file/direktori sebelum dapat didemokan |

---

## 3. Analisis Mendalam per Aspek

### 3.1 Topologi & Pengalamatan Jaringan

- **v1** menggunakan empat subnet seragam `10.10.1–4.0/24` dengan gateway default Docker di `.1` dan router di `.2`. Pendekatan ini sederhana, namun menyalahi konvensi jaringan produksi (biasanya gateway router berada di `.1`), tidak memiliki segmen transit antara *edge* dan *core/internal router*, serta menganggap seluruh jaringan eksternal cukup diwakili oleh satu host `sink` (`10.10.1.10`).
- **v2** membagi jaringan menjadi **6 segmen fungsional** dengan blok IP yang langsung mencerminkan perannya: `203.0.113.0/24` (RFC 5737 TEST-NET-3 untuk Internet), `10.255.0.0/29` (subnet *point-to-point/transit* hemat IP antara `edge` dan `rtr`), `192.168.10.0/24` (`office`), `172.16.10.0/24` (`dmz`), `172.16.20.0/24` (`data`), dan `10.255.255.0/24` (`mgmt`). Menggeser gateway Docker ke `.254` (`.6` pada `/29`) membebaskan `.1` untuk `rtr`/`edge` sehingga tabel rute dan log lebih natural dibaca.

### 3.2 Penempatan Sensor & Mekanisme Capture

- Pada **v1**, Zeek dijalankan dalam `network_mode: "service:router"` dengan parameter `-i any`. Meskipun memperbaiki masalah awal (Zeek menempel ke 4 bridge dan menjadi buta terhadap trafik antar-zona), cara ini memaksa `libpcap` menggunakan *Linux cooked-mode capture* (`SLL`). Akibatnya, header Ethernet L2 asli digantikan header pseudo-SLL sehingga field `orig_l2_addr` yang krusial untuk detektor **`new_device` (T1200)** terancam kosong atau tidak reliabel. Selain itu, opsi lain seperti menjalankan 4 worker Zeek (`eth0..eth3`) akan membebani CPU/RAM VM Azure `B2s`.
- Pada **v2**, capture fabric dirancang dengan sangat elegan menggunakan `tc mirred` (padanan *SPAN* pada switch fisik) di lapisan device Linux sebelum netfilter/conntrack. Semua trafik masuk di `eth*` milik `rtr` disalin ke satu interface `mon0` yang berpasangan dengan `mon0p` di *netns* `sensor`. Hasilnya:
  1. Zeek hanya memantau **satu** interface (`mon0p`) tanpa mode `any`.
  2. Header L2/MAC asli tetap utuh sehingga `orig_l2_addr` dijamin terisi.
  3. Sensor bersifat **out-of-band** dan pasif (tidak memiliki IP di zona data, sehingga tidak bisa dijangkau/diserang langsung dari zona yang dipantau).
  4. `ntopng` (dan opsional Suricata) cukup berbagi `netns` dengan `sensor` untuk membaca `mon0p` yang sama tanpa menambah beban duplikasi mirror.

### 3.3 Integritas Data, NAT, dan Masalah Duplikasi Flow

- Pada **v1**, karena `router` sekaligus melakukan `MASQUERADE`, Zeek di `netns` `router` menangkap satu koneksi keluar sebanyak **dua kali**: sekali saat masuk dari zona internal (`src=10.10.4.10`) dan sekali saat keluar menuju internet (`src=10.10.1.2`). Hal ini memaksa `engine` menerapkan filter `NETSUMON_IGNORE_SRC_IPS` agar jumlah flow, byte `night_upload`, dan hitungan `beaconing` tidak terhitung ganda.
- Pada **v2**, NAT dipindahkan keluar dari `rtr` ke container `edge`. Mirror `tc` hanya dipasang pada arah **ingress** di `rtr`. Akibatnya:
  - Trafik `staff → inet` terlihat tepat satu kali di `rtr` ingress dengan IP sumber asli `192.168.10.10` sebelum di-SNAT oleh `edge` menjadi `203.0.113.1`.
  - Trafik `attacker → edge` (melalui DNAT atau ditolak) juga tetap terlihat dengan IP asal `attacker` (`203.0.113.66`) sebelum dievaluasi oleh `nftables`.
  - Kompleksitas sanitasi log di level aplikasi (`engine`) berkurang karena sumber data sudah bersih sejak dari lapisan jaringan.

### 3.4 Keamanan Jaringan & Penegakan Firewall

- **v1 tidak memiliki penegakan firewall** (`router` hanya melakukan IP forwarding dan NAT). Dalam konteks proyek *Network Security*, absennya firewall berarti tidak ada *access control* antar-zona (misalnya `internet` atau `office` secara teknis bisa mengakses `db` di zona `data` tanpa pembatasan di level jaringan), dan tidak ada bukti log penolakan paket (*drop log*).
- **v2 menegakkan `nftables` (`table inet fw`) dengan kebijakan `policy drop` (default-deny)** di `rtr`, lengkap dengan pencatatan koneksi `established,related`, penolakan state `invalid`, aturan berbasis subnet (menghindari ketergantungan pada nama `eth*` Docker yang non-deterministik), serta *rate-limited logging* (`FW-DROP`, `FW-IN-DROP`). Ini juga membuktikan syarat penting pemantauan keamanan: **sensor melihat paket sebelum firewall membuangnya**, sehingga percobaan port scan ke port 22 tercatat baik di `conn.log` Zeek maupun di `dmesg` (`FW-DROP`).

### 3.5 Pemisahan Data Plane dan Management Plane

- Di **v1**, `ntopng` diletakkan di zona `office` (`10.10.4.11`), dan `zeek` berbagi namespace dengan `router` yang terhubung langsung ke zona `internet`, `dmz`, `data`, dan `office`. Jika terjadi kompromi pada *data plane* atau *edge*, tidak ada batas isolasi manajemen.
- Di **v2**, dibuat jaringan khusus `mgmt` (`10.255.255.0/24`) yang hanya menampung `sensor`, `dashboard`, `ntopng`, `engine`, dan antarmuka manajemen `rtr`. Aturan firewall secara eksplisit mengizinkan `mgmt → semua` untuk operasional, namun **memblokir semua zona lain → `mgmt`**. Ini merupakan standar arsitektur keamanan (*out-of-band management*).

### 3.6 Stack Sensor, Analitik, dan Efisiensi Resource (Azure `B2s`)

- **v1** memakai Zeek + `ntopng` + Python engine (SQLite) + dashboard. Bebannya ringan dan sangat cocok untuk VM `B2s` (2 vCPU, 4 GB RAM).
- **v2** menambah jumlah container (`edge`, `rtr`, `sensor`, `attacker`, `inet`, `ext`, `dns`, `dashboard`, `engine`, `ntopng`) dan paket tambahan (`FoxIO JA4`, opsi `Suricata`). Namun v2 secara sadar **menolak penambahan komponen berat seperti pcap storage dan Loki/Alloy** karena memakan RAM di `B2s` tanpa memberi nilai tambah pada rubrik penilaian, serta menyetel **Suricata dalam keadaan mati secara default** (dinyalakan hanya bila CPU < 70%). Keputusan ini menunjukkan kesadaran kapasitas infrastruktur yang matang.

### 3.7 Operasional, Reproducibility, dan Ketahanan Lifecycle

- **Keunggulan v1:** Siklus hidup container dikelola penuh oleh Docker Compose. Bila `router` atau `zeek` mengalami restart otomatis, jaringan kembali normal tanpa intervensi skrip host.
- **Tantangan v2:** Penggunaan `ip link add ... netns $PID` dan `tc` di host VM mengikat *capture fabric* pada **PID container** `rtr` dan `sensor`. Jika salah satu container crash dan di-restart oleh daemon Docker (`restart: unless-stopped`), PID-nya berubah dan pasangan `veth` `mon0/mon0p` lenyap secara diam-diam. Untuk itu, v2 mewajibkan alur tunggal melalui `infra/up.sh` dan pemeriksaan ketat via `infra/verify.sh`. Dari sisi *debugging*, pemula juga harus memahami `nsenter`, `tc`, dan `nftables`, yang jauh lebih kompleks dibanding sekadar `docker compose up`.

### 3.8 Cakupan Pengujian & Keterbatasan yang Sama

- Baik **v1 maupun v2 sama-sama memiliki blind spot trafik intra-zona** (sesama container pada satu Docker bridge tidak melewati router). Keduanya secara jujur mendokumentasikan hal ini dan merancang skenario uji lintas zona agar keempat kartu terdeteksi.
- Untuk skenario uji, **v2 jauh lebih realistis**: memiliki `attacker` terpisah, layanan sah pembanding (`inet`/`good.test`), endpoint jahat (`ext`/`evil.test`), dan resolver `dns` internal (`172.16.10.53`), termasuk skenario DNAT masuk untuk menguji serangan eksternal terhadap DMZ yang diblokir oleh `rtr`.

### 3.9 Temuan Audit Teknis & Celah yang Perlu Diperhatikan pada v2

Berdasarkan pembacaan mendalam atas `arsitektur-v2.md` dan kondisi repo saat ini, terdapat empat hal teknis yang wajib diantisipasi sebelum migrasi ke v2:

1. **Potensi *noise* trafik `mgmt` di `mon0`:** Pada `arsitektur-v2.md` §5.2, loop shell `for i in $(nsenter -t "$RTR" -n ls /sys/class/net | grep -E '^eth')` akan memasang `tc mirred` ke **seluruh** interface `eth*` milik `rtr` — termasuk interface `rtr` yang terhubung ke jaringan `mgmt` (`10.255.255.2`), padahal §2 menyebut *"ingress semua eth data"*. Jika tidak mengecualikan interface `mgmt`, trafik administratif (misalnya akses `dashboard`/`engine` ke `rtr`) ikut ter-mirror ke `mon0p`.
2. **Ketidaksinkronan Dokumen Kontrak & Policy:** File [`kontrak.md`](file:///home/zaro/04_KJK/netsumon/docs/kontrak.md) dan [`security-policy.md`](file:///home/zaro/04_KJK/netsumon/docs/security-policy.md) saat ini masih mengunci subnet `10.10.1–4.0/24` (v1) dan catatan lama (`router .2`, `zeek .3`). Jika beralih ke v2, kedua acuan tersebut **harus** diperbarui bersama `tests/cards/*` agar tidak mematahkan integrasi tim M3–M6.
3. **Risiko `DOCKER-ISOLATION-STAGE-2` & Routing Host:** Docker secara default mengatur rantai `iptables` di host untuk mengisolasi antar-bridge. Perubahan dari 4 bridge ke 6 bridge + `edge`/`rtr` menuntut verifikasi ketat bahwa trafik antar-subnet tidak diputus oleh firewall host Ubuntu maupun melompati `rtr`.
4. **Risiko Jadwal Proyek (*Time-to-Demo*):** Mengacu pada [`panduan_lengkap_final_project_network_flow_watch.md`](file:///home/zaro/04_KJK/netsumon/docs/panduan_lengkap_final_project_network_flow_watch.md), target selesai adalah 17 Des 2026 siang dan presentasi 18 Des 2026, sementara per 16 Des 2026 container v1 sendiri belum selesai diverifikasi pasca-merge dan modul `sensor`, `siem`, `threat-intel`, serta `tests` masih banyak berstatus *Todo*. Migrasi penuh ke v2 membutuhkan koordinasi lintas seluruh anggota (M1–M6) dalam waktu yang sangat sempit.

---

## 4. Penilaian Komparatif (Skoring Kuantitatif & Kualitatif)

Penilaian dilakukan menggunakan 8 kriteria arsitektur jaringan/keamanan serta 1 kriteria khusus kesiapan eksekusi proyek (*Time-to-Demo*).

### 4.1 Skor Kemampuan Arsitektur (Skala 1–10)

| Kriteria Penilaian | Bobot | Skor v1 | Skor v2 | Alasan Penilaian |
| :--- | :---: | :---: | :---: | :--- |
| **1. Akurasi & Kebersihan Telemetri (Pre-NAT, Non-Duplikat)** | 20% | 4.5 | **9.5** | v1 menduplikasi trafik NAT dan bergantung pada filter engine; v2 bersih 1 salinan pre-NAT. |
| **2. Integritas Layer-2 (`orig_l2_addr` / MAC untuk `new_device`)** | 15% | 4.0 | **9.5** | v1 memakai `-i any` (SLL) yang berisiko menghilangkan MAC; v2 memakai 1 NIC Ethernet `mon0p` utuh. |
| **3. Penegakan Keamanan & Firewall (`default-deny` + Audit Log)** | 15% | 2.0 | **9.5** | v1 tidak punya firewall; v2 menegakkan `nftables` berbasis subnet + `FW-DROP` log yang tertangkap sebelum drop. |
| **4. Isolasi Sensor & Pemisahan Management Plane** | 10% | 3.0 | **9.5** | v1 menempelkan sensor ke router & ntopng ke office; v2 memisahkan `mgmt` & sensor pasif tanpa IP data. |
| **5. Kesesuaian dengan Rubrik Akademik (Execution, Accuracy, Understanding, Report)** | 15% | 6.5 | **9.5** | v2 memberikan bukti paket pre-firewall, anti-NAT spoofing, JA4, dan pemisahan peran yang sangat kuat saat Q&A. |
| **6. Efisiensi Resource VM (`B2s` 4 GB RAM)** | 10% | **8.5** | 7.5 | v1 lebih sedikit container; v2 menambah container (`edge`, `dns`, dll) tetapi menjaga tetap ringan tanpa Loki/pcap/Suricata default. |
| **7. Kemudahan Setup, Operasional & Ketahanan Restart** | 10% | **8.0** | 5.5 | v1 murni Docker Compose; v2 butuh `nsenter`/`tc`/`veth` di host yang rapuh terhadap restart container mandiri. |
| **8. Realisme Topologi & Skenario Simulasi** | 5% | 6.0 | **9.0** | v2 memisahkan `edge` vs `rtr` dan menyediakan `attacker`, `inet`, `ext`, dan DNS internal. |
| **Skor Tertimbang Total (Kualitas Arsitektur)** | **100%** | **5.18 / 10** | **8.88 / 10** | **v2 unggul telak (+3.70 poin)** secara desain teknis dan kualitas bukti keamanan. |

### 4.2 Penilaian Kesiapan Proyek (*Project Execution Risk*)

Jika dinilai berdasarkan **kesiapan eksekusi cepat (*Time-to-Demo*) pada 16–18 Des 2026**:

- **Arsitektur v1 — Nilai Kesiapan: 8.0 / 10 (Risiko Rendah–Sedang):** Struktur `docker-compose.yml` sudah ada di `main`, subnet cocok dengan `kontrak.md` dan `security-policy.md`, sehingga tim M2–M6 dapat langsung menyelesaikan modul dan pengujian 60 menit *baseline* tanpa menunggu perombakan jaringan. Namun, tim harus menambal bukti L2 (`orig_l2_addr` pada `-i any`) jika memang hilang di Zeek, dan menjelaskan keterbatasan ketiadaan firewall secara jujur di laporan.
- **Arsitektur v2 — Nilai Kesiapan: 4.5 / 10 (Risiko Tinggi bila terlambat dieksekusi, Hadiah Sangat Tinggi bila tuntas):** Masih berupa dokumen rancangan yang menuntut perombakan 8+ komponen (`docker-compose.yml`, `infra/up.sh`, `infra/verify.sh`, `infra/firewall.nft`, `policy/zones.yaml`, `sensor/local.zeek`, `tests/cards/*`, dan `docs/*`). Bila `infra/up.sh` dan `infra/verify.sh` belum stabil pada malam sebelum *baseline* 60 menit, risiko gagal pada rubrik *Program Execution* (bobot 30%) meningkat drastis.

---

## 5. Kesimpulan dan Rekomendasi

1. **Pemenang Mutlak Desain Teknis: Arsitektur v2 (`arsitektur-v2.md`).**
   Dengan skor kualitas arsitektur **8.88 / 10** dibanding **5.18 / 10** pada v1, v2 adalah desain yang benar secara prinsip *Network Security Monitoring* (NSM). v2 menuntaskan masalah fatal v1—yaitu kehilangan MAC karena SLL `-i any`, pencemaran data pasca-NAT, tidak adanya firewall, dan bercampurnya *data plane* dengan *management plane*.
2. **Syarat Mutlak Jika Memilih Mengimplementasikan v2 Sekarang:**
   - Selesaikan dan uji `infra/up.sh` + `infra/verify.sh` hingga 6 kriteria *acceptance* di §11 lulus 100% sebelum membekukan perubahan untuk tim lain.
   - Perbaiki filter interface `tc` di `infra/up.sh` agar **mengecualikan interface `mgmt`** saat melakukan mirroring di `rtr` (hanya interface zona data + `transit`).
   - Segera sinkronkan subnet pada [`kontrak.md`](file:///home/zaro/04_KJK/netsumon/docs/kontrak.md), [`security-policy.md`](file:///home/zaro/04_KJK/netsumon/docs/security-policy.md), dan seluruh skrip `tests/cards/*`.
   - Jaga **Suricata dalam keadaan nonaktif** selama demo utama pada VM `B2s` agar CPU dan RAM tetap aman bagi Zeek, engine, dashboard, dan simulasi 4 kartu.
3. **Strategi Mitigasi (*Fallback Plan*) yang Disarankan:**
   - Pertahankan **v1** (`docker-compose.yml` saat ini) sebagai *baseline fallback branch/tag* yang siap dijalankan jika dalam batas waktu kritis (misalnya H-1 siang) infrastruktur `tc`/`veth`/`nft` pada v2 belum stabil.
   - Jika terpaksa memakai v1 untuk demo, **wajib uji segera** apakah `zeek -i any` di lingkungan VM saat ini menghasilkan `orig_l2_addr` untuk kartu `new_device`; bila kosong, gunakan opsi minimum dari v2 (yaitu `veth` + `tc mirred` ke `mon0p`) bahkan di atas topologi 4 zona v1 sebagai jembatan kompromi yang aman.
