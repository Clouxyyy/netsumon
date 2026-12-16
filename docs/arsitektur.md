# Arsitektur — Network Flow Watch

> **Desain final ada di [`arsitektur-v2.md`](arsitektur-v2.md).** Dokumen ini adalah v1:
> sensor menumpang netns router (melihat trafik setelah NAT) dan belum menegakkan
> firewall. v2 memindahkan NAT ke `edge`, memakai `tc mirred` ke satu NIC monitor,
> dan menegakkan `nft` di `rtr`.

Dokumen ini menjelaskan **bentuk sistem** (topologi, komponen, alur data) dan **alur
demo**. Diagram memakai Mermaid, jadi tampil otomatis di GitHub.

> **Ini arsitektur TUJUAN (target), bukan snapshot VM saat ini.**
> Yang digambar adalah bentuk akhir yang ingin dicapai. Kondisi VM sekarang masih
> berbeda di beberapa titik (lihat tabel delta di bawah). Jangan pakai dokumen ini
> sebagai bukti "sudah jalan".

## 0. Status: target, dan sejauh mana sudah diimplementasikan

Per 16 Des 2026 perbaikan **sudah masuk `main`** (PR #71/#72 di `docker-compose.yml`):

| Perbaikan | Status di `main` |
| :--- | :--- |
| Zeek `network_mode: "service:router"` (netns router) | sudah |
| Default route router `via 10.10.1.1 dev eth0` | sudah |
| `dns: ["8.8.8.8"]` untuk `staff` | sudah |
| Service `sink` `10.10.1.10` (:80/:443/:5201) | sudah |

Tapi **VM belum di-redeploy/verifikasi** setelah merge: saat dicek, container
`router`, `zeek`, `web`, `db`, dan `sink` tidak berjalan (tinggal `staff` + `ntopng`).
Jadi sampai `docker compose up -d` + verifikasi di VM selesai, diagram di bawah tetap
**target**, bukan bukti kondisi live.

Audit sebelumnya (sebelum fix) menemukan: zeek menempel di 4 bridge sehingga buta,
default route lewat `10.10.3.1`, dan DNS lewat `127.0.0.11`. Itulah yang diperbaiki
oleh PR #71/#72 — bukan berarti sudah terbukti jalan.



---

## 1. Topologi lab (Azure VM + Docker)

Satu VM Azure, empat network Docker (satu per zona). Semua trafik antar-zona **wajib**
lewat container `router`; sensor `zeek` berbagi network namespace dengan router supaya
bisa melihat trafik yang di-forward.

```mermaid
flowchart LR
    subgraph VM["Azure VM (Ubuntu, Docker)"]
        subgraph INET["internet 10.10.1.0/24"]
            SINK["sink<br/>10.10.1.10<br/>:80 :443 :5201"]
        end

        subgraph ROUTERBOX["router (alpine, privileged)"]
            RT["router<br/>10.10.1.2 / 10.10.2.2<br/>10.10.3.2 / 10.10.4.2<br/>ip_forward + MASQUERADE"]
            ZK["zeek (netns = router)<br/>-i any + mac-logging<br/>conn.log / dns.log"]
            RT -. "share netns" .- ZK
        end

        subgraph DMZ["dmz 10.10.2.0/24"]
            WEB["web (nginx)<br/>10.10.2.10 :80"]
        end

        subgraph DATA["data 10.10.3.0/24"]
            DB["db (postgres)<br/>10.10.3.10 :5432"]
        end

        subgraph OFFICE["office 10.10.4.0/24"]
            STAFF["staff (alpine)<br/>10.10.4.10<br/>curl/iperf3/dig"]
            NTOP["ntopng<br/>10.10.4.11 :3000"]
        end
    end

    STAFF -->|"HTTP 80"| RT
    RT --> WEB
    STAFF -->|"ping / DNS"| RT
    WEB -->|"PostgreSQL 5432"| RT
    RT --> DB
    STAFF -->|"kartu: upload/beacon"| RT
    RT -->|"NAT"| SINK
    ZK -->|"tulis"| LOGS[("sensor/logs<br/>conn.*.log<br/>dns.*.log")]
```

Catatan:
- `zeek` **tidak** punya IP sendiri. Ia berada di netns `router`, jadi `-i any`
  menangkap `eth0..eth3` (internet, office, data, dmz).
- Trafik keluar terlihat **dua kali** di Zeek: pre-NAT (src asli, mis. `10.10.4.10`)
  dan post-NAT (src `10.10.x.2`). Engine menyaring salinan NAT lewat
  `NETSUMON_IGNORE_SRC_IPS`.
- Trafik **intra-zona** (sesama container di satu bridge) **tidak terlihat** karena
  Docker bridge hanya meneruskan unicast ke port tujuan. Ini blind spot yang
  didokumentasikan, bukan bug.

---

## 2. Peta IP dan port

| Zona | Subnet | Gateway bridge | Router | Zeek | Host lain |
| :--- | :--- | :--- | :--- | :--- | :--- |
| internet | `10.10.1.0/24` | `10.10.1.1` | `10.10.1.2` | netns router | `sink` `.10` (:80/:443/:5201) |
| dmz | `10.10.2.0/24` | `10.10.2.1` | `10.10.2.2` | netns router | `web` `.10` (:80) |
| data | `10.10.3.0/24` | `10.10.3.1` | `10.10.3.2` | netns router | `db` `.10` (:5432) |
| office | `10.10.4.0/24` | `10.10.4.1` | `10.10.4.2` | netns router | `staff` `.10`, `ntopng` `.11` (:3000) |

Default route tiap host: `via 10.10.x.2` (router zona). Default route router:
`via 10.10.1.1 dev eth0`.

---

## 3. Alur data (pipeline)

```mermaid
flowchart LR
    A["Trafik lab<br/>(staff, web, db, sink)"] --> B["router<br/>forward + NAT"]
    B --> C["zeek<br/>conn.log + dns.log (JSON)"]
    C --> D["engine (M3)<br/>ingest -> sqlite"]
    D --> E["baseline --freeze<br/>p95 + daftar MAC"]
    E --> F["detect<br/>4 detektor + dedup"]
    F --> G["alerts.jsonl"]
    G --> H["dashboard (M4)<br/>tabel + triage"]
    G --> I["threat-intel (M5)<br/>enrich -> threat_intel"]
    H --> J["laporan + bukti (M6)"]
    I --> H
```

Penjelasan tiap tahap:

| Tahap | Modul | Input | Output |
| :--- | :--- | :--- | :--- |
| Sensor | M2 | paket di netns router | `conn.log`, `dns.log` (JSON per baris) |
| Ingest | M3 | log Zeek | tabel `flows`, `dns` (sqlite) |
| Baseline | M3 | trafik normal >= 60 menit | `p95`, daftar MAC, `freeze_ts` |
| Detect | M3 | trafik setelah freeze | `alerts.jsonl` (4 aturan) |
| Triage/Dashboard | M4 | `alerts.jsonl` | tabel alert + verdict |
| Threat Intel | M5 | IP/domain alert | field `threat_intel` |
| Laporan | M6 | semua bukti | PDF + screenshot |

---

## 4. Empat detektor (isi engine)

| Kartu | Rule | Sumber | Ambang ringkas | ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| Night upload | `night_upload` | conn | `orig_bytes >= max(20 MB, 3 x p95)` di luar 06:00–22:00 WIB | T1041 |
| DNS smuggling | `dns_smuggling` | dns | label > 50 char / entropy > 3.5 / > 50 query per 300 s | T1048.003 |
| Beaconing | `beaconing` | conn | >= 20 koneksi, CV `pstdev(gap)/mean < 0.2` | T1071 |
| New device | `new_device` | conn | MAC belum ada di baseline setelah freeze | T1200 |

Dedup: satu alert per `(rule, src, dst)` per bucket 15 menit.

---

## 5. Alur demo (end-to-end)

```mermaid
sequenceDiagram
    participant T as Tim
    participant L as Trafik lab
    participant Z as Zeek
    participant E as Engine
    participant D as Dashboard

    T->>L: jalankan trafik normal 60 menit
    L->>Z: paket lewat router
    Z->>E: conn.log + dns.log
    T->>E: ingest
    T->>E: baseline --freeze
    Note over E: simpan p95 + daftar MAC + freeze_ts
    T->>L: jalankan 4 kartu (night, dns, beacon, new device)
    L->>Z: trafik kartu
    Z->>E: log baru
    T->>E: detect --out alerts.jsonl
    E-->>T: 4 alert (1 per kartu)
    T->>D: tampilkan + triage
    D-->>T: bukti untuk laporan
```

Urutan ini penting: **freeze dulu, kartu belakangan**. Kalau kartu dijalankan sebelum
freeze, alert tidak muncul karena `detect` hanya memeriksa data setelah `freeze_ts`.

---

## 6. Batasan yang jujur (untuk laporan)

1. **Intra-zona tidak terlihat** — Docker bridge bukan hub; trafik sesama container di
   zona yang sama tidak melewati router. Mitigasi: dokumentasikan sebagai batasan, atau
   mirror dengan `nftables dup` (opsional).
2. **Duplikat NAT** — trafik keluar tercatat dua kali; engine menyaring src IP router.
3. **DNS via Docker DNS (`127.0.0.11`) tidak terlihat** — host harus diarahkan ke
   resolver yang lewat router.
4. **Satu VM** — bukan replika jaringan produksi; cukup untuk membuktikan konsep flow
   monitoring + deteksi.

---

## 7. Ringkas satu paragraf

Empat zona Docker dihubungkan satu container router yang melakukan IP forwarding dan
NAT. Zeek berbagi network namespace dengan router sehingga melihat semua trafik
antar-zona, lalu menulis `conn.log`/`dns.log` JSON. Engine meng-ingest ke SQLite,
membangun baseline dari trafik normal, membekukannya, lalu menjalankan empat detektor
(night upload, DNS smuggling, beaconing, perangkat baru) dan menulis `alerts.jsonl`.
Dashboard menampilkan alert dan triage, threat-intel memperkaya IP/domain, dan semuanya
menjadi bukti di laporan.
