# Arsitektur v2 — desain final (menggantikan v1)

Dokumen ini adalah **desain target final**. Menggantikan `docs/arsitektur.md` (v1) dan
menutup dua kekurangan v1: sensor menumpang netns router sehingga melihat trafik
**setelah** NAT, dan tidak ada firewall yang benar-benar ditegakkan.

Tujuan desain: **visibilitas setara TAP produksi, satu choke point, satu salinan paket,
IP asli, sebelum firewall** — tanpa inline IPS dan tanpa pcap.

---

## 0. Keputusan

| Keputusan | Nilai |
| :--- | :--- |
| Sensor | container **netns sendiri**, tidak punya IP di zona data |
| Capture | `tc mirred` (SPAN) dari semua interface data `rtr` → **satu** veth `mon0` → `mon0p` |
| Interface Zeek | **satu**: `mon0p` (bukan `-i any`, bukan 4 worker) |
| NAT | di `edge`, **bukan** di `rtr` |
| Firewall | `nft` di `rtr`, default-deny, log drop |
| Intra-zona | di luar cakupan (dijelaskan di §5.4) |
| pcap | tidak disimpan (sesuai issue #12) |
| SIEM | pipeline file JSON + dashboard; tanpa Loki |

---

## 1. Prinsip

1. **Out-of-band.** Sensor menerima salinan; tidak ada paket yang lewat sensor.
2. **Pre-NAT dan pre-firewall.** Salinan diambil di `rtr` ingress, sebelum `nft`.
3. **Satu salinan.** Mirror hanya di ingress, jadi tidak ada duplikasi pre/post NAT.
4. **Satu NIC monitor.** Semua mirror masuk ke satu veth; MAC utuh, tidak ada SLL.
5. **Pemisahan peran.** `edge` (NAT) ≠ `rtr` (routing + firewall) ≠ `sensor` (capture).
6. **Data plane ≠ management plane.** Sensor, dashboard, engine hanya di `mgmt`.
7. **Reproducible.** Satu `infra/up.sh` membangun ulang semua, satu `infra/verify.sh` membuktikan.

---

## 2. Topologi

```mermaid
flowchart LR
  subgraph INET["internet 203.0.113.0/24"]
    ATK["attacker .66"]
    INET_H["inet .80<br/>good.test"]
    EXT["ext .81<br/>evil.test"]
  end

  EDGE["edge<br/>203.0.113.1 / 10.255.0.2<br/>SNAT + DNAT demo"]
  RTR["rtr<br/>10.255.0.1 · 192.168.10.1<br/>172.16.10.1 · 172.16.20.1<br/>nft default-deny"]
  SEN["sensor (netns sendiri)<br/>mon0p -> Zeek (+Suricata)<br/>tanpa IP di zona data"]

  subgraph OFF["office 192.168.10.0/24"]
    STF["staff .10"]
  end
  subgraph DMZ["dmz 172.16.10.0/24"]
    WEB["web .10"]
    DNS["dns .53"]
  end
  subgraph DATA["data 172.16.20.0/24"]
    DB["db .10"]
  end
  subgraph MGMT["mgmt 10.255.255.0/24"]
    DASH["dashboard .20"]
    NTOP["ntopng .21"]
    ENG["engine .30"]
  end

  INET --- EDGE --- RTR
  RTR --- OFF
  RTR --- DMZ
  RTR --- DATA
  RTR -. "tc mirred (ingress semua eth data)" .-> SEN
  SEN --- MGMT
```

```text
        internet 203.0.113.0/24
   attacker .66   inet .80   ext .81
        |             |          |
        +------+------+----------+
               |
            edge 203.0.113.1 (SNAT/DNAT)
               | transit 10.255.0.0/29
            rtr 10.255.0.1  (nft default-deny)
            /        |         \
     office .1   dmz .1      data .1
      staff       web,dns       db
               |
            [mon0] ==mirror== [mon0p] sensor -> Zeek
```

---

## 3. Pengalamatan

Docker gateway di `.254` supaya `.1` bebas untuk router (konsisten dengan dunia nyata).
Alamat `.0/.255` tidak dipakai.

| Segmen | CIDR | Docker gw | Perangkat |
| :--- | :--- | :--- | :--- |
| internet | `203.0.113.0/24` | `.254` | edge `.1`, attacker `.66`, inet `.80`, ext `.81` |
| transit | `10.255.0.0/29` | `.6` | rtr `.1`, edge `.2` |
| office | `192.168.10.0/24` | `.254` | rtr `.1`, staff `.10` |
| dmz | `172.16.10.0/24` | `.254` | rtr `.1`, web `.10`, dns `.53` |
| data | `172.16.20.0/24` | `.254` | rtr `.1`, db `.10` |
| mgmt | `10.255.255.0/24` | `.254` | rtr `.2`, sensor `.10`, dashboard `.20`, ntopng `.21`, engine `.30` |

Default gateway host: rtr `.1` pada zonanya; edge `.1` pada internet.
DNS host: `172.16.10.53`.

---

## 4. Peran komponen

| Komponen | Peran | Catatan |
| :--- | :--- | :--- |
| `edge` | SNAT keluar, DNAT demo masuk | `ip_forward=1`, tanpa firewall stateful |
| `rtr` | routing antar-zona + `nft` default-deny + log drop | satu-satunya jalur data |
| `sensor` | capture `mon0p`, Zeek (+Suricata opsional) | hanya di `mgmt` |
| `ntopng` | konsumen kedua `mon0p` | `network_mode: service:sensor` |
| `engine` | baseline + 4 detektor + dedup | baca log Zeek read-only |
| `dashboard` | kartu alert + triage | hanya di `mgmt` |
| `attacker` | sumber serangan | internet `.66` |
| `inet` | layanan sah (`good.test`) | pembanding trafik normal |
| `ext` | endpoint "jahat" (`evil.test`) | tujuan beacon/exfil |
| `web`,`dns`,`db`,`staff` | target/klien | sesuai zona |

---

## 5. Capture fabric

### 5.1 Mengapa bukan cara v1

| Cara | Masalah |
| :--- | :--- |
| zeek di netns `rtr` + `-i any` | header SLL → `orig_l2_addr` hilang; lihat post-NAT; campur semua interface |
| zeek di netns `rtr` + `-i eth0..eth3` | Zeek standalone tidak mendukung banyak `-i`; harus 4 worker (berat di B2s) |
| NST sharing + NAT di `rtr` | salinan pre+post NAT → dua flow untuk satu koneksi |

### 5.2 Yang dipakai

Satu veth pair lintas netns, lalu `tc` mirror di setiap interface data `rtr`:

```sh
# di host VM, setelah `docker compose up -d`
RTR=$(docker inspect -f '{{.State.Pid}}' rtr)
SEN=$(docker inspect -f '{{.State.Pid}}' sensor)

ip link add mon0 type veth peer name mon0p
ip link set mon0 netns "$RTR"
ip link set mon0p netns "$SEN"
nsenter -t "$RTR" -n ip link set mon0 up
nsenter -t "$SEN" -n ip link set mon0p up

for i in $(nsenter -t "$RTR" -n ls /sys/class/net | grep -E '^eth'); do
  nsenter -t "$RTR" -n tc qdisc add dev "$i" clsact
  nsenter -t "$RTR" -n tc filter add dev "$i" ingress \
      matchall action mirred egress mirror dev mon0
done
```

Sifat hasilnya:

| Properti | Nilai |
| :--- | :--- |
| Jumlah salinan | 1 per paket |
| Waktu capture | ingress `rtr`, sebelum `nft` |
| IP | asli (NAT ada di `edge`) |
| L2 | Ethernet utuh, MAC asli |
| Interface Zeek | satu (`mon0p`) |
| Duplikasi NAT | tidak ada |

Zeek dijalankan `zeek -C -i mon0p /sensor/local.zeek` (`-C` tetap dipakai karena checksum
veth sering tidak valid).

### 5.3 Kenapa `tc`, bukan `nft dup`

`tc mirred` adalah padanan SPAN di Linux dan berada di layer device (sebelum netfilter),
sehingga tidak bergantung pada tabel `nft` dan tidak menyentuh conntrack. `nft dup` bisa
dipakai sebagai fallback, tetapi mencampur mirror dengan firewall membuat dua hal sulit
di-debug terpisah.

### 5.4 Batasan: intra-zona

Mirror di `rtr` tidak melihat trafik `staff ↔ staff`, `web ↔ dns`, dan sejenisnya.
Keempat kartu tidak membutuhkannya (semua melewati `rtr`). Kalau kelak perlu east-west,
tambahkan mirror per bridge **dan** dedupe — jangan dicampur dengan mirror `rtr`, karena
akan menduplikasi trafik antar-zona.

---

## 6. Firewall

Sumber kebenaran: `policy/zones.yaml`. Implementasi: `infra/firewall.nft`, dicocokkan
berdasarkan **subnet** (`ip saddr`/`ip daddr`), bukan nama interface — nama `eth*` di
container tidak stabil.

| Dari → ke | Diizinkan |
| :--- | :--- |
| office → dmz | tcp 53, 80, 443; udp 53 |
| office → data | tcp 5432 |
| office → internet | semua (demo serangan) |
| dmz → data | tcp 5432 |
| dmz → internet | udp 53 |
| internet → dmz | tcp 80, 443 (via DNAT `edge`) |
| internet → office/data | tolak + log |
| mgmt → semua | izin operasional |
| semua → mgmt | tolak + log |
| lain-lain | tolak + log |

Kerangka:

```nft
table inet fw {
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop

    ip saddr 192.168.10.0/24 ip daddr 172.16.10.0/24 tcp dport { 53, 80, 443 } accept
    ip saddr 192.168.10.0/24 ip daddr 172.16.10.0/24 udp dport 53 accept
    ip saddr 192.168.10.0/24 ip daddr 172.16.20.0/24 tcp dport 5432 accept
    ip saddr 192.168.10.0/24 ip daddr 203.0.113.0/24 accept
    ip saddr 172.16.10.0/24 ip daddr 172.16.20.0/24 tcp dport 5432 accept
    ip saddr 172.16.10.0/24 ip daddr 203.0.113.0/24 udp dport 53 accept
    ip saddr 203.0.113.0/24 ip daddr 172.16.10.0/24 tcp dport { 80, 443 } accept
    ip saddr 10.255.255.0/24 accept

    limit rate 20/second log prefix "FW-DROP " level info
    counter drop
  }

  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    iifname "lo" accept
    ip saddr 10.255.255.0/24 accept
    icmp type echo-request accept
    log prefix "FW-IN-DROP " drop
  }
}
```

`edge` (DNAT demo + SNAT):

```nft
table ip nat {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    ip daddr 203.0.113.1 tcp dport 80  dnat to 172.16.10.10:80
    ip daddr 203.0.113.1 tcp dport 443 dnat to 172.16.10.10:443
    ip daddr 203.0.113.1 udp dport 53  dnat to 172.16.10.53:53
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr != 203.0.113.0/24 masquerade
  }
}
```

Log drop dibaca dari kernel: `sudo dmesg | grep FW-DROP`.

---

## 7. Stack sensor

| Komponen | Status | Alasan |
| :--- | :--- | :--- |
| Zeek 9 LTS | wajib | conn/dns/http/ssl/notice, `mac-logging` |
| JA4 package (`zkg install zeek/foxio/ja4`) | dianjurkan | fingerprint modern (JA4/JA4S/JA4H; JA4X/JA4N) |
| Suricata | opsional | konsumen kedua `mon0p`, signature ET; matikan bila CPU > 70% |
| ntopng | opsional | UI trafik, `network_mode: service:sensor` |
| pcap | tidak | di luar scope; cukup conn/dns |
| Loki/Alloy | tidak | tidak menambah nilai rubrik, memakan RAM |

Suricata dan ntopng berbagi netns sensor dan membaca `mon0p` yang sama; tidak perlu
mirror tambahan.

---

## 8. Bukti jalur paket

1. **Normal** `staff → web`: staff → bridge office → `rtr` ingress (mirror) → `nft` allow
   → web. Zeek: `192.168.10.10 → 172.16.10.10:443`, MAC staff.
2. **Diblokir** `attacker → 203.0.113.1:22`: edge → `rtr` ingress (mirror) → `nft` drop +
   `FW-DROP`. Zeek tetap mencatat percobaan; firewall mencatat penolakan.
3. **Keluar** `staff → inet`: `rtr` ingress (mirror, src `192.168.10.10`) → edge SNAT
   `203.0.113.1` → inet. Hanya satu salinan; IP internal terlihat.

Ketiganya adalah bukti yang diminta rubrik: sensor melihat **sebelum** keputusan firewall,
dan melihat IP asli.

---

## 9. Demo 60 menit

| Menit | Aksi |
| :--- | :--- |
| 0–5 | `infra/up.sh`, `infra/verify.sh`, tunjukkan baseline kosong |
| 5–15 | trafik normal (`inet`, web, db, DNS sah) |
| 15 | `engine --freeze`; catat flows/pairs/macs |
| 15–45 | 4 kartu berurutan (dns smuggling, beaconing, night upload, new device) |
| 45–55 | triage + threat intel + dashboard |
| 55–60 | tunjukkan `FW-DROP` + alert dari trafik yang sama, lalu laporan |

---

## 10. Implementasi

1. **Compose**: ganti `router` menjadi `edge` + `rtr`; `zeek` → `sensor` (mgmt, `mon0p`);
   tambah `attacker`, `inet`, `ext`, `mgmt`; `ntopng` ikut sensor; `dashboard`/`engine` di mgmt.
2. **Image**: `rtr` butuh `nftables iproute2 tcpdump`; `sensor` pakai `zeek/zeek` + `zkg`.
3. **`infra/firewall.nft`** + `infra/up.sh` (compose up → veth → tc → nft → health).
4. **`infra/verify.sh`**: cek 5 hal di §11.
5. **Cards**: default target `172.16.10.10` / `203.0.113.81`; DNS `172.16.10.53`.
6. **Engine**: `IGNORE_SRC_IPS` tidak lagi perlu (boleh dibiarkan); tidak ada perubahan logika.
7. **Docs**: perbarui `docs/arsitektur.md` → tunjuk v2; `docs/security-policy.md` (IP baru).

---

## 11. Acceptance

| # | Perintah | Harapan |
| :-- | :--- | :--- |
| 1 | `nsenter -t $(docker inspect -f '{{.State.Pid}}' sensor) -n tcpdump -ni mon0p -c 5 -e` | ada MAC, bukan SLL |
| 2 | `docker exec sensor tail -1 /logs/current/conn.log \| jq '."orig_l2_addr"'` | tidak kosong |
| 3 | `cat /logs/current/conn.log \| jq -r '.id.orig_h' \| sort -u` | `192.168.10.10`, bukan `203.0.113.1` |
| 4 | scan `attacker → 203.0.113.1:22` | `FW-DROP` di `dmesg` **dan** baris conn Zeek |
| 5 | `tests/run_demo.sh` | baseline > 0, normal 0 alert, serangan 4 alert, validator OK |
| 6 | `docker exec rtr nft list ruleset` | kebijakan `drop` terpasang |

---

## 12. Rework dari `main` (v1)

| File | Perubahan |
| :--- | :--- |
| `docker-compose.yml` | edge+rtr, 6 network, IP baru, sensor/ntopng/dashboard/engine di mgmt |
| `infra/firewall.nft` | baru |
| `infra/up.sh`, `infra/verify.sh` | baru |
| `policy/zones.yaml` | subnet + matriks baru |
| `sensor/local.zeek` | `ZEEK_INTERFACE=mon0p`; tambah JA4 |
| `docs/security-policy.md` | IP, target kartu |
| `tests/cards/*` | default target/DNS |
| `engine/*` | tidak wajib berubah |
| `docs/arsitektur.md` | banner ke v2 |

---

## 13. Risiko

| Risiko | Mitigasi |
| :--- | :--- |
| PID container berubah → veth hilang saat restart | selalu lewat `infra/up.sh`; `verify.sh` gagal cepat |
| `tc` tidak ada di image `rtr` | tambahkan `iproute2` saat start/image sendiri |
| Docker mem-bypass router antar bridge | verifikasi `DOCKER-ISOLATION-STAGE-2`; jangan matikan iptables Docker |
| Checksum veth tidak valid | tetap `zeek -C`; mirror tidak mengubah isi paket |
| CPU penuh karena Suricata | default mati; nyalakan hanya saat demo bila perlu |
| JA4 butuh internet saat build | pasang di Dockerfile, bukan saat runtime |

---

## 14. Kenapa ini yang paling oke

| Aspek | v1 | B+ | Desain teman | **v2** |
| :--- | :--- | :--- | :--- | :--- |
| IP asli (pre-NAT) | tidak | ya | ya | **ya** |
| Satu salinan | tidak | ya | ya | **ya** |
| MAC utuh | tidak | ragu (`-i any`) | ya | **ya** |
| Interface Zeek | 1 (`any`) | 4/`any` | 1 | **1** |
| Pre-firewall | tidak relevan | ya | ya | **ya** |
| Firewall ditegakkan | tidak | ya | ya | **ya** |
| Isolasi sensor | tidak | tidak | ya | **ya** |
| Mgmt plane | tidak | tidak | sebagian | **ya** |
| Kompleksitas | rendah | sedang | tinggi | **sedang** |

v2 = topologi teman + tiga perbaikan: mirror `tc` standar, satu NIC monitor, dan
manajemen terpisah. Tidak ada kompromi pada visibilitas.

---

## 15. Pembagian tugas

| PIC | Pekerjaan |
| :--- | :--- |
| M1 `@zaro` | `edge`/`rtr`, `nft`, `tc`, `infra/up.sh` |
| M2 `@Naeriz` | `sensor`, Zeek on `mon0p`, JA4, `verify.sh` |
| M3 `@Clouxyyy` | engine, kontrak, review, docs |
| M4 `@fill` | engine container, dashboard/triage di mgmt |
| M5 `@Bila` | `inet`/`ext`/`attacker`, threat intel, kartu |
| M6 `@mallikha` | `run_demo.sh`, acceptance, laporan |

---

## 16. Referensi

- Security Onion — sensor placement & TAP; "collect inside the NAT boundary":
  <https://deployopen.com/open-source/security-onion/sensor-placement-network-taps>
  dan <https://docs.securityonion.net/en/3/main/securityonion-docs.pdf>
- AWS VPC Traffic Mirroring (mirror out-of-band, filter, truncation):
  <https://docs.aws.amazon.com/vpc/latest/mirroring/what-is-traffic-mirroring.html>
- Zeek 9 LTS: <https://zeek.org/get-zeek/>
- FoxIO JA4 untuk Zeek: <https://github.com/FoxIO-LLC/ja4/tree/main/zeek>
  dan <https://zeek.org/2026/01/how-to-use-ja4-network-fingerprints-in-zeek/>
- OCSF sebagai model normalisasi 2026:
  <https://docs.datadoghq.com/security/cloud_siem/ingest_and_enrich/open_cybersecurity_schema_framework.md>
