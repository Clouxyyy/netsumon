# infra/ — Azure Infra & Network (M1)

Tujuan: satu VM Azure menjalankan 4 zona Docker + router, sehingga sensor bisa melihat
trafik antar-zona.

> **Aturan emas:** semua anggota ngoding **lokal** dulu. VM Azure baru dinyalakan saat
> integrasi (Rabu) dan demo (Jumat). Selalu **Stop (Deallocate)** setelah selesai.

---

## 1. Spesifikasi VM (yang dipakai proyek ini)

| Item | Nilai | Alasan |
| :--- | :--- | :--- |
| **Akun** | Azure for Students (1 akun milik salah satu anggota) | Kredit USD 100, 12 bulan |
| **Region** | Indonesia Central | Terdekat, harga sudah dicek |
| **Image** | Ubuntu Server 22.04/24.04 **plain** (bukan Marketplace) | Hindari biaya image berbayar |
| **Size awal** | **`B2s`** — 2 vCPU, 4 GB RAM | Cukup untuk Zeek + engine + Loki/Grafana |
| **Size cadangan** | `B2ms` — 2 vCPU, 8 GB RAM | Hanya jika Loki/Grafana + Zeek terasa sempit di `B2s` |
| **Disk OS** | 64 GB Standard SSD (default) | Muat log Zeek + rotasi |
| **IP** | Public IP **Static (Standard)** | Agar IP tidak berubah antar restart |
| **Auth** | SSH key (bukan password) | Aman + tidak ada brute force |
| **NTP** | `chrony` aktif | Wajib untuk deteksi beaconing |

### Estimasi biaya (kredit USD 100)

| Size | $/jam | 24 jam nonstop | 12 jam/hari × 6 hari |
| :--- | :---: | :---: | :---: |
| **`B2s`** | ~0.048 | ~$7/hari | **~$4–5** |
| **`B2ms`** | ~0.095 | ~$13/hari | **~$8–9** |

Ditambah disk + IP (~$0.29/hari). Total proyek realistis: **$5–16** dari $100.

> Harga dapat berubah; verifikasi di https://prices.azure.com (Linux, pay-as-you-go,
> Indonesia Central) sebelum presentasi.

---

## 2. Aturan wajib (kalau dilanggar, kredit bocor)

1. **Stop lewat Azure Portal → "Stop (Deallocate)"**, bukan `sudo shutdown` di Ubuntu.
   `shutdown` mematikan OS tapi VM **tetap ditagih**.
2. **Jangan** beli image berbayar di Marketplace — pakai Ubuntu plain.
3. **Jangan** biarkan VM menyala 24 jam berhari-hari. Nyalakan saat kerja, deallocate sesudahnya.
4. **Kredit habis = semua VM di subscription dimatikan otomatis.** Pantau saldo.
5. Jangan buka port yang tidak perlu; hanya SSH (dan port dashboard saat demo).
6. Jangan commit kunci SSH atau kredensial VM ke repo.

---

## 3. Prosedur operasional

### Buat VM
```bash
# via Azure Portal (disarankan untuk pemula):
#   Create a resource → Virtual machine
#   Image: Ubuntu Server 22.04 LTS - x64 Gen2
#   Size: Standard_B2s
#   Authentication: SSH public key
#   Public inbound ports: SSH (22)
#   OS disk: 64 GB Standard SSD
```

### Resize `B2s` → `B2ms` (kalau RAM kurang)
```
Portal → VM → Stop (Deallocate) → Size → Standard_B2ms → Start
```
Disk dan konfigurasi **tetap**; tidak perlu install ulang.

### Deallocate (WAJIB setiap selesai)
```
Portal → VM → Stop (Deallocate) → tunggu status "Stopped (deallocated)"
```

### Cek dari dalam VM
```bash
sudo bash infra/up.sh       # bangun container v2 + pasang veth mon0/mon0p + tc mirred + nftables
sudo bash infra/verify.sh   # verifikasi 7 tahap (mgmt isolation, non-SLL MAC, pre-NAT, FW-DROP)
chronyc tracking            # NTP sinkron
df -h                       # sisa disk
docker compose ps           # service jalan
docker exec rtr ip route    # cek tabel routing antar-zona
docker exec staff ping -c 2 172.16.10.10   # tes lintas zona: office -> dmz (web)
docker exec rtr nft list ruleset
sudo dmesg | grep FW-DROP
```

### Daftar Bukti & Screenshot Infra (Bantuan M6 untuk M1)
Simpan screenshot berikut di `docs/report/screenshots/` untuk lampiran Bab 2 laporan PDF:
- [ ] `infra-01-azure-vm.png` — Azure Portal: ringkasan VM `B2s`, region Indonesia Central, Static Public IP.
- [ ] `infra-02-deallocated.png` — Azure Portal: status VM terkonfirmasi **`Stopped (deallocated)`** (bukti kepatuhan billing).
- [ ] `infra-03-verify-sh.png` — Terminal VM: output `sudo bash infra/verify.sh` lulus semua tahap + `docker compose ps`.
- [ ] `infra-04-chrony-route.png` — Terminal VM: output `chronyc tracking` (NTP sinkron) & tes ping lintas zona (`staff → web`).

---

## 4. Checklist M1 (Arsitektur v2)

- [x] VM `B2s` (plain Ubuntu) dibuat; IP publik + cara Stop/Deallocate dicatat.
- [x] SSH key dipakai (bukan password).
- [x] NTP aktif (`chronyc tracking`).
- [ ] `sudo bash infra/up.sh` berhasil di VM (6 segmen: `internet`, `transit`, `office`, `dmz`, `data`, `mgmt`).
- [ ] `sudo bash infra/verify.sh` lulus semua (capture `mon0p` non-SLL, `orig_l2_addr` terisi, `id.orig_h` pre-NAT, `FW-DROP` di `dmesg` + `conn.log`, segmen `mgmt` terisolasi).
- [ ] Deallocate diuji sekali dan status terkonfirmasi "Stopped (deallocated)".

## 5. File di folder ini

- `../docker-compose.yml` — definisi 6 network (`internet`, `transit`, `office`, `dmz`, `data`, `mgmt`) + `edge`, `rtr`, `sensor`, `ntopng`, dan host lab.
- `Dockerfile.router` — image Alpine dengan `nftables`, `iproute2` (`tc`), `tcpdump`, dan `iputils` untuk `edge` dan `rtr`.
- `Dockerfile.sensor` — image `zeek/zeek` dengan `tcpdump` dan package FoxIO `ja4`.
- `Dockerfile.host` — image Alpine dengan tool lab (`curl`, `iperf3`, `dnsmasq`, `socat`, `nmap`, `netcat-openbsd`, `bind-tools`, `python3`) agar container siap tanpa `apk add` saat runtime.
- `firewall.nft` — aturan `nftables` *default-deny* (`table inet fw`) untuk `rtr`.
- `edge.nft` — aturan SNAT + DNAT demo (`table ip nat`) untuk `edge`.
- `up.sh` — skrip orkestrasi tunggal (compose → `veth` `mon0/mon0p` → `tc mirred` → `nft`).
- `verify.sh` — skrip verifikasi otomatis (isolasi `mgmt`, non-SLL, pre-NAT, `FW-DROP`).
- `notes.md` — catatan mekanisme sensor *out-of-band*, firewall, dan blind spot intra-zona.

## 6. Catatan penting

- Sensor di router **tidak** melihat trafik intra-zona (2 container di bridge yang sama).
  Pastikan kartu *New device* berkomunikasi **lintas zona**.
- Port mirroring ala switch fisik **tidak ada** di Docker; lihat `docs/panduan_lengkap_...md` §2A.
