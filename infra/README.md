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
| **Size cadangan** | `B2ms` — 2 vCPU, 8 GB RAM | Hanya jika pakai **Wazuh** (M4 Opsi 2) |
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

### Resize `B2s` → `B2ms` (kalau RAM kurang untuk Wazuh)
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
chronyc tracking          # NTP sinkron
df -h                     # sisa disk
docker compose ps         # service jalan
ip -4 addr                # IP zona
```

---

## 4. Checklist M1

- [ ] VM `B2s` (plain Ubuntu) dibuat; IP publik + cara Stop/Deallocate dicatat.
- [ ] SSH key dipakai (bukan password).
- [ ] `docker compose up -d` berhasil di VM.
- [ ] Container `router` meneruskan trafik (`net.ipv4.ip_forward=1` + NAT).
- [ ] Tes: `staff` bisa ping `web` (lintas zona) — lampirkan output.
- [ ] NTP aktif (`chronyc tracking`).
- [ ] Deallocate diuji sekali dan status terkonfirmasi "Stopped (deallocated)".

## 5. File di folder ini

- `../docker-compose.yml` — definisi 4 network + service (kerangka, lengkapi).
- `notes.md` — catatan mekanisme sensor & blind spot (buat sendiri).

## 6. Catatan penting

- Sensor di router **tidak** melihat trafik intra-zona (2 container di bridge yang sama).
  Pastikan kartu *New device* berkomunikasi **lintas zona**.
- Port mirroring ala switch fisik **tidak ada** di Docker; lihat `docs/panduan_lengkap_...md` §2A.
