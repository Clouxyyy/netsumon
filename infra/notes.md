# Mekanisme Sensor, Firewall & Blind Spot — Network Flow Watch v2 (M1)

## Arsitektur Capture Out-of-Band (v2)

- Topologi v2 membagi jaringan menjadi **6 segmen**: `internet` (`203.0.113.0/24`), `transit` (`10.255.0.0/29`), `office` (`192.168.10.0/24`), `dmz` (`172.16.10.0/24`), `data` (`172.16.20.0/24`), dan `mgmt` (`10.255.255.0/24`). Gateway Docker digeser ke `.254` (`.6` untuk `/29`) agar `.1` dipakai oleh router/edge.
- Peran **NAT** (`edge`) dipisahkan dari **routing + firewall** (`rtr`) dan **capture** (`sensor`).
- `sensor` berjalan di *network namespace* (`netns`) sendiri dan hanya terhubung ke segmen `mgmt` (`10.255.255.10`), tanpa memiliki IP di zona data.
- Pengambilan paket memakai mekanisme SPAN Linux (`tc qdisc clsact` + `tc filter ingress matchall action mirred egress mirror dev mon0`) pada seluruh interface data/transit di `rtr` (**kecuali interface `mgmt`**) menuju interface `mon0p` di `sensor` melalui pasangan `veth`.
- Keuntungan dibanding v1:
  1. **Tepat 1 salinan paket** di *ingress* `rtr`, **sebelum NAT** (`edge`) dan **sebelum firewall** (`nft`).
  2. Zeek membaca satu interface Ethernet (`mon0p`), bukan `-i any` (SLL), sehingga header L2 dan `orig_l2_addr` tetap utuh.
  3. Percobaan serangan yang ditolak `nft` (`FW-DROP`) tetap terekam di `conn.log` Zeek.
- `ntopng` berbagi `netns` dengan `sensor` (`network_mode: service:sensor`) sehingga ikut membaca `mon0p` tanpa mirror ganda.

## Penegakan Firewall (`nftables`) & Isolasi `mgmt`

- `rtr` memuat [`infra/firewall.nft`](firewall.nft) (`table inet fw`) dengan kebijakan `policy drop` (*default-deny*) berbasis subnet (`ip saddr`/`ip daddr`) yang selaras dengan [`policy/zones.yaml`](../policy/zones.yaml).
- Trafik yang ditolak dicatat dengan prefix `FW-DROP ` (chain `forward`) dan `FW-IN-DROP ` (chain `input`). `infra/up.sh` mengaktifkan `net.netfilter.nf_log_all_netns=1` pada host agar log netfilter dari container `rtr` muncul di `dmesg` VM.
- Seluruh zona data (`office`, `dmz`, `data`, `internet`) **dilarang** mengakses segmen `mgmt`; hanya `mgmt → semua` yang diizinkan untuk operasional.

## Blind Spot Trafik Intra-Zona & Ketergantungan PID

- Komunikasi antar-container di dalam bridge yang **sama** (misalnya dua host di `office`) tidak melewati `rtr`, sehingga tetap tidak terlihat oleh mirror `tc` di `rtr`. Skenario uji seperti *New device* harus memicu trafik **lintas zona**.
- Karena pasangan `veth` (`mon0 ↔ mon0p`) terikat pada PID container `rtr` dan `sensor`, setiap kali container direcreate atau di-restart, jalankan kembali `sudo bash infra/up.sh` lalu verifikasi dengan `sudo bash infra/verify.sh`.
