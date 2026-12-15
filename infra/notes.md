# Mekanisme Sensor & Blind Spot — Network Flow Watch (M1)

## Mekanisme Sensor di Docker

- Topologi jaringan terdiri dari empat custom bridge network Docker (`internet`, `dmz`, `data`, `office`) yang dihubungkan oleh container `router` dengan `net.ipv4.ip_forward=1` dan aturan `MASQUERADE` (`iptables`).
- Container `zeek` melekat ke keempat jaringan zona (`internet`, `dmz`, `data`, `office`) dan menangkap paket yang melintas pada interface jaringan yang dipantau serta menulis output log ke volume `./sensor/logs`.
- Sinkronisasi waktu host VM dijaga oleh `chrony` (`Stratum 1`, selisih sub-mikrodetik) agar stempel waktu log konsisten lintas layanan dan mendukung analisis *beaconing* oleh engine.

## Blind Spot Trafik Intra-Zona

- Komunikasi antara dua container yang berada di **bridge network yang sama** (misalnya dua container di dalam zona `office`) diteruskan langsung oleh bridge jaringan Docker di level L2/L3 tanpa melewati container `router`.
- Akibatnya, sensor atau pengamatan yang hanya mengandalkan jalur/antarmuka `router` **tidak melihat trafik intra-zona** tersebut.
- Implikasi untuk pengujian & simulasi (seperti skenario *New device*): pengujian harus melibatkan komunikasi **lintas zona** agar paket melintasi batas jaringan dan teramati oleh sensor.

## Hasil Pengujian Aktual di VM (`vm-netsumon-1`)

- **Status Container (`docker compose ps`):** seluruh layanan (`db`, `ntopng`, `router`, `staff`, `web`, `zeek`) berstatus `Up`.
- **Interface & Tabel Rute `router` (`ip -4 addr show` & `ip route`):**
  - `eth0`: `10.10.1.2/24` (`netsumon_internet`)
  - `eth1`: `10.10.4.2/24` (`netsumon_office`)
  - `eth2`: `10.10.3.2/24` (`netsumon_data`)
  - `eth3`: `10.10.2.2/24` (`netsumon_dmz`)
  - Subnet terhubung langsung ke tiap interface masing-masing dengan `net.ipv4.ip_forward=1` dan NAT `MASQUERADE` aktif di `router`.
- **Uji Konektivitas Lintas Zona & Internet dari `staff` (`10.10.4.10`):**
  - `staff` → `web` (`10.10.2.10`, zona `dmz`): `0% packet loss` (3/3 diterima, RTT ~0.07–0.18 ms)
  - `staff` → `db` (`10.10.3.10`, zona `data`): `0% packet loss` (3/3 diterima, RTT ~0.08–0.29 ms)
  - `staff` → `8.8.8.8` (via NAT `router`): `0% packet loss` (3/3 diterima, RTT ~14.4–14.5 ms)
- **Sinkronisasi Waktu (`chronyc tracking`):** `Stratum 1`, `Leap status : Normal`, selisih waktu sistem ~`0.000000369` detik (sinkron).
