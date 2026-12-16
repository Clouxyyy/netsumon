# sensor/ — Network Sensor / Zeek (M2)

Menghasilkan log conn.log dan dns.log berformat JSON (satu objek JSON per baris) dari trafik jaringan lab agar dapat dikonsumsi oleh engine/.

## Checklist M2
- [x] local.zeek mengaktifkan LogAscii::use_json = T.
- [x] Zeek menulis conn.log & dns.log (JSON, satu objek per baris).
- [x] Validasi field yang dipakai engine (conn: ts, uid, id.orig_h, id.resp_h, id.resp_p, proto, service, orig_bytes, resp_bytes, orig_l2_addr; dns: ts, id.orig_h, query, qtype_name, rcode_name).
- [x] Dokumentasikan rotasi log + estimasi disk.
- [x] Simpan 5-10 baris contoh ke samples/ (JSON, bukan pcap).

## Cara Menjalankan
- Via Docker Compose di VM: cek status dengan `docker compose ps` dan pantau log dengan `docker compose logs -f zeek`.
- Uji offline dari file PCAP: `zeek -C -r capture.pcap sensor/local.zeek`.

## Field yang Divalidasi untuk engine/
- conn.log: ts, uid, id.orig_h, id.resp_h, id.resp_p, proto, service, orig_bytes, resp_bytes, orig_l2_addr (`orig_bytes`/`resp_bytes` untuk volume byte seperti night upload; `id.orig_h` & `orig_l2_addr` untuk identifikasi perangkat / new device).
- dns.log: ts, id.orig_h, query, qtype_name, rcode_name (`query`, `qtype_name`, `rcode_name` untuk analisis dns smuggling).
- Catatan orig_l2_addr: pada konfigurasi & lingkungan Zeek saat ini (`policy/protocols/conn/mac-logging` aktif), `orig_l2_addr` sudah terisi. Jika pada versi Zeek atau jalur interface/capture tertentu nilainya kosong/tidak tersedia, catat kondisinya karena engine memakainya untuk kartu New device.

## Rotasi Log & Estimasi Disk
- Rotasi log diatur di `sensor/local.zeek` dengan `redef Log::default_rotation_interval = 1hr;`.
- Ukuran awal di `sensor/logs/` sekitar ~304K dengan file rotasi per interval ratusan byte hingga belasan KB; estimasi disk jangka panjang bergantung pada laju trafik per jam dan kebijakan retensi. Pantau disk dengan `df -h` dan jangan commit file `.pcap` besar.

## Blind Spot Sensor
- Trafik intra-zona pada bridge yang sama yang tidak melewati router tidak akan terlihat jika sensor hanya memantau jalur antar-zona di router.

## Contoh Log (samples/)
- Contoh potongan JSON tersimpan di `sensor/samples/` (`conn.sample.json` dan `dns.sample.json`), bukan file `.pcap`.
