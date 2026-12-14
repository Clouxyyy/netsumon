# sensor/ — Network Sensor / Zeek (M2)

Tujuan: menghasilkan `conn.log` dan `dns.log` berformat JSON dari trafik lab.

## Checklist M2

- [ ] `local.zeek` mengaktifkan `LogAscii::use_json = T`.
- [ ] Zeek menulis `conn.log` & `dns.log` (JSON, satu objek per baris).
- [ ] Validasi field yang dipakai engine: `ts, uid, id.orig_h, id.resp_h, id.resp_p,
      proto, service, orig_bytes, resp_bytes, orig_l2_addr` (conn) dan
      `ts, id.orig_h, query, qtype_name, rcode_name` (dns).
- [ ] Dokumentasikan rotasi log + estimasi disk.
- [ ] Simpan 5–10 baris contoh ke `samples/` (JSON, **bukan** pcap).

## Cara jalan (contoh)

```bash
zeek -C -r capture.pcap local.zeek     # dari pcap
# atau via docker-compose (service `zeek`)
```

## Format baris yang diharapkan (JSON)

```json
{"ts":1797000000.0,"uid":"C1","id.orig_h":"10.0.0.10","id.resp_h":"10.0.0.20","id.resp_p":443,"proto":"tcp","service":"ssl","duration":1.0,"orig_bytes":1200,"resp_bytes":8000,"conn_state":"SF","orig_l2_addr":"aa:aa:aa:aa:aa:01"}
```

> Jika `orig_l2_addr` kosong pada versi Zeek tertentu, catat di README — engine
> memakainya untuk kartu *New device*.
