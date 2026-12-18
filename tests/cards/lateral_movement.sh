#!/usr/bin/env bash
# Kartu: LATERAL MOVEMENT (T1200 + critical) — perangkat asing dari Office LAN
# langsung menyentuh zona data (database PostgreSQL 172.16.20.10:5432).
#
# Beda dengan new_device.sh:
#   - menembak TCP 5432 sungguhan (bukan HTTP :80), supaya detail alert benar
#   - severity naik ke `critical` karena `dst` masuk zona data
#   - dipakai untuk mendemokan eskalasi severity, bukan sekadar MAC baru
#
# Kenapa container terpisah: `staff` sudah ada di baseline, jadi memakai `staff`
# tidak akan pernah memicu `new_device`.
# Kenapa NET_ADMIN: Docker memberi gateway `.254`, rtr ada di `.1`; tanpa
# NET_ADMIN container tidak bisa menambah rute lewat rtr sehingga trafiknya
# tidak melewati sensor sama sekali.
#
# Pemakaian:
#   bash tests/cards/lateral_movement.sh
#   NEW_MAC=02:42:0a:00:be:77 NEW_IP=192.168.10.91 bash tests/cards/lateral_movement.sh
set -euo pipefail

NETWORK="${NETWORK:-netsumon_office}"
TARGET_IP="${TARGET_IP:-172.16.20.10}"     # db di zona data
TARGET_PORT="${TARGET_PORT:-5432}"         # PostgreSQL
NEW_IP="${NEW_IP:-192.168.10.91}"
NEW_MAC="${NEW_MAC:-02:42:0a:00:be:77}"
NAME="${NAME:-lateral}"
WAIT="${WAIT:-40}"

echo "[lateral] $NAME $NEW_IP/$NEW_MAC di $NETWORK -> $TARGET_IP:$TARGET_PORT"
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --rm --name "$NAME" \
  --network "$NETWORK" \
  --ip "$NEW_IP" \
  --mac-address "$NEW_MAC" \
  --cap-add NET_ADMIN \
  alpine:3.20 sh -c "ip route replace default via 192.168.10.1; sleep $WAIT" >/dev/null

sleep 3
echo "[lateral] rute:"; docker exec "$NAME" sh -c "ip route | head -2"

# nc tersedia di busybox alpine. Port 5432 terbuka di db, jadi koneksi BERHASIL
# (firewall mengizinkan office -> data:5432) — bukti bahwa ini bukan penolakan,
# melainkan aktivitas nyata yang harus terdeteksi.
echo "[lateral] menembak TCP ${TARGET_IP}:${TARGET_PORT}"
docker exec "$NAME" sh -c "nc -z -w4 ${TARGET_IP} ${TARGET_PORT} && echo REACHED || echo FAILED"

echo "[lateral] tunggu 1-2 siklus engine (10 s), lalu cek severity:"
echo "               sudo docker exec engine sh -c \"grep '${NEW_MAC}' /data/alerts.jsonl\""
echo "[lateral] bersihkan: docker rm -f $NAME"