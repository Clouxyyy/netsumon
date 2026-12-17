#!/usr/bin/env bash
# Kartu: New device — perangkat/MAC baru muncul setelah baseline di-freeze.
#
# Kenapa container terpisah: kartu ini butuh MAC yang belum pernah jadi sumber
# flow. `staff` sudah ada di baseline, jadi memakai `staff` tidak akan menembak.
#
# Kenapa butuh --cap-add NET_ADMIN: Docker memberi gateway .254 pada bridge,
# sedangkan rtr ada di .1. Tanpa NET_ADMIN container tidak bisa menambah rute
# lewat rtr, sehingga trafiknya tidak pernah melewati sensor.
#
# Trafik harus LINTAS ZONA (office -> dmz): intra-zona tidak melewati rtr,
# jadi tidak terlihat oleh mirror.
set -euo pipefail

NETWORK="${NETWORK:-netsumon_office}"
SUBNET_TARGET="${SUBNET_TARGET:-172.16.10.10}"   # web di dmz
NEW_IP="${NEW_IP:-192.168.10.88}"
NEW_MAC="${NEW_MAC:-02:42:0a:00:be:03}"
NAME="${NAME:-intruder}"
WAIT="${WAIT:-40}"

echo "[new_device] $NAME $NEW_IP/$NEW_MAC di $NETWORK -> $SUBNET_TARGET"
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --rm --name "$NAME" \
  --network "$NETWORK" \
  --ip "$NEW_IP" \
  --mac-address "$NEW_MAC" \
  --cap-add NET_ADMIN \
  alpine:3.20 sh -c "ip route replace default via 192.168.10.1; sleep $WAIT" >/dev/null

sleep 3
docker exec "$NAME" sh -c "ip route | head -2"
docker exec "$NAME" sh -c "wget -T 4 -q -O /dev/null http://$SUBNET_TARGET/ && echo REACHED || echo FAILED"

echo "[new_device] tunggu 1-2 siklus engine (10 s), lalu cek alert new_device untuk $NEW_MAC:"
echo "               docker exec engine python3 -c \"import json;[print(json.loads(l)['detail']) for l in open('/data/alerts.jsonl') if json.loads(l)['rule']=='new_device']\""
echo "[new_device] bersihkan: docker rm -f $NAME"