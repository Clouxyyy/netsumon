#!/usr/bin/env bash
# Kartu: New device — perangkat/MAC baru muncul setelah baseline di-freeze.
# Owner: M6.
set -euo pipefail

echo "[new_device] jalankan container baru di zona Office LAN ..."
# Contoh: container dengan MAC baru, lalu komunikasi LINTAS ZONA
# (intra-zona tidak terlihat sensor-di-router):
#   docker run -d --rm --name intruder \
#     --network netsumon_office --mac-address 02:42:ac:11:00:99 \
#     alpine:3.20 sh -c "apk add --no-cache curl; curl -s http://172.16.10.10/"
echo "TODO(M6): sesuaikan nama network + target lintas-zona, lalu cek alert new_device."
