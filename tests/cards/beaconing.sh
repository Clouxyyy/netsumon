#!/usr/bin/env bash
# Kartu: Beaconing — koneksi berkala (interval ~10 s) ke satu IP eksternal.
# Owner: M6.
set -euo pipefail

TARGET_IP="${TARGET_IP:-203.0.113.81}"   # ext (evil.test)
TARGET_PORT="${TARGET_PORT:-80}"
COUNT="${COUNT:-25}"
INTERVAL="${INTERVAL:-10}"

echo "[beaconing] ${COUNT} koneksi tiap ${INTERVAL}s ke ${TARGET_IP}:${TARGET_PORT}"
for i in $(seq 1 "$COUNT"); do
  # Koneksi singkat yang teratur:
  curl -s -m 3 "http://${TARGET_IP}:${TARGET_PORT}/" -o /dev/null || true
  sleep "$INTERVAL"
done
echo "[beaconing] selesai."
