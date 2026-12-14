#!/usr/bin/env bash
# Kartu: Beaconing — koneksi berkala (interval ~10 s) ke satu IP eksternal.
# Owner: M6.
set -euo pipefail

TARGET_IP="${TARGET_IP:-198.51.100.7}"
TARGET_PORT="${TARGET_PORT:-443}"
COUNT="${COUNT:-25}"
INTERVAL="${INTERVAL:-10}"

echo "[beaconing] ${COUNT} koneksi tiap ${INTERVAL}s ke ${TARGET_IP}:${TARGET_PORT}"
for i in $(seq 1 "$COUNT"); do
  # Koneksi singkat yang teratur:
  curl -s -m 3 "https://${TARGET_IP}:${TARGET_PORT}/" -o /dev/null || true
  sleep "$INTERVAL"
done
echo "[beaconing] selesai."
