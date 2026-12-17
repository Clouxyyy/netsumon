#!/usr/bin/env bash
# Helper bersama untuk skrip demo. Di-source, bukan dijalankan.
# Semua skrip demo dijalankan DI VM (butuh docker, nsenter, tc, nft).

set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DEMO_DIR/../.." && pwd)"
cd "$ROOT"

LAB_COMPOSE="$ROOT/docker-compose.yml"
SIEM_COMPOSE="$ROOT/siem/loki-grafana/docker-compose.yml"
ALERTS="$ROOT/data/alerts.jsonl"
DB="$ROOT/data/netsumon.sqlite"
LOGS="$ROOT/sensor/logs"

LOKI_VOLUMES=(netsumon-siem_loki-data netsumon-siem_promtail-positions)

ok()   { printf '  \033[32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m[!]\033[0m %s\n' "$*"; }
bad()  { printf '  \033[31m[x]\033[0m %s\n' "$*"; }
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

need_root() {
  if [ "$(id -u)" -ne 0 ]; then
    bad "Skrip ini butuh root (ip link / nsenter / tc / nft / file milik root)."
    echo "     Jalankan: sudo bash $0 $*" >&2
    exit 1
  fi
}

need_cmds() {
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || { bad "Perintah '$c' tidak ada di VM."; exit 1; }
  done
}

confirm() {
  # confirm "pertanyaan" ; lewati bila DEMO_YES=1
  [ "${DEMO_YES:-0}" = "1" ] && return 0
  local answer
  printf '%s [y/N] ' "$1"
  read -r answer
  case "$answer" in y|Y|ya|YA) return 0 ;; *) return 1 ;; esac
}

lab()  { docker compose -f "$LAB_COMPOSE" "$@"; }
siem() { docker compose -f "$SIEM_COMPOSE" "$@"; }

container_up() {
  [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null || echo false)" = "true" ]
}

wait_up() {
  # wait_up <container> <detik>
  local name="$1" limit="${2:-40}" i
  for ((i = 0; i < limit * 2; i++)); do
    container_up "$name" && return 0
    sleep 0.5
  done
  return 1
}

alert_count() {
  [ -f "$ALERTS" ] || { echo 0; return; }
  wc -l < "$ALERTS" | tr -d ' '
}

show_alerts() {
  if [ ! -f "$ALERTS" ] || [ ! -s "$ALERTS" ]; then
    warn "belum ada alert"
    return
  fi
  python3 - "$ALERTS" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    line = line.strip()
    if not line:
        continue
    a = json.loads(line)
    print("  %-13s %s  %s -> %s:%s  [%s] %s" % (
        a["rule"], a["time"], a["src"], a["dst"], a["dst_port"],
        a["attck"], a["triage"]))
PY
}

engine_cycle() {
  # engine_cycle [freeze|detect|preview] [env tambahan...]
  local mode="${1:-detect}"
  shift || true
  docker exec "$@" engine sh /app/tools/engine_cycle.sh "$mode"
}

tunnel_hint() {
  cat <<'HINT'
  Buka di laptop (terminal terpisah):
    ssh -N -L 3001:127.0.0.1:3001 -L 3000:127.0.0.1:3000 netsumon-user@172.198.136.97
  Lalu:
    Grafana : http://localhost:3001   (admin/admin)
    ntopng  : http://localhost:3000   (password yang sudah diset)
HINT
}