#!/usr/bin/env bash
# demo.sh — menu interaktif untuk gladi demo.
#   sudo bash scripts/demo/demo.sh
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

need_root "$@"
need_cmds docker

menu() {
  cat <<'MENU'

┌──────────────────────────────────────────────┐
│         NETWORK FLOW WATCH — DEMO            │
├──────────────────────────────────────────────┤
│  [0] cek kondisi (pre-flight)                │
│  [1] reset lab (bersihkan data lama)         │
│  [2] setup (infra + SIEM + learning + freeze)│
│  [3] serang: beaconing                       │
│  [4] serang: dns smuggling                   │
│  [5] serang: night upload (butuh di luar     │
│      jam kerja atau NIGHT_FORCE=1)           │
│  [6] serang: new device                      │
│  [7] serang SEMUA kartu berurutan            │
│  [8] status & alert                          │
│  [9] validator skema                         │
│  [q] keluar                                  │
└──────────────────────────────────────────────┘
MENU
}

while true; do
  menu
  printf 'Pilihan: '
  read -r choice || exit 0
  case "$choice" in
    0) bash "$DEMO_DIR/0-check.sh" ;;
    1) bash "$DEMO_DIR/1-reset.sh" ;;
    2) bash "$DEMO_DIR/2-setup.sh" ;;
    3) bash "$DEMO_DIR/3-attack.sh" beaconing ;;
    4) bash "$DEMO_DIR/3-attack.sh" dns ;;
    5) bash "$DEMO_DIR/3-attack.sh" night ;;
    6) bash "$DEMO_DIR/3-attack.sh" newdevice ;;
    7) bash "$DEMO_DIR/3-attack.sh" all ;;
    8) bash "$DEMO_DIR/9-status.sh" ;;
    9) python3 "$ROOT/tools/validate_alerts.py" "$ALERTS" || true ;;
    q|Q) echo "keluar"; exit 0 ;;
    *) warn "pilihan tidak dikenal" ;;
  esac
  echo
  printf 'Enter untuk kembali ke menu...'
  read -r _ || true
done