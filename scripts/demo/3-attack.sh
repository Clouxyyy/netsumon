#!/usr/bin/env bash
# 3-attack.sh — jalankan kartu serangan lalu tunggu alert muncul.
#   sudo bash scripts/demo/3-attack.sh              # daftar kartu
#   sudo bash scripts/demo/3-attack.sh beaconing
#   sudo bash scripts/demo/3-attack.sh all           # 4 kartu berurutan
#
# Kartu: beaconing | dns | night | newdevice | all
# Opsi environment:
#   NIGHT_FORCE=1   -> pakai WORK_START/WORK_END override supaya night_upload
#                      bisa didemo siang hari (DICATAT sebagai override).
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

need_root "$@"
need_cmds docker

card="${1:-}"
NIGHT_FORCE="${NIGHT_FORCE:-0}"

usage() {
  cat <<'USAGE'
Kartu yang tersedia:
  beaconing   koneksi HTTP periodik 2 detik ke ext:80            (T1071)
  dns         query hex 60 karakter ke evil.test                  (T1048.003)
  night       kirim 80 MB ke ext:5201 di luar jam kerja            (T1041)
  newdevice   container MAC baru di office -> web                 (T1200)
  lateral     perangkat asing office -> db:5432 (critical)        (T1200)
  all         keempat kartu standar berurutan (tidak termasuk lateral)

Contoh:
  sudo bash scripts/demo/3-attack.sh beaconing
  sudo NIGHT_FORCE=1 bash scripts/demo/3-attack.sh night
USAGE
}

precondition() {
  local frozen
  frozen="$(docker exec engine python3 -c "
import sqlite3
c=sqlite3.connect('/data/netsumon.sqlite')
r=c.execute(\"select value from meta where key='frozen'\").fetchone()
print('yes' if r and r[0] in ('True','1') else 'no')
" 2>/dev/null | tr -d '\r')"
  if [ "$frozen" != "yes" ]; then
    bad "baseline belum di-freeze — jalankan 2-setup.sh dulu"
    exit 1
  fi
}

count_rule() {
  # count_rule <rule> -> jumlah alert dengan rule itu
  local rule="$1"
  [ -f "$ALERTS" ] || { echo 0; return; }
  python3 - "$ALERTS" "$rule" <<'PY'
import json, sys
n = 0
for line in open(sys.argv[1]):
    line = line.strip()
    if line and json.loads(line).get("rule") == sys.argv[2]:
        n += 1
print(n)
PY
}

wait_alert() {
  # wait_alert <rule> <jumlah_sebelum> <detik maksimum>
  local rule="$1" before="${2:-0}" limit="${3:-30}" i now
  for ((i = 0; i < limit; i++)); do
    sleep 1
    now="$(count_rule "$rule")"
    if [ "$now" -gt "$before" ]; then
      printf '\r'
      ok "alert '$rule' muncul: $before -> $now"
      return 0
    fi
  done
  printf '\r'
  warn "tidak ada alert '$rule' setelah ${limit}s"
  return 1
}

# Kartu new_device melapor SEKALI per MAC (desain: satu perangkat = satu
# peristiwa). Kalau kartu dijalankan ulang tanpa reset, MAC default sudah
# terpakai dan detektor sengaja diam. Helper ini memilih MAC acak yang belum
# pernah muncul supaya kartu tetap bisa didemokan berulang.
mac_used() {
  # 0 = MAC sudah pernah terlihat di flows (kartu akan terdedup)
  sudo docker exec engine python3 -c "
import sqlite3,sys
try:
    c=sqlite3.connect('/data/netsumon.sqlite')
    r=c.execute('select 1 from flows where lower(src_mac)=? limit 1', (sys.argv[1].lower(),)).fetchone()
    sys.exit(0 if r else 1)
except Exception:
    sys.exit(1)
" "$1" 2>/dev/null
}

fresh_mac() {
  local base="${1:-02:42:0a:00:be}" used mac i
  used="$(sudo docker exec engine python3 -c "
import sqlite3
try:
    c=sqlite3.connect('/data/netsumon.sqlite')
    print(' '.join(r[0] for r in c.execute('select lower(src_mac) from flows where src_mac<>\'\'' group by 1')))
except Exception:
    pass
" 2>/dev/null || true)"
  for i in $(seq 1 99); do
    mac="$(printf '%s:%02x' "$base" "$i")"
    case " $used " in *" $mac "*) continue ;; esac
    echo "$mac"; return 0
  done
  echo "$base:01"
}

run_card() {
  local name="$1"
  # Target bisa diubah dari luar: TARGET_IP / TARGET_PORT / SIZE_MB / SMUGGLE_DOMAIN
  local t_ip="${TARGET_IP:-203.0.113.81}"
  local t_port="${TARGET_PORT:-}"
  case "$name" in
    beaconing)
      t_port="${t_port:-80}"
      step "Kartu BEACONING (T1071)"
      echo "  20 koneksi HTTP tiap 2 detik dari staff -> ${t_ip}:${t_port}"
      docker exec -i -e COUNT=20 -e INTERVAL=2 \
        -e TARGET_IP="$t_ip" -e TARGET_PORT="$t_port" \
        staff sh < "$ROOT/tests/cards/beaconing.sh"
      ;;
    dns)
      step "Kartu DNS SMUGGLING (T1048.003)"
      echo "  30 query hex 60 karakter dari staff -> ${SMUGGLE_DOMAIN:-evil.test} via resolver lab"
      docker exec -i -e SMUGGLE_DOMAIN="${SMUGGLE_DOMAIN:-evil.test}" \
        -e SMUGGLE_COUNT="${SMUGGLE_COUNT:-30}" \
        staff python3 - < "$ROOT/tests/cards/dns_smuggling.py"
      ;;
    night)
      t_port="${t_port:-5201}"
      local size="${SIZE_MB:-80}"
      step "Kartu NIGHT UPLOAD (T1041)"
      if [ "$NIGHT_FORCE" = "1" ]; then
        warn "override jam: WORK_START=17 WORK_END=23 (sekarang $(TZ=Asia/Jakarta date '+%H:%M') WIB)"
        echo "  ${size} MB dari staff -> ${t_ip}:${t_port}, dideteksi lewat override jam kerja"
        docker exec staff iperf3 -c "$t_ip" -p "$t_port" -n "${size}M" >/dev/null
        engine_cycle detect -e WORK_START=17 -e WORK_END=23
      else
        local hour wib
        # Host VM berjalan di UTC; kebijakan jam memakai Asia/Jakarta.
        # Membaca `date +%H` mentah membuat 01:49 WIB terbaca sebagai 18:49.
        wib="$(TZ=Asia/Jakarta date '+%H:%M')"
        hour="$(TZ=Asia/Jakarta date +%H)"
        if [ "$hour" -ge 6 ] && [ "$hour" -lt 22 ]; then
          bad "sekarang ${wib} WIB = jam kerja; detektor sengaja diam."
          echo "     Pakai: sudo NIGHT_FORCE=1 bash scripts/demo/3-attack.sh night"
          return 1
        fi
        echo "  ${size} MB dari staff -> ${t_ip}:${t_port} (di luar jam kerja, sah)"
        docker exec staff iperf3 -c "$t_ip" -p "$t_port" -n "${size}M" >/dev/null
        engine_cycle detect
      fi
      ;;
    newdevice)
      step "Kartu NEW DEVICE (T1200)"
      local nmac="${NEW_MAC:-02:42:0a:00:be:05}"
      if [ -z "${NEW_MAC:-}" ]; then
        mac_used "$nmac" && nmac="$(fresh_mac 02:42:0a:00:be)" \
          && echo "  MAC default sudah terpakai -> memakai MAC segar $nmac"
      fi
      echo "  container MAC baru $nmac di office -> web"
      NEW_MAC="$nmac" NEW_IP="${NEW_IP:-192.168.10.88}" \
        WAIT="${NEW_WAIT:-20}" bash "$ROOT/tests/cards/new_device.sh"
      ;;
    lateral)
      step "Kartu LATERAL MOVEMENT (T1200, severity critical)"
      local lmac="${NEW_MAC:-02:42:0a:00:be:77}"
      if [ -z "${NEW_MAC:-}" ]; then
        mac_used "$lmac" && lmac="$(fresh_mac 02:42:0a:00:be)" \
          && echo "  MAC default sudah terpakai -> memakai MAC segar $lmac"
      fi
      echo "  perangkat asing $lmac di office -> db:5432"
      NEW_MAC="$lmac" NEW_IP="${NEW_IP:-192.168.10.91}" \
        WAIT="${NEW_WAIT:-20}" bash "$ROOT/tests/cards/lateral_movement.sh"
      ;;
    *)
      bad "kartu tidak dikenal: $name"
      usage
      return 1
      ;;
  esac
}

record_and_report() {
  # record_and_report <rule> <jumlah_sebelum_rule_ini>
  local rule="$1" before="$2" rule_now
  wait_alert "$rule" "$before" 30 || true
  engine_cycle detect >/dev/null 2>&1 || true
  sleep 1
  rule_now="$(count_rule "$rule")"
  if [ "$rule_now" -gt "$before" ]; then
    ok "rule '$rule': $before -> $rule_now (total alert: $(alert_count))"
  else
    warn "rule '$rule' tetap $rule_now (total alert: $(alert_count))"
  fi
}

case "$card" in
  ""|-h|--help|help)
    usage
    exit 0
    ;;
  all)
    precondition
    before_all="$(alert_count)"
    for c in beaconing dns night newdevice; do
      case "$c" in
        beaconing) rule=beaconing ;;
        dns)       rule=dns_smuggling ;;
        night)     rule=night_upload ;;
        newdevice) rule=new_device ;;
      esac
      before="$(count_rule "$rule")"
      run_card "$c" || continue
      record_and_report "$rule" "$before"
    done
    step "Ringkasan"
    ok "alert sebelum: $before_all, sesudah: $(alert_count)"
    ;;
  *)
    precondition
    case "$card" in
      beaconing) rule=beaconing ;;
      dns)       rule=dns_smuggling ;;
      night)     rule=night_upload ;;
      newdevice) rule=new_device ;;
      lateral)   rule=new_device ;;
      *) rule="$card" ;;
    esac
    before="$(count_rule "$rule")"
    ok "alert '$rule' sebelum: $before"
    run_card "$card" || exit 1
    record_and_report "$rule" "$before"
    ;;
esac

step "Alert saat ini"
show_alerts

# Triage otomatis: cocokkan setiap alert ke policy/zones.yaml.
if [ -s "$ALERTS" ]; then
  step "Triage (diisi engine dari policy/zones.yaml)"
  # Engine menandai verdict SAAT MENULIS alert, jadi berkas tetap append-only.
  # auto_triage.py hanya membaca/melaporkan di sini; jangan pakai --write saat
  # Promtail masih men-tail berkas ini (menulis ulang = baris terpotong = Loki 500).
  if python3 "$ROOT/tools/auto_triage.py" "$ALERTS" \
       --notes "$ROOT/docs/evidence/triage-notes.md"; then
    ok "semua alert sudah punya verdict"
    echo "  catatan: docs/evidence/triage-notes.md"
  else
    warn "ada alert yang belum cocok dengan matriks policy (perlu dicek manual)"
  fi

  step "Validasi skema (final)"
  if python3 "$ROOT/tools/validate_alerts.py" "$ALERTS" --final; then
    ok "semua alert valid dan triage sudah terisi"
  else
    warn "validasi --final belum lolos"
  fi
fi

echo
echo "Dashboard (di laptop): http://localhost:3001"
echo "Peta tamu (di laptop): http://localhost:3000"
tunnel_hint