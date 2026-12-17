#!/usr/bin/env bash
# 2-setup.sh — siapkan panggung demo: infra + SIEM + ntopng + learning + freeze.
#   sudo bash scripts/demo/2-setup.sh                 # learning 60 menit (default)
#   sudo LEARNING_MIN=5 bash scripts/demo/2-setup.sh  # learning 5 menit (demo cepat)
#   sudo LEARNING_MIN=0 bash scripts/demo/2-setup.sh  # langsung freeze (sudah ada trafik)
#
# Setelah skrip ini: baseline frozen, 0 alert, SIEM & ntopng siap.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

need_root "$@"
need_cmds docker curl

LEARNING_MIN="${LEARNING_MIN:-60}"

step "1/6 infra/up.sh"
bash "$ROOT/infra/up.sh"
ok "infra siap"

step "2/6 infra/verify.sh"
# Zeek butuh beberapa detik untuk menulis log pertama setelah container dibuat.
# Tanpa jeda ini verify gagal di langkah 5/7 ("conn.log belum ada") walau
# topologinya sehat; karena itu dicoba ulang beberapa kali.
verify_ok=0
for attempt in 1 2 3; do
  echo "  percobaan $attempt/3..."
  if bash "$ROOT/infra/verify.sh"; then
    verify_ok=1
    break
  fi
  if [ "$attempt" -lt 3 ]; then
    warn "verify belum lolos, tunggu 15 detik lalu coba lagi"
    sleep 15
  fi
done
if [ "$verify_ok" -ne 1 ]; then
  bad "verifikasi infra gagal 3x — cek 'sudo bash infra/verify.sh' manual"
  exit 1
fi
ok "verifikasi infra lolos"

step "3/6 SIEM (Loki + Promtail + Grafana)"
siem up -d >/dev/null
for c in siem-loki siem-promtail siem-grafana; do
  wait_up "$c" 40 && ok "$c hidup" || bad "$c tidak hidup"
done
for _ in $(seq 1 30); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3100/ready 2>/dev/null || echo 000)" = "200" ] && break
  sleep 1
done
ok "Loki siap"

step "4/6 ntopng (recreate agar redis menempel ke sensor yang benar)"
lab up -d --force-recreate --no-deps ntopng-redis ntopng >/dev/null
for _ in $(seq 1 40); do
  code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/ 2>/dev/null || echo 000)"
  case "$code" in 200|302) break ;; esac
  sleep 1
done
case "$code" in
  200|302) ok "ntopng merespons (HTTP $code)" ;;
  *) bad "ntopng tidak merespons (HTTP $code)" ;;
esac

step "5/6 Learning: trafik normal ${LEARNING_MIN} menit"
if [ "$LEARNING_MIN" -gt 0 ]; then
  echo "  Mengirim trafik normal ringan dari staff selama ${LEARNING_MIN} menit..."
  echo "  (web + DNS sah; ini yang menjadi definisi 'normal' di baseline)"
  end=$(( $(date +%s) + LEARNING_MIN * 60 ))
  round=0
  while [ "$(date +%s)" -lt "$end" ]; do
    round=$((round + 1))
    docker exec staff sh -c '
      for u in http://172.16.10.10/ http://203.0.113.80/; do
        wget -q -T 3 -O /dev/null "$u" 2>/dev/null || true
      done
      nslookup good.test 172.16.10.53 >/dev/null 2>&1 || true
    ' || true
    remaining=$(( end - $(date +%s) ))
    [ "$remaining" -lt 0 ] && remaining=0
    printf '\r  putaran %d | sisa %dm%02ds ' "$round" $((remaining / 60)) $((remaining % 60))
    # kirim tiap 30 detik agar log tidak membengkak
    sleep 30
  done
  echo
  ok "learning selesai ($round putaran)"
else
  warn "LEARNING_MIN=0 — memakai trafik yang sudah ada"
fi

step "6/6 Freeze baseline"
engine_cycle freeze
ok "baseline dibekukan"

step "Kondisi akhir"
echo "  alert: $(alert_count) (harus 0)"
docker exec engine python3 -c "
import sqlite3
c = sqlite3.connect('/data/netsumon.sqlite')
flows = c.execute('select count(*) from flows').fetchone()[0]
pairs = c.execute('select count(*) from baseline_stats').fetchone()[0]
macs  = c.execute('select count(*) from known_macs').fetchone()[0]
print(f'  baseline: flows={flows} pairs={pairs} macs={macs}')
"
if [ "$(alert_count)" -ne 0 ]; then
  bad "ada alert saat fase normal — baseline tercemar, ulangi 1-reset.sh"
  show_alerts
  exit 1
fi
ok "0 alert pada fase normal"

echo
tunnel_hint
echo
echo "Siap demo. Langkah berikutnya: sudo bash scripts/demo/3-attack.sh <kartu>"