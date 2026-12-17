#!/usr/bin/env bash
# 0-check.sh — pre-flight sebelum demo. Tidak mengubah apa pun.
#   sudo bash scripts/demo/0-check.sh
#
# Memeriksa: docker, container v2, mirror mon0p, nft, baseline, SIEM, ntopng, port.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

need_root "$@"
need_cmds docker python3 nsenter tc

FAILED=0
fail_item() { bad "$*"; FAILED=$((FAILED + 1)); }

step "1/8 Docker"
if docker info >/dev/null 2>&1; then ok "docker daemon hidup"; else fail_item "docker daemon tidak merespons"; fi

step "2/8 Container lab (v2)"
for c in edge rtr sensor ntopng ntopng-redis dns web db staff inet ext attacker engine; do
  if container_up "$c"; then ok "$c"; else fail_item "$c tidak berjalan"; fi
done

step "3/8 Capture fabric (mon0p + tc mirred)"
if container_up rtr && container_up sensor; then
  RTR_PID="$(docker inspect -f '{{.State.Pid}}' rtr)"
  SEN_PID="$(docker inspect -f '{{.State.Pid}}' sensor)"
  # Catatan: `nsenter -n` hanya masuk network namespace, BUKAN mount namespace,
  # sehingga /sys/class/net masih milik host. Pakai `ip link` (netns-aware).
  if nsenter -t "$SEN_PID" -n ip link show mon0p >/dev/null 2>&1; then
    state="$(nsenter -t "$SEN_PID" -n ip -o link show mon0p 2>/dev/null | grep -o 'state [A-Z]*' | awk '{print $2}')"
    ok "mon0p ada di netns sensor (state ${state:-unknown})"
    if nsenter -t "$SEN_PID" -n ip -o link show mon0p 2>/dev/null | grep -q "PROMISC"; then
      ok "mon0p promiscuous"
    else
      warn "mon0p tidak dalam mode promiscuous"
    fi
  else
    fail_item "mon0p tidak ada di netns sensor — jalankan 'sudo bash infra/up.sh'"
  fi
  for iface in $(nsenter -t "$RTR_PID" -n ip -o -4 addr show | awk '!/10\.255\.255\./ && !/127\.0\.0\.1/ {print $2}' | sort -u); do
    if nsenter -t "$RTR_PID" -n tc filter show dev "$iface" ingress 2>/dev/null | grep -q mirred; then
      ok "mirror aktif: rtr:$iface"
    else
      fail_item "mirror TIDAK ada di rtr:$iface"
    fi
  done
  mgmt_if="$(nsenter -t "$RTR_PID" -n ip -o -4 addr show | awk '/10\.255\.255\./ {print $2; exit}')"
  if [ -n "$mgmt_if" ] && nsenter -t "$RTR_PID" -n tc filter show dev "$mgmt_if" ingress 2>/dev/null | grep -q mirred; then
    fail_item "mgmt ($mgmt_if) ikut ter-mirror — seharusnya dikecualikan"
  else
    ok "mgmt dikecualikan dari mirror"
  fi
else
  fail_item "rtr/sensor tidak berjalan, mirror tidak bisa diperiksa"
fi

step "4/8 Firewall nft di rtr dan edge"
if container_up rtr; then
  rules="$(docker exec rtr nft list ruleset 2>&1 || true)"
  grep -q "policy drop" <<< "$rules" && ok "rtr: policy drop terpasang" || fail_item "rtr: policy drop tidak ditemukan"
else
  fail_item "rtr tidak berjalan"
fi
if container_up edge; then
  rules="$(docker exec edge nft list ruleset 2>&1 || true)"
  grep -q "masquerade" <<< "$rules" && ok "edge: masquerade terpasang" || fail_item "edge: masquerade tidak ditemukan"
else
  fail_item "edge tidak berjalan"
fi

step "5/8 Engine: database & baseline"
if container_up engine; then
  frozen="$(docker exec engine python3 -c "
import sqlite3
try:
    c=sqlite3.connect('/data/netsumon.sqlite')
    r=c.execute(\"select value from meta where key='frozen'\").fetchone()
    print('yes' if r and r[0] in ('True','1') else 'no')
except Exception:
    print('no')
" 2>/dev/null | tr -d '\r')"
  if [ "$frozen" = "yes" ]; then ok "baseline frozen"; else warn "baseline BELUM di-freeze (normal untuk demo baru)"; fi
  n="$(alert_count)"
  ok "alert saat ini: $n"
else
  fail_item "engine tidak berjalan"
fi

step "6/8 SIEM (Loki + Promtail + Grafana)"
for c in siem-loki siem-promtail siem-grafana; do
  if container_up "$c"; then ok "$c"; else fail_item "$c tidak berjalan (cd siem/loki-grafana && docker compose up -d)"; fi
done
if container_up siem-loki; then
  code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3100/ready 2>/dev/null || echo 000)"
  [ "$code" = "200" ] && ok "Loki /ready 200" || fail_item "Loki /ready = $code"
fi

step "7/8 ntopng (port 3000)"
code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/ 2>/dev/null || echo 000)"
case "$code" in
  200|302) ok "ntopng merespons (HTTP $code)" ;;
  *) fail_item "ntopng tidak merespons (HTTP $code) — kemungkinan redis stale: docker compose up -d --force-recreate --no-deps ntopng-redis ntopng" ;;
esac

step "8/8 Akses browser"
if command -v ss >/dev/null 2>&1; then
  ss -ltn 2>/dev/null | grep -q ':3001 ' && ok "Grafana listen di :3001" || warn "Grafana :3001 tidak listen di host"
else
  warn "ss tidak tersedia, port tidak diperiksa"
fi
tunnel_hint

step "Ringkasan"
if [ "$FAILED" -eq 0 ]; then
  ok "semua pemeriksaan kritis lolos — siap demo"
  exit 0
fi
bad "$FAILED pemeriksaan gagal — perbaiki dulu sebelum demo"
exit 1