#!/usr/bin/env bash
# Verifikasi penerimaan arsitektur v2 (mengacu pada docs/arsitektur-v2.md §11)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ "$(id -u)" -ne 0 ]; then
  echo "Harus dijalankan sebagai root: sudo bash infra/verify.sh" >&2
  exit 1
fi

pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }

echo "== 1/7 Memeriksa status seluruh container"
for name in edge rtr sensor ntopng dns web db staff inet ext attacker; do
  state="$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)"
  [ "$state" = "true" ] || fail "Container $name tidak berjalan"
done
pass "Semua container v2 berstatus running"

RTR_PID="$(docker inspect -f '{{.State.Pid}}' rtr)"
SEN_PID="$(docker inspect -f '{{.State.Pid}}' sensor)"

echo "== 2/7 Memeriksa isolasi segmen mgmt pada sensor & mirror tc"
SEN_IPS="$(nsenter -t "$SEN_PID" -n ip -o -4 addr show | awk '!/127\.0\.0\.1/ {print $4}')"
echo "   IP sensor: $SEN_IPS"
grep -q "^10\.255\.255\.10/" <<< "$SEN_IPS" || fail "Sensor tidak berada di mgmt 10.255.255.10"
if grep -vq "^10\.255\.255\." <<< "$SEN_IPS"; then
  fail "Sensor memiliki IP di luar mgmt: $SEN_IPS"
fi
pass "Sensor terisolasi di mgmt tanpa IP di zona data"

DATA_IFACES="$(nsenter -t "$RTR_PID" -n ip -o -4 addr show | awk '!/10\.255\.255\./ && !/127\.0\.0\.1/ {print $2}' | sort -u)"
for iface in $DATA_IFACES; do
  TC_OUT="$(nsenter -t "$RTR_PID" -n tc filter show dev "$iface" ingress 2>&1 || true)"
  grep -q "mirred" <<< "$TC_OUT" || fail "Mirror tc mirred tidak aktif pada rtr:$iface"
done
MGMT_IF="$(nsenter -t "$RTR_PID" -n ip -o -4 addr show | awk '/10\.255\.255\./ {print $2; exit}')"
if [ -n "$MGMT_IF" ]; then
  MGMT_TC="$(nsenter -t "$RTR_PID" -n tc filter show dev "$MGMT_IF" ingress 2>&1 || true)"
  if grep -q "mirred" <<< "$MGMT_TC"; then
    fail "Interface mgmt ($MGMT_IF) ikut ter-mirror — seharusnya dikecualikan"
  fi
fi
pass "tc mirred aktif pada semua interface data/transit & mengecualikan mgmt"

echo "== 3/7 Memeriksa ruleset firewall nftables di rtr"
RTR_RULESET="$(docker exec rtr nft list ruleset 2>&1 || true)"
if ! grep -q "policy drop" <<< "$RTR_RULESET"; then
  echo "--- output nft list ruleset rtr ---" >&2
  echo "$RTR_RULESET" >&2
  fail "Policy default-deny tidak ditemukan di rtr (jalankan: sudo bash infra/up.sh)"
fi
if ! grep -q "FW-DROP" <<< "$RTR_RULESET"; then
  echo "--- output nft list ruleset rtr ---" >&2
  echo "$RTR_RULESET" >&2
  fail "Aturan log FW-DROP tidak ditemukan di rtr"
fi
pass "Firewall nftables default-deny terpasang di rtr"

echo "== 4/7 Memeriksa header Ethernet asli (non-SLL) di mon0p"
docker exec staff sh -c 'command -v curl >/dev/null 2>&1' || fail "curl tidak tersedia di container staff (rebuild image dengan: sudo bash infra/up.sh)"
(
  sleep 1
  docker exec staff curl -sf --max-time 3 http://172.16.10.10 >/dev/null || echo "[WARN] staff -> web gagal saat capture tcpdump" >&2
  docker exec staff curl -sf --max-time 3 http://203.0.113.80 >/dev/null || echo "[WARN] staff -> inet gagal saat capture tcpdump" >&2
) &
TCPDUMP_OUT="$(nsenter -t "$SEN_PID" -n timeout 10 tcpdump -ni mon0p -l -c 4 -e 2>&1 || true)"
if ! grep -qiE '([0-9a-f]{2}:){5}[0-9a-f]{2} > ([0-9a-f]{2}:){5}[0-9a-f]{2}' <<< "$TCPDUMP_OUT"; then
  echo "$TCPDUMP_OUT"
  fail "Header MAC Ethernet tidak terlihat di mon0p (indikasi SLL atau tidak ada paket)"
fi
if grep -qi "Linux cooked" <<< "$TCPDUMP_OUT"; then
  fail "mon0p masih menggunakan Linux cooked capture (SLL)"
fi
pass "Frame Ethernet L2 utuh (MAC asli terlihat, bukan SLL)"

echo "== 5/7 Menguji alur yang diizinkan & memverifikasi log Zeek (pre-NAT + orig_l2_addr)"
docker exec sensor sh -c 'grep -ql "zeek" /proc/[0-9]*/comm 2>/dev/null' || {
  docker logs sensor --tail 30 >&2 || true
  fail "Proses zeek tidak berjalan di dalam container sensor"
}
docker exec staff curl -sf --max-time 5 http://172.16.10.10 >/dev/null || fail "staff -> web (DMZ) gagal"
INET_RESP="$(docker exec staff curl -sf --max-time 5 http://203.0.113.80 || true)"
grep -q "good.test" <<< "$INET_RESP" || fail "staff -> inet (via NAT edge) gagal: '$INET_RESP'"
DNS_RESP="$(docker exec staff dig +short @172.16.10.53 good.test 2>/dev/null || true)"
grep -q "203\.0\.113\.80" <<< "$DNS_RESP" || fail "DNS internal 172.16.10.53 gagal: '$DNS_RESP'"
pass "Konektivitas yang diizinkan (staff->web, staff->inet, staff->dns) berhasil"

# Tunggu hingga Zeek menulis conn.log (standalone Zeek menulis ke /logs/conn.log)
CONN_LOG=""
for _ in $(seq 1 25); do
  for candidate in "$ROOT/sensor/logs/current/conn.log" "$ROOT/sensor/logs/conn.log"; do
    if [ -f "$candidate" ] && grep -q '"192.168.10.10"' "$candidate" 2>/dev/null; then
      CONN_LOG="$candidate"
      break 2
    fi
  done
  FOUND="$(find "$ROOT/sensor/logs" -maxdepth 2 -name 'conn*.log' -print -quit 2>/dev/null || true)"
  if [ -n "$FOUND" ] && grep -q '"192.168.10.10"' "$FOUND" 2>/dev/null; then
    CONN_LOG="$FOUND"
    break
  fi
  sleep 1
done
if [ -z "$CONN_LOG" ]; then
  echo "--- isi sensor/logs ---" >&2
  ls -la "$ROOT/sensor/logs" >&2 || true
  echo "--- log container sensor ---" >&2
  docker logs sensor --tail 30 >&2 || true
  fail "conn.log dengan IP 192.168.10.10 belum terbentuk di sensor/logs"
fi

grep -q '"192.168.10.10"' "$CONN_LOG" || fail "IP asli staff (192.168.10.10) tidak ditemukan di conn.log"
if grep -q '"id.orig_h":"203.0.113.1"' "$CONN_LOG"; then
  fail "IP post-NAT edge (203.0.113.1) muncul sebagai orig_h di conn.log"
fi
grep -q '"orig_l2_addr"' "$CONN_LOG" || fail "Field orig_l2_addr tidak ditemukan di conn.log"
pass "Zeek mencatat IP pra-NAT asli (192.168.10.10) dan orig_l2_addr tanpa salinan NAT"

echo "== 6/7 Menguji penegakan firewall (attacker->:22 & staff->mgmt) + pre-firewall visibility"
if docker exec attacker nc -z -w 1 203.0.113.1 22 >/dev/null 2>&1; then
  fail "attacker seharusnya diblokir saat mengakses 203.0.113.1:22"
fi
if docker exec staff nc -z -w 1 10.255.255.10 3000 >/dev/null 2>&1; then
  fail "staff seharusnya diblokir mengakses segmen mgmt (10.255.255.10:3000)"
fi

DMESG_TAIL="$(dmesg | tail -n 80 || true)"
if ! grep -q "FW-DROP" <<< "$DMESG_TAIL"; then
  echo "--- dmesg tail ---" >&2
  echo "$DMESG_TAIL" | tail -n 15 >&2
  echo "--- rtr nft counters ---" >&2
  docker exec rtr nft list ruleset | tail -n 15 >&2 || true
  fail "Log FW-DROP tidak ditemukan di dmesg host"
fi

ATTACKER_LOGGED=false
for _ in $(seq 1 25); do
  if grep -q '"203.0.113.66"' "$CONN_LOG" 2>/dev/null; then
    ATTACKER_LOGGED=true
    break
  fi
  sleep 1
done
[ "$ATTACKER_LOGGED" = "true" ] || fail "Percobaan attacker (203.0.113.66) tidak tercatat di conn.log (seharusnya tertangkap pra-firewall)"
pass "Firewall memblokir trafik terlarang (FW-DROP di dmesg) & Zeek tetap mencatatnya pra-firewall"

echo "== 7/7 Menjalankan uji cepat engine sample (run_demo.sh)"
bash "$ROOT/tests/run_demo.sh" >/dev/null
pass "Engine unit/sample demo (run_demo.sh) lulus"

echo ""
echo "SEMUA VERIFIKASI ARSITEKTUR V2 LULUS."
