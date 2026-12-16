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
echo "$SEN_IPS" | grep -q "^10\.255\.255\.10/" || fail "Sensor tidak berada di mgmt 10.255.255.10"
if echo "$SEN_IPS" | grep -vq "^10\.255\.255\."; then
  fail "Sensor memiliki IP di luar mgmt: $SEN_IPS"
fi
pass "Sensor terisolasi di mgmt tanpa IP di zona data"

DATA_IFACES="$(nsenter -t "$RTR_PID" -n ip -o -4 addr show | awk '!/10\.255\.255\./ && !/127\.0\.0\.1/ {print $2}' | sort -u)"
for iface in $DATA_IFACES; do
  nsenter -t "$RTR_PID" -n tc filter show dev "$iface" ingress | grep -q "mirred" || \
    fail "Mirror tc mirred tidak aktif pada rtr:$iface"
done
MGMT_IF="$(nsenter -t "$RTR_PID" -n ip -o -4 addr show | awk '/10\.255\.255\./ {print $2; exit}')"
if [ -n "$MGMT_IF" ] && nsenter -t "$RTR_PID" -n tc filter show dev "$MGMT_IF" ingress | grep -q "mirred"; then
  fail "Interface mgmt ($MGMT_IF) ikut ter-mirror — seharusnya dikecualikan"
fi
pass "tc mirred aktif pada semua interface data/transit & mengecualikan mgmt"

echo "== 3/7 Memeriksa ruleset firewall nftables di rtr"
docker exec rtr nft list ruleset | grep -q "policy drop" || fail "Policy default-deny tidak ditemukan di rtr"
docker exec rtr nft list ruleset | grep -q "FW-DROP" || fail "Aturan log FW-DROP tidak ditemukan di rtr"
pass "Firewall nftables default-deny terpasang di rtr"

echo "== 4/7 Memeriksa header Ethernet asli (non-SLL) di mon0p"
docker exec staff sh -c 'command -v curl >/dev/null 2>&1' || fail "curl tidak tersedia di container staff (rebuild image dengan: sudo bash infra/up.sh)"
(
  sleep 1
  docker exec staff curl -sf --max-time 3 http://172.16.10.10 >/dev/null || echo "[WARN] staff -> web gagal saat capture tcpdump" >&2
  docker exec staff curl -sf --max-time 3 http://203.0.113.80 >/dev/null || echo "[WARN] staff -> inet gagal saat capture tcpdump" >&2
) &
TCPDUMP_OUT="$(nsenter -t "$SEN_PID" -n timeout 10 tcpdump -ni mon0p -l -c 4 -e 2>&1 || true)"
echo "$TCPDUMP_OUT" | grep -qiE '([0-9a-f]{2}:){5}[0-9a-f]{2} > ([0-9a-f]{2}:){5}[0-9a-f]{2}' || {
  echo "$TCPDUMP_OUT"
  fail "Header MAC Ethernet tidak terlihat di mon0p (indikasi SLL atau tidak ada paket)"
}
if echo "$TCPDUMP_OUT" | grep -qi "Linux cooked"; then
  fail "mon0p masih menggunakan Linux cooked capture (SLL)"
fi
pass "Frame Ethernet L2 utuh (MAC asli terlihat, bukan SLL)"

echo "== 5/7 Menguji alur yang diizinkan & memverifikasi log Zeek (pre-NAT + orig_l2_addr)"
docker exec staff sh -c 'curl -sf --max-time 5 http://172.16.10.10 >/dev/null' || fail "staff -> web (DMZ) gagal"
docker exec staff sh -c 'curl -sf --max-time 5 http://203.0.113.80 | grep -q good.test' || fail "staff -> inet (via NAT edge) gagal"
docker exec staff sh -c 'nslookup good.test 172.16.10.53 >/dev/null 2>&1 || dig +short @172.16.10.53 good.test | grep -q 203.0.113.80' || fail "DNS internal 172.16.10.53 gagal"
pass "Konektivitas yang diizinkan (staff->web, staff->inet, staff->dns) berhasil"

# Tunggu hingga Zeek menulis conn.log (standalone Zeek menulis ke /logs/conn.log)
CONN_LOG=""
for _ in $(seq 1 20); do
  for candidate in "$ROOT/sensor/logs/current/conn.log" "$ROOT/sensor/logs/conn.log"; do
    if [ -f "$candidate" ] && grep -q '"192.168.10.10"' "$candidate" 2>/dev/null; then
      CONN_LOG="$candidate"
      break 2
    fi
  done
  FOUND="$(find "$ROOT/sensor/logs" -maxdepth 2 -name 'conn*.log' 2>/dev/null | head -n 1 || true)"
  if [ -n "$FOUND" ] && grep -q '"192.168.10.10"' "$FOUND" 2>/dev/null; then
    CONN_LOG="$FOUND"
    break
  fi
  sleep 1
done
[ -n "$CONN_LOG" ] || fail "conn.log dengan IP 192.168.10.10 belum terbentuk di sensor/logs"

grep -q '"192.168.10.10"' "$CONN_LOG" || fail "IP asli staff (192.168.10.10) tidak ditemukan di conn.log"
if grep -q '"id.orig_h":"203.0.113.1"' "$CONN_LOG"; then
  fail "IP post-NAT edge (203.0.113.1) muncul sebagai orig_h di conn.log"
fi
grep -q '"orig_l2_addr"' "$CONN_LOG" || fail "Field orig_l2_addr tidak ditemukan di conn.log"
pass "Zeek mencatat IP pra-NAT asli (192.168.10.10) dan orig_l2_addr tanpa salinan NAT"

echo "== 6/7 Menguji penegakan firewall (attacker->:22 & staff->mgmt) + pre-firewall visibility"
# Pastikan koneksi ke :22 dan ke mgmt gagal (ditolak firewall)
if docker exec attacker nc -z -w 2 203.0.113.1 22 >/dev/null 2>&1; then
  fail "attacker seharusnya diblokir saat mengakses 203.0.113.1:22"
fi
if docker exec staff nc -z -w 2 10.255.255.10 3000 >/dev/null 2>&1; then
  fail "staff seharusnya diblokir mengakses segmen mgmt (10.255.255.10:3000)"
fi
sleep 2

dmesg | tail -n 50 | grep -q "FW-DROP" || fail "Log FW-DROP tidak ditemukan di dmesg host"
grep -q '"203.0.113.66"' "$CONN_LOG" || fail "Percobaan attacker (203.0.113.66) tidak tercatat di conn.log (seharusnya tertangkap pra-firewall)"
pass "Firewall memblokir trafik terlarang (FW-DROP di dmesg) & Zeek tetap mencatatnya pra-firewall"

echo "== 7/7 Menjalankan uji cepat engine sample (run_demo.sh)"
bash "$ROOT/tests/run_demo.sh" >/dev/null
pass "Engine unit/sample demo (run_demo.sh) lulus"

echo ""
echo "SEMUA VERIFIKASI ARSITEKTUR V2 LULUS."
