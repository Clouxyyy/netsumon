#!/bin/sh
# Verifikasi capture fabric + firewall arsitektur v2. Jalankan sebagai root.
set -u
cd "$(dirname "$0")/.."

fail=0
ok()  { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fail=1; }

check() {
  desc=$1
  shift
  if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi
}

check "rtr hidup" docker exec rtr true
check "sensor hidup" docker exec sensor true
check "mon0p ada di sensor" docker exec sensor test -e /sys/class/net/mon0p
check "nft default-deny terpasang" docker exec rtr sh -c "nft list ruleset | grep -q 'policy drop'"

# Container alpine meng-install paket saat start; tunggu siap sebelum menguji.
wait_cmd() {
  desc=$1; ctr=$2; cmd=$3; n=0
  while [ "$n" -lt 180 ]; do
    if docker exec "$ctr" sh -c "$cmd" >/dev/null 2>&1; then ok "$desc"; return 0; fi
    n=$((n + 1)); sleep 2
  done
  bad "$desc"
}
wait_cmd "staff siap (default route)" staff "ip route | grep -q default"
wait_cmd "attacker siap (nmap)" attacker "command -v nmap"

# Trafik normal: internal, keluar, dan DNS (resolver lab eksplisit).
check "staff -> web (ping)" docker exec staff ping -c 1 -W 3 172.16.10.10
check "staff -> inet (ping)" docker exec staff ping -c 1 -W 3 203.0.113.80
check "staff resolusi good.test" docker exec staff nslookup good.test 172.16.10.53

# Serangan dari internet: 80 diizinkan, 22 ditolak rtr.
docker exec attacker nmap -Pn -p 80 172.16.10.10 >/dev/null 2>&1 || true
docker exec attacker nmap -Pn -p 22 172.16.10.10 >/dev/null 2>&1 || true
sleep 3

if docker exec rtr sh -c 'dmesg | grep -q FW-DROP' 2>/dev/null || dmesg 2>/dev/null | grep -q FW-DROP; then
  ok "percobaan yang ditolak tercatat (FW-DROP)"
else
  bad "percobaan yang ditolak tidak tercatat (FW-DROP)"
fi

# Beri Zeek waktu inisialisasi + menulis log (retry, bukan sleep sekali).
retry_grep() {
  desc=$1
  script=$2
  n=0
  while [ "$n" -lt 20 ]; do
    if docker exec sensor sh -c "$script" 2>/dev/null; then ok "$desc"; return 0; fi
    n=$((n + 1)); sleep 1
  done
  bad "$desc"
}

retry_grep "conn.log berisi IP internal asli" \
  "grep -q '\"id.orig_h\":\"192.168.10.10\"' /logs/conn.log"
retry_grep "MAC asli tercatat (orig_l2_addr)" \
  "grep -q '\"orig_l2_addr\":\"[0-9a-f]' /logs/conn.log"
retry_grep "trafik keluar terlihat pra-NAT" \
  "grep '\"id.orig_h\":\"192.168.10.10\"' /logs/conn.log | grep -q '\"id.resp_h\":\"203.0.113.80\"'"

if [ "$fail" -ne 0 ]; then
  echo "GAGAL: ada pemeriksaan yang tidak lolos" >&2
  exit 1
fi
echo "OK: semua pemeriksaan lolos"
