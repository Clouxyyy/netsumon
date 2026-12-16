#!/bin/sh
# Verifikasi capture fabric + firewall arsitektur v2. Jalankan sebagai root.
set -u
cd "$(dirname "$0")/.."

fail=0
check() {
  desc=$1
  shift
  if "$@" >/dev/null 2>&1; then
    echo "ok   - $desc"
  else
    echo "FAIL - $desc"
    fail=1
  fi
}

check "rtr hidup" docker exec rtr true
check "sensor hidup" docker exec sensor true
check "mon0p ada di sensor" docker exec sensor test -e /sys/class/net/mon0p
check "nft default-deny terpasang" docker exec rtr sh -c "nft list ruleset | grep -q 'policy drop'"

# Trafik normal: internal, keluar, dan DNS.
check "staff -> web (ping)" docker exec staff ping -c 1 -W 3 172.16.10.10
check "staff -> inet (ping)" docker exec staff ping -c 1 -W 3 203.0.113.80
check "staff resolusi good.test" docker exec staff nslookup good.test

# Serangan dari internet: 80 diizinkan, 22 ditolak rtr.
docker exec attacker nmap -Pn -p 80 172.16.10.10 >/dev/null 2>&1 || true
docker exec attacker nmap -Pn -p 22 172.16.10.10 >/dev/null 2>&1 || true
sleep 3

if docker exec rtr sh -c 'dmesg | grep -q FW-DROP' 2>/dev/null || dmesg 2>/dev/null | grep -q FW-DROP; then
  echo "ok   - percobaan yang ditolak tercatat (FW-DROP)"
else
  echo "FAIL - percobaan yang ditolak tidak tercatat (FW-DROP)"
  fail=1
fi

# Beri Zeek waktu menulis log.
sleep 3

check "conn.log berisi IP internal asli" \
  docker exec sensor sh -c "grep -q '\"id.orig_h\":\"192.168.10.10\"' /logs/current/conn.log"
check "MAC asli tercatat (orig_l2_addr)" \
  docker exec sensor sh -c "grep -q '\"orig_l2_addr\":\"[0-9a-f]' /logs/current/conn.log"
check "trafik keluar terlihat pra-NAT" \
  docker exec sensor sh -c "grep '\"id.orig_h\":\"192.168.10.10\"' /logs/current/conn.log | grep -q '\"id.resp_h\":\"203.0.113.80\"'"

if [ "$fail" -ne 0 ]; then
  echo "GAGAL: ada pemeriksaan yang tidak lolos" >&2
  exit 1
fi
echo "OK: semua pemeriksaan lolos"
