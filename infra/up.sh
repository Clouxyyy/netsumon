#!/usr/bin/env bash
# Orkes tunggal arsitektur v2:
#   docker compose up -> pasang veth mon0/mon0p -> pasang tc mirred ingress rtr -> muat nftables -> cek rute
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ "$(id -u)" -ne 0 ]; then
  echo "Harus dijalankan sebagai root (karena butuh ip link / nsenter / tc): sudo bash infra/up.sh" >&2
  exit 1
fi

for cmd in docker nsenter ip tc; do
  command -v "$cmd" >/dev/null 2>&1 || {
    echo "Perintah '$cmd' tidak ditemukan di host VM." >&2
    exit 1
  }
done

mkdir -p "$ROOT/sensor/logs"

# Izinkan kernel mencatat log nftables (FW-DROP) dari netns container rtr ke dmesg host
modprobe nf_log_syslog >/dev/null 2>&1 || modprobe nf_log_ipv4 >/dev/null 2>&1 || true
sysctl -w net.netfilter.nf_log_all_netns=1 >/dev/null 2>&1 || true

echo "== 1/5 Membangun & menyalakan seluruh container v2"
docker compose up -d --build
# Recreate sensor dan SEMUA container yang memakai network_mode: service:sensor.
# `network_mode: service:<name>` mengikat ke ID container saat dibuat, bukan ke
# namanya. Jadi begitu `sensor` di-recreate, ntopng-redis tetap menunjuk ke
# container lama yang sudah dihapus: ntopng lalu crash-loop dengan
# "Redis.cpp: Connection refused" dan port 3000 mati sampai di-recreate.
# ntopng-redis HARUS ikut di daftar ini, bukan hanya sensor + ntopng.
docker compose up -d --force-recreate --no-deps sensor ntopng-redis ntopng

echo "== 2/5 Menunggu container inti siap"
REQUIRED_CONTAINERS=(edge rtr sensor ntopng dns web db staff inet ext attacker)
for name in "${REQUIRED_CONTAINERS[@]}"; do
  for _ in $(seq 1 40); do
    running="$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)"
    [ "$running" = "true" ] && break
    sleep 0.5
  done
  if [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)" != "true" ]; then
    echo "Container '$name' gagal berjalan. Cek: docker compose logs $name" >&2
    exit 1
  fi
done

RTR_PID="$(docker inspect -f '{{.State.Pid}}' rtr)"
SEN_PID="$(docker inspect -f '{{.State.Pid}}' sensor)"

echo "== 3/5 Memasang capture fabric out-of-band (veth mon0 <-> mon0p)"
# Bersihkan interface lama bila up.sh dijalankan ulang tanpa recreate container
nsenter -t "$RTR_PID" -n ip link del mon0 >/dev/null 2>&1 || true
nsenter -t "$SEN_PID" -n ip link del mon0p >/dev/null 2>&1 || true
ip link del mon0 >/dev/null 2>&1 || true

ip link add mon0 type veth peer name mon0p
ip link set mon0 netns "$RTR_PID"
ip link set mon0p netns "$SEN_PID"
nsenter -t "$RTR_PID" -n ip link set mon0 up
nsenter -t "$SEN_PID" -n ip link set mon0p up promisc on

echo "== 4/5 Memasang tc mirred pada ingress semua interface data/transit di rtr (kecuali mgmt)"
DATA_IFACES="$(nsenter -t "$RTR_PID" -n ip -o -4 addr show | awk '!/10\.255\.255\./ && !/127\.0\.0\.1/ {print $2}' | sort -u)"
if [ -z "$DATA_IFACES" ]; then
  echo "Tidak ada interface data/transit yang ditemukan di rtr." >&2
  exit 1
fi

for iface in $DATA_IFACES; do
  nsenter -t "$RTR_PID" -n tc qdisc replace dev "$iface" clsact
  nsenter -t "$RTR_PID" -n tc filter del dev "$iface" ingress >/dev/null 2>&1 || true
  nsenter -t "$RTR_PID" -n tc filter add dev "$iface" ingress \
    matchall action mirred egress mirror dev mon0
  echo "   mirroring aktif: rtr:$iface (ingress) -> mon0 -> sensor:mon0p"
done

echo "== 5/5 Memastikan rute & memuat aturan nftables di edge dan rtr"
docker exec edge sh -c '
  sysctl -w net.ipv4.ip_forward=1 >/dev/null
  TRANSIT_IF=$(ip -o -4 addr show | awk "/10\.255\.0\./ {print \$2; exit}")
  ip route replace 192.168.10.0/24 via 10.255.0.1 dev "$TRANSIT_IF"
  ip route replace 172.16.10.0/24 via 10.255.0.1 dev "$TRANSIT_IF"
  ip route replace 172.16.20.0/24 via 10.255.0.1 dev "$TRANSIT_IF"
  nft -f /etc/nftables.d/edge.nft
'

docker exec rtr sh -c '
  sysctl -w net.ipv4.ip_forward=1 >/dev/null
  TRANSIT_IF=$(ip -o -4 addr show | awk "/10\.255\.0\./ {print \$2; exit}")
  ip route replace default via 10.255.0.2 dev "$TRANSIT_IF"
  nft -f /etc/nftables.d/firewall.nft
'

EDGE_NFT="$(docker exec edge nft list ruleset 2>&1 || true)"
if ! grep -q "masquerade" <<< "$EDGE_NFT"; then
  echo "$EDGE_NFT" >&2
  echo "Gagal memastikan aturan NAT masquerade di edge." >&2
  exit 1
fi

RTR_NFT="$(docker exec rtr nft list ruleset 2>&1 || true)"
if ! grep -q "policy drop" <<< "$RTR_NFT"; then
  echo "$RTR_NFT" >&2
  echo "Gagal memastikan policy drop di rtr." >&2
  exit 1
fi

echo "Selesai. Jalankan 'sudo bash infra/verify.sh' untuk memverifikasi topologi, mirror, L2 MAC, dan firewall."
