#!/bin/sh
# Bangun capture fabric v2: veth mon0/mon0p + tc mirror di semua interface data rtr.
# Jalankan sebagai root, setelah `docker compose up -d`.
set -eu
cd "$(dirname "$0")/.."

wait_running() {
  n=0
  while [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null || echo false)" != "true" ]; do
    n=$((n + 1))
    if [ "$n" -gt 60 ]; then
      echo "ERROR: container $1 tidak hidup" >&2
      exit 1
    fi
    sleep 1
  done
}

wait_running rtr
wait_running sensor

# Tunggu sampai `apk add` + `nft -f` di rtr selesai (container "Running" lebih dulu).
n=0
until docker exec rtr sh -c 'nft list ruleset 2>/dev/null | grep -q "table inet fw"'; do
  n=$((n + 1))
  if [ "$n" -gt 120 ]; then
    echo "ERROR: ruleset rtr tidak terpasang (cek: docker logs rtr)" >&2
    exit 1
  fi
  sleep 1
done

RTR=$(docker inspect -f '{{.State.Pid}}' rtr)
SEN=$(docker inspect -f '{{.State.Pid}}' sensor)

# Bersihkan sisa veth dari run sebelumnya.
nsenter -t "$RTR" -n ip link del mon0 2>/dev/null || true
nsenter -t "$SEN" -n ip link del mon0p 2>/dev/null || true
ip link del mon0 2>/dev/null || true

ip link add mon0 type veth peer name mon0p
ip link set mon0 netns "$RTR"
ip link set mon0p netns "$SEN"
nsenter -t "$RTR" -n ip link set mon0 up
nsenter -t "$SEN" -n ip link set mon0p up

mirrored=0
# Jangan pakai `ls /sys/class/net`: sysfs mengikuti mount namespace host, bukan netns
# container. `ip -o link` di dalam netns adalah sumber yang benar.
for i in $(nsenter -t "$RTR" -n ip -o link show \
           | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^eth'); do
  addr=$(nsenter -t "$RTR" -n ip -4 -o addr show dev "$i" | awk '{print $4}')
  case "$addr" in
    10.255.255.*) continue ;;   # mgmt tidak di-mirror
  esac
  nsenter -t "$RTR" -n tc qdisc del dev "$i" clsact 2>/dev/null || true
  nsenter -t "$RTR" -n tc qdisc add dev "$i" clsact
  nsenter -t "$RTR" -n tc filter add dev "$i" ingress \
    matchall action mirred egress mirror dev mon0
  mirrored=$((mirrored + 1))
done

if [ "$mirrored" -eq 0 ]; then
  echo "ERROR: tidak ada interface data yang di-mirror" >&2
  exit 1
fi

echo "OK: mon0p siap, $mirrored interface rtr di-mirror"
