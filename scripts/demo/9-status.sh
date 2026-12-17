#!/usr/bin/env bash
# 9-status.sh — satu tampilan kondisi lab. Tidak mengubah apa pun.
#   sudo bash scripts/demo/9-status.sh
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

need_root "$@"
need_cmds docker python3

step "Container"
printf '  %-14s %-10s %s\n' "NAMA" "STATUS" "CATATAN"
docker ps --format '{{.Names}}\t{{.Status}}' | sort | while IFS=$'\t' read -r name status; do
  note=""
  case "$name" in
    ntopng|sensor) note="port 3000" ;;
    siem-grafana)  note="port 3001" ;;
    siem-loki)     note="port 3100 (localhost)" ;;
    engine)        note="ingest+detect tiap 10s" ;;
  esac
  printf '  %-14s %-10s %s\n' "$name" "${status%% *}" "$note"
done

step "Baseline & alert"
if container_up engine; then
  docker exec engine python3 -c "
import sqlite3, os
c = sqlite3.connect('/data/netsumon.sqlite')
g = lambda k: (c.execute('select value from meta where key=?', (k,)).fetchone() or [None])[0]
print('  frozen   :', g('frozen'))
print('  freeze_ts:', g('freeze_ts'))
print('  flows    :', c.execute('select count(*) from flows').fetchone()[0])
print('  dns      :', c.execute('select count(*) from dns').fetchone()[0])
print('  pairs    :', c.execute('select count(*) from baseline_stats').fetchone()[0])
print('  known_mac:', c.execute('select count(*) from known_macs').fetchone()[0])
"
  echo "  alerts   : $(alert_count)"
else
  bad "engine tidak berjalan"
fi

step "Alert per rule"
if [ -f "$ALERTS" ] && [ -s "$ALERTS" ]; then
  python3 - "$ALERTS" <<'PY'
import collections, json, sys
c = collections.Counter()
t = collections.Counter()
for line in open(sys.argv[1]):
    line = line.strip()
    if not line:
        continue
    a = json.loads(line)
    c[a["rule"]] += 1
    t[a["triage"]] += 1
for rule, n in sorted(c.items()):
    print("  %-14s %d" % (rule, n))
print("  triage:", dict(t))
PY
else
  warn "belum ada alert"
fi

step "Layanan"
printf '  %-22s %s\n' "Loki /ready" "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3100/ready 2>/dev/null || echo 000)"
printf '  %-22s %s\n' "Grafana /api/health" "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3001/api/health 2>/dev/null || echo 000)"
printf '  %-22s %s\n' "ntopng /" "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/ 2>/dev/null || echo 000)"

step "Capture"
if container_up sensor; then
  SEN_PID="$(docker inspect -f '{{.State.Pid}}' sensor)"
  if nsenter -t "$SEN_PID" -n ip link show mon0p >/dev/null 2>&1; then
    ok "mon0p ada"
  else
    bad "mon0p tidak ada — jalankan sudo bash infra/up.sh"
  fi
fi
echo "  log Zeek: $(find "$LOGS" -name '*.log' 2>/dev/null | wc -l | tr -d ' ') file, $(du -sh "$LOGS" 2>/dev/null | cut -f1) total"

step "Validasi skema"
if [ -s "$ALERTS" ]; then
  ( cd "$ROOT" && python3 tools/validate_alerts.py "$ALERTS" ) || true
else
  warn "tidak ada file alert untuk divalidasi"
fi

echo
tunnel_hint