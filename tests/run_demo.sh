#!/usr/bin/env bash
# One-command demo: reset -> ingest normal -> freeze -> ingest cards -> detect -> validate.
# Usage: tests/run_demo.sh [db_path] [alerts_path]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DB="${1:-${TMPDIR:-/tmp}/netsumon-demo.sqlite}"
OUT="${2:-${TMPDIR:-/tmp}/alerts.jsonl}"
rm -f "$DB" "$OUT"

echo "== 1/5 ingest normal traffic"
python3 -m engine.cli --db "$DB" ingest \
  --conn tests/sample/conn.normal.log --dns tests/sample/dns.normal.log

echo "== 2/5 freeze baseline"
python3 -m engine.cli --db "$DB" baseline --freeze

echo "== 3/5 detect on normal only (expect 0 alerts)"
python3 -m engine.cli --db "$DB" detect

echo "== 4/5 ingest attack cards"
python3 -m engine.cli --db "$DB" ingest \
  --conn tests/sample/conn.attack.log --dns tests/sample/dns.attack.log

echo "== 5/5 detect (expect 4 alerts)"
python3 -m engine.cli --db "$DB" detect --out "$OUT"

python3 tools/validate_alerts.py "$OUT"
echo "alerts: $OUT"
