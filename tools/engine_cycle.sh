#!/bin/sh
# One-shot operator helper inside the engine container (or locally):
# ingest every Zeek log, freeze the baseline, then detect into alerts.jsonl.
#
#   docker exec engine sh /app/tools/engine_cycle.sh freeze
#   docker exec engine sh /app/tools/engine_cycle.sh detect
set -eu

DB="${NETSUMON_DB:-/data/netsumon.sqlite}"
ALERTS="${NETSUMON_ALERTS:-/data/alerts.jsonl}"
LOGS="${NETSUMON_LOGS:-/logs}"

case "${1:-detect}" in
  freeze)
    python3 -m engine.watch --logs "$LOGS" --db "$DB" --alerts "$ALERTS" --once
    python3 -m engine.cli --db "$DB" baseline --freeze
    ;;
  detect)
    python3 -m engine.watch --logs "$LOGS" --db "$DB" --alerts "$ALERTS" --once
    ;;
  preview)
    python3 -m engine.watch --logs "$LOGS" --db "$DB" --alerts "$ALERTS" --once
    python3 -m engine.cli --db "$DB" baseline
    ;;
  *)
    echo "usage: $0 {freeze|detect|preview}" >&2
    exit 2
    ;;
esac
