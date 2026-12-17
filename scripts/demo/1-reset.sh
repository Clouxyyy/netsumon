#!/usr/bin/env bash
# 1-reset.sh — kembalikan lab ke kondisi bersih (tanpa alert, tanpa log lama).
#   sudo bash scripts/demo/1-reset.sh                  # tanya dulu
#   sudo DEMO_YES=1 bash scripts/demo/1-reset.sh       # tanpa tanya
#   sudo KEEP_EVIDENCE=1 bash scripts/demo/1-reset.sh  # simpan alerts.jsonl dulu
#
# Yang dihapus: data/* (sqlite + alerts.jsonl), sensor/logs/*, volume Loki+posisi Promtail.
# Container TIDAK dihapus; hanya di-stop sebentar agar tidak menulis saat file dihapus.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

need_root "$@"
need_cmds docker

step "Rencana reset"
cat <<'PLAN'
  1. stop engine + sensor (agar tidak menulis saat file dihapus)
  2. hapus data/netsumon.sqlite dan data/alerts.jsonl
  3. hapus sensor/logs/* (log Zeek lama)
  4. hapus volume Loki + posisi Promtail (riwayat dashboard)
  5. nyalakan engine + sensor lagi
  6. jalankan infra/up.sh (veth, tc mirred, nft)
PLAN
confirm "Lanjutkan reset?" || { warn "dibatalkan"; exit 0; }

step "1/6 Stop engine & sensor"
lab stop engine sensor >/dev/null 2>&1 || true
ok "engine & sensor berhenti"

step "2/6 Simpan bukti (opsional)"
if [ "${KEEP_EVIDENCE:-0}" = "1" ] && [ -s "$ALERTS" ]; then
  mkdir -p "$ROOT/docs/evidence"
  stamp="$(date +%Y%m%d-%H%M%S)"
  cp "$ALERTS" "$ROOT/docs/evidence/alerts-$stamp.jsonl"
  ok "alerts disalin ke docs/evidence/alerts-$stamp.jsonl"
else
  ok "tidak menyimpan bukti (set KEEP_EVIDENCE=1 untuk menyimpan)"
fi

step "3/6 Hapus data engine & log Zeek"
rm -f "$DB" "$ALERTS"
rm -rf "${LOGS:?}"/*
ok "data/ dan sensor/logs/ bersih"

step "4/6 Hapus volume Loki & posisi Promtail"
siem down >/dev/null 2>&1 || true
for v in "${LOKI_VOLUMES[@]}"; do
  if docker volume inspect "$v" >/dev/null 2>&1; then
    docker volume rm "$v" >/dev/null 2>&1 && ok "volume $v dihapus" || warn "gagal hapus $v (mungkin masih dipakai)"
  else
    ok "volume $v sudah tidak ada"
  fi
done

step "5/6 Nyalakan kembali engine & sensor"
lab up -d engine sensor >/dev/null
wait_up engine 60 && ok "engine hidup" || bad "engine belum hidup"
wait_up sensor 60 && ok "sensor hidup" || bad "sensor belum hidup"

step "6/6 infra/up.sh (veth + tc + nft)"
bash "$ROOT/infra/up.sh" >/dev/null
ok "infra/up.sh selesai"

step "Hasil"
ok "alert: $(alert_count) (harus 0)"
ok "log Zeek: $(find "$LOGS" -name 'conn*.log' 2>/dev/null | wc -l | tr -d ' ') file conn"
warn "baseline BELUM di-freeze — jalankan 'sudo bash scripts/demo/2-setup.sh'"
echo
echo "Langkah berikutnya: sudo bash scripts/demo/2-setup.sh"