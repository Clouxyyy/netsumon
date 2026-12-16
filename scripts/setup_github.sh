#!/usr/bin/env bash
# Buat label, milestone, issue, dan GitHub Project board untuk repo ini.
# Idempotent: aman dijalankan berkali-kali (tidak menduplikasi).
#
# Pakai:
#   scripts/setup_github.sh --dry-run     # lihat rencana, tidak mengubah apa pun
#   scripts/setup_github.sh               # buat semuanya
#   scripts/setup_github.sh --no-project  # hanya label+milestone+issue
#   scripts/setup_github.sh --install-gh  # unduh gh ke ~/.local/bin dulu
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST="$HERE/seed_issues.json"
PROJECT_TITLE="${PROJECT_TITLE:-netsumon}"
DRY_RUN=0
DO_PROJECT=1
INSTALL_GH=0

# Temukan gh yang dipasang manual di ~/.local/bin
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) PATH="$HOME/.local/bin:$PATH" ;; esac
export PATH

# Cegah dua run bersamaan (pernah menyebabkan issue duplikat).
LOCK="${TMPDIR:-/tmp}/netsumon-setup.lock"
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOCK"
  flock -n 9 || { echo "ERROR: skrip lain sedang berjalan (lock: $LOCK)"; exit 1; }
fi

# ==== ISI HANDLE GITHUB ASLI DI SINI ====
declare -A MEMBER_HANDLES=(
  [M1]="zaro"
  [M2]="Naeriz"
  [M3]="Clouxyyy"
  [M4]="fill"
  [M5]="Bila"
  [M6]="mallikha"
)

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --no-project) DO_PROJECT=0 ;;
    --install-gh) INSTALL_GH=1 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "argumen tidak dikenal: $arg" >&2; exit 2 ;;
  esac
done

log() { printf '%s\n' "$*"; }
run() { if [ "$DRY_RUN" -eq 1 ]; then log "  [dry] $*"; else "$@"; fi; }

install_gh() {
  local ver url
  ver="$(curl -fsSL https://api.github.com/repos/cli/cli/releases/latest | jq -r .tag_name | sed 's/^v//')"
  url="https://github.com/cli/cli/releases/download/v${ver}/gh_${ver}_linux_amd64.tar.gz"
  log "Mengunduh gh v${ver} ..."
  mkdir -p "$HOME/.local/bin"
  curl -fsSL "$url" | tar -xz -C /tmp/opencode
  cp "/tmp/opencode/gh_${ver}_linux_amd64/bin/gh" "$HOME/.local/bin/gh"
  export PATH="$HOME/.local/bin:$PATH"
  log "gh terpasang di $HOME/.local/bin/gh (pastikan ada di PATH)."
}

if ! command -v gh >/dev/null 2>&1; then
  if [ "$INSTALL_GH" -eq 1 ]; then
    install_gh
  else
    log "ERROR: gh belum terpasang. Jalankan ulang dengan --install-gh, atau pasang manual:"
    log "  https://github.com/cli/cli#installation"
    exit 1
  fi
fi

if ! gh auth status >/dev/null 2>&1; then
  log "ERROR: belum login. Jalankan: gh auth login -h github.com"
  log "Untuk board, tambahkan scope project: gh auth refresh -s project,read:project"
  exit 1
fi

REPO_FULL="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
OWNER="${REPO_FULL%%/*}"
log "Repo: $REPO_FULL"
[ -f "$MANIFEST" ] || { log "ERROR: manifest tidak ada: $MANIFEST"; exit 1; }

# ---------- Labels ----------
log ""
log "== Labels =="
while IFS=$'\t' read -r name color desc; do
  log "  label: $name"
  run gh label create "$name" --color "$color" --description "$desc" --force >/dev/null
done < <(jq -r '.labels[] | [.name, .color, .description] | @tsv' "$MANIFEST")

# ---------- Milestones ----------
log ""
log "== Milestones =="
EXISTING_MS="$(gh api "repos/$REPO_FULL/milestones?state=all&per_page=100" --jq '.[].title' 2>/dev/null || true)"
while IFS=$'\t' read -r title desc; do
  if printf '%s\n' "$EXISTING_MS" | grep -Fxq "$title"; then
    log "  milestone sudah ada: $title"
  else
    log "  milestone: $title"
    run gh api "repos/$REPO_FULL/milestones" -f title="$title" -f description="$desc" >/dev/null
  fi
done < <(jq -r '.milestones[] | [.title, .description] | @tsv' "$MANIFEST")

# ---------- Issues ----------
log ""
log "== Issues =="
EXISTING_ISSUES="$(gh issue list --state all --limit 500 --json title -q '.[].title' 2>/dev/null || true)"
CREATED_URLS=()
COUNT_CREATED=0
COUNT_SKIP=0

while IFS=$'\t' read -r title labels milestone owner; do
  if printf '%s\n' "$EXISTING_ISSUES" | grep -Fxq "$title"; then
    COUNT_SKIP=$((COUNT_SKIP + 1))
    continue
  fi
  body="$(jq -r --arg t "$title" '.issues[] | select(.title == $t) | .body' "$MANIFEST")"
  log "  + $title"
  if [ "$DRY_RUN" -eq 1 ]; then
    log "    [dry] gh issue create ... labels=$labels milestone=$milestone"
    continue
  fi
  url="$(gh issue create --title "$title" --body "$body" \
        --label "$labels" --milestone "$milestone" 2>/dev/null | tail -1)"
  CREATED_URLS+=("$url")
  COUNT_CREATED=$((COUNT_CREATED + 1))

  handle="${MEMBER_HANDLES[$owner]:-}"
  if [ -n "$handle" ] && [ "$owner" != "all" ]; then
    gh issue edit "$url" --add-assignee "${handle#@}" >/dev/null 2>&1 || log "    (gagal assign $handle)"
  fi
done < <(jq -r '.issues[] | [.title, (.labels | join(",")), .milestone, .owner] | @tsv' "$MANIFEST")

log "  dibuat: $COUNT_CREATED, dilewati (sudah ada): $COUNT_SKIP"

# ---------- Project board ----------
if [ "$DO_PROJECT" -eq 1 ]; then
  log ""
  log "== Project board =="
  if ! gh auth status 2>/dev/null | grep -qi "project"; then
    log "  PERINGATAN: token mungkin belum punya scope project."
    log "  Jalankan: gh auth refresh -s project,read:project"
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    log "  [dry] gh project create --owner $OWNER --title $PROJECT_TITLE"
  else
    NUM="$(gh project list --owner "$OWNER" --format json 2>/dev/null | jq -r --arg t "$PROJECT_TITLE" '.projects[] | select(.title==$t) | .number' | head -1)"
    if [ -z "${NUM:-}" ]; then
      NUM="$(gh project create --owner "$OWNER" --title "$PROJECT_TITLE" --format json -q .number)"
      log "  project dibuat: #$NUM"
    else
      log "  project sudah ada: #$NUM"
    fi
    ALL_URLS="$(gh issue list --state all --limit 500 --json url -q '.[].url')"
    while read -r u; do
      [ -z "$u" ] && continue
      gh project item-add "$NUM" --owner "$OWNER" --url "$u" >/dev/null 2>&1 || true
    done <<< "$ALL_URLS"
    log "  item ditambahkan ke project #$NUM"
    log "  Buka: https://github.com/users/$OWNER/projects/$NUM"

    if [ -x "$HERE/board.sh" ]; then
      log "  menyamakan kolom Todo/In Progress/Done ..."
      PROJECT_TITLE="$PROJECT_TITLE" "$HERE/board.sh" --sync || log "  (board.sh --sync gagal; jalankan manual)"
    fi
  fi
fi

log ""
log "Selesai. Cek: gh issue list --limit 100"
