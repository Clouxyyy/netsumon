#!/usr/bin/env bash
# Ringkasan progress dari GitHub Issues: kanban Todo / In Progress / Done.
#   scripts/progress.sh            # cetak ke layar
#   scripts/progress.sh --write    # tulis juga ke docs/PROGRESS.md
#
# Pemetaan kolom (selaras scripts/board.sh --sync):
#   Done        = issue CLOSED
#   In Progress = OPEN dan punya assignee
#   Todo        = OPEN tanpa assignee
set -euo pipefail

WRITE=0
[ "${1:-}" = "--write" ] && WRITE=1

# Temukan gh yang dipasang manual di ~/.local/bin
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) PATH="$HOME/.local/bin:$PATH" ;; esac
export PATH

command -v gh >/dev/null || { echo "gh belum terpasang"; exit 1; }
command -v jq >/dev/null || { echo "jq belum terpasang"; exit 1; }

REPO_FULL="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
DATA="$(gh issue list --state all --limit 500 --json number,title,state,labels,milestone,assignees)"

bar() { # persen -> bar 10 sel
  local pct="$1" filled=$(( $1 / 10 )) empty=$(( 10 - $1 / 10 ))
  local f="" e=""
  for ((i=0;i<filled;i++)); do f+="█"; done
  for ((i=0;i<empty;i++)); do e+="░"; done
  printf '%s%s' "$f" "$e"
}

render() {
  local total done_n doing_n todo_n
  total="$(echo "$DATA" | jq 'length')"
  done_n="$(echo "$DATA" | jq '[.[]|select(.state=="CLOSED")]|length')"
  doing_n="$(echo "$DATA" | jq '[.[]|select(.state=="OPEN" and (.assignees|length)>0)]|length')"
  todo_n="$(echo "$DATA" | jq '[.[]|select(.state=="OPEN" and (.assignees|length)==0)]|length')"
  local pct=0; [ "$total" -gt 0 ] && pct=$(( done_n * 100 / total ))

  echo "# Progress — Network Flow Watch"
  echo ""
  echo "> Dihasilkan dari GitHub Issues. Jangan edit manual; jalankan"
  echo "> \`scripts/progress.sh --write\`. Sumber kebenaran: Issues + Project board."
  echo ""
  echo "**Total:** $total · **Done:** $done_n · **In Progress:** $doing_n · **Todo:** $todo_n"
  echo ""
  echo "\`$(bar "$pct")\` **$pct%** selesai"
  echo ""
  echo "## Ringkasan per modul"
  echo ""
  echo "| Modul | Total | Done | In Progress | Todo | Progress |"
  echo "| :--- | :---: | :---: | :---: | :---: | :--- |"
  for mod in infra sensor engine siem threat-intel tests docs integration; do
    read -r t d p q < <(echo "$DATA" | jq -r --arg m "$mod" '
      [.[] | select(.labels|map(.name)|index($m))] as $x
      | "\($x|length) \($x|map(select(.state=="CLOSED"))|length) \($x|map(select(.state=="OPEN" and (.assignees|length)>0))|length) \($x|map(select(.state=="OPEN" and (.assignees|length)==0))|length)"')
    [ "$t" -eq 0 ] && continue
    local mp=0; [ "$t" -gt 0 ] && mp=$(( d * 100 / t ))
    echo "| \`$mod\` | $t | $d | $p | $q | \`$(bar "$mp")\` $mp% |"
  done
  echo ""
  echo "## Papan (Todo / In Progress / Done)"
  echo ""
  echo "| Todo ($todo_n) | In Progress ($doing_n) | Done ($done_n) |"
  echo "| :--- | :--- | :--- |"
  local maxrows
  maxrows="$(echo "$DATA" | jq '[.[]|select(.state=="OPEN" and (.assignees|length)==0)]|length, ([.[]|select(.state=="OPEN" and (.assignees|length)>0)]|length), ([.[]|select(.state=="CLOSED")]|length)' | sort -n | tail -1)"
  for ((r=0; r<maxrows; r++)); do
    local c1 c2 c3
    c1="$(echo "$DATA" | jq -r --argjson i "$r" '[.[]|select(.state=="OPEN" and (.assignees|length)==0)]|sort_by(.number)|.[$i] // "" | if .=="" then "" else "#\(.number) \(.title)" end')"
    c2="$(echo "$DATA" | jq -r --argjson i "$r" '[.[]|select(.state=="OPEN" and (.assignees|length)>0)]|sort_by(.number)|.[$i] // "" | if .=="" then "" else "#\(.number) \(.title)" end')"
    c3="$(echo "$DATA" | jq -r --argjson i "$r" '[.[]|select(.state=="CLOSED")]|sort_by(.number)|.[$i] // "" | if .=="" then "" else "#\(.number) \(.title)" end')"
    echo "| $c1 | $c2 | $c3 |"
  done
  echo ""
  echo "> Board hidup: GitHub → Projects → netsumon."
}

if [ "$WRITE" -eq 1 ]; then
  render > docs/PROGRESS.md
  echo "ditulis ke docs/PROGRESS.md"
else
  render
fi
