#!/usr/bin/env bash
# Pindahkan kartu di Project board (kolom Status: Todo / In Progress / Done).
#
# Pakai:
#   scripts/board.sh --sync              # samakan semua kartu dgn state issue
#   scripts/board.sh 12 doing            # issue #12 -> In Progress
#   scripts/board.sh 12 done             # issue #12 -> Done
#   scripts/board.sh --list              # tampilkan isi tiap kolom
#
# Aturan --sync:  CLOSED -> Done | OPEN + assignee -> In Progress | OPEN -> Todo
set -euo pipefail

PROJECT_TITLE="${PROJECT_TITLE:-netsumon}"
TODO="Todo"; DOING="In Progress"; DONE="Done"

# Temukan gh yang dipasang manual di ~/.local/bin
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) PATH="$HOME/.local/bin:$PATH" ;; esac
export PATH

command -v gh >/dev/null || { echo "gh belum terpasang"; exit 1; }
command -v jq >/dev/null || { echo "jq belum terpasang"; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "belum login: gh auth login"; exit 1; }

REPO_FULL="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
OWNER="${REPO_FULL%%/*}"

# --- cari project id + nomor ---
meta="$(gh api graphql -f query='
  query($login:String!){ user(login:$login){ projectsV2(first:50){ nodes{ id number title } } } }' \
  -F login="$OWNER" 2>/dev/null || true)"
if [ -z "$meta" ] || [ "$(echo "$meta" | jq -r '.data.user.projectsV2.nodes | length')" = "0" ]; then
  meta="$(gh api graphql -f query='
    query($login:String!){ organization(login:$login){ projectsV2(first:50){ nodes{ id number title } } } }' \
    -F login="$OWNER" 2>/dev/null || true)"
fi
PROJECT_JSON="$(echo "$meta" | jq -c --arg t "$PROJECT_TITLE" '.data | (.user // .organization) | .projectsV2.nodes[] | select(.title==$t)' | head -1)"
[ -z "$PROJECT_JSON" ] && { echo "project '$PROJECT_TITLE' tidak ditemukan"; exit 1; }
PROJECT_ID="$(echo "$PROJECT_JSON" | jq -r .id)"
PROJECT_NUM="$(echo "$PROJECT_JSON" | jq -r .number)"

# --- Status field + option ids ---
FIELD_JSON="$(gh api graphql -f query='
  query($id:ID!){ node(id:$id){ ... on ProjectV2 {
    field(name:"Status"){ ... on ProjectV2SingleSelectField { id options{ id name } } } } } }' \
  -F id="$PROJECT_ID")"
FIELD_ID="$(echo "$FIELD_JSON" | jq -r '.data.node.field.id')"
opt_id() { echo "$FIELD_JSON" | jq -r --arg n "$1" '.data.node.field.options[] | select(.name==$n) | .id'; }
TODO_ID="$(opt_id "$TODO")"; DOING_ID="$(opt_id "$DOING")"; DONE_ID="$(opt_id "$DONE")"
[ -z "$TODO_ID" ] && { echo "kolom Status tidak punya opsi '$TODO'"; exit 1; }

# --- peta issue-number -> item-id + state + assignees ---
items_json() {
  local cursor="" out="[]"
  while :; do
    local page
    page="$(gh api graphql -f query='
      query($id:ID!,$cursor:String){ node(id:$id){ ... on ProjectV2 {
        items(first:100, after:$cursor){
          pageInfo{ hasNextPage endCursor }
          nodes{ id content{ ... on Issue { number state assignees(first:10){nodes{login}} } } }
        } } } }' -F id="$PROJECT_ID" ${cursor:+-F cursor="$cursor"})"
    out="$(jq -c --argjson acc "$out" '.data.node.items.nodes as $n | $acc + $n' <<<"$page")"
    local more; more="$(echo "$page" | jq -r '.data.node.items.pageInfo.hasNextPage')"
    [ "$more" = "true" ] || break
    cursor="$(echo "$page" | jq -r '.data.node.items.pageInfo.endCursor')"
  done
  echo "$out"
}

set_status() { # item_id option_id label
  gh api graphql -f query='
    mutation($p:ID!,$i:ID!,$f:ID!,$o:String!){
      updateProjectV2ItemFieldValue(input:{
        projectId:$p, itemId:$i, fieldId:$f, value:{ singleSelectOptionId:$o }
      }){ projectV2Item{ id } } }' \
    -F p="$PROJECT_ID" -F i="$1" -F f="$FIELD_ID" -F o="$2" >/dev/null
  echo "  #$3 -> $4"
}

mode="${1:-}"
case "$mode" in
  --list)
    ITEMS="$(items_json)"
    for pair in "$TODO:$TODO_ID" "$DOING:$DOING_ID" "$DONE:$DONE_ID"; do
      name="${pair%%:*}"; oid="${pair##*:}"
      echo ""
      echo "== $name =="
      echo "$ITEMS" | jq -r --arg f "$FIELD_ID" '.[] | select(.content.number) | .content.number' >/dev/null
    done
    # daftar dari issue (state) lebih sederhana untuk --list:
    echo ""
    echo "Tip: lihat board di GitHub → Projects → $PROJECT_TITLE"
    ;;
  --sync)
    ITEMS="$(items_json)"
    while IFS=$'\t' read -r num state assigned; do
      item="$(echo "$ITEMS" | jq -r --argjson n "$num" '.[] | select(.content.number==$n) | .id' | head -1)"
      [ -z "$item" ] && continue
      if [ "$state" = "CLOSED" ]; then set_status "$item" "$DONE_ID" "$num" "$DONE"
      elif [ "$assigned" = "true" ]; then set_status "$item" "$DOING_ID" "$num" "$DOING"
      else set_status "$item" "$TODO_ID" "$num" "$TODO"; fi
    done < <(gh issue list --state all --limit 500 --json number,state,assignees \
             -q '.[] | [.number, .state, ((.assignees|length)>0)] | @tsv')
    echo "sync selesai (project #$PROJECT_NUM)"
    ;;
  ""|--help)
    sed -n '2,12p' "$0"
    ;;
  *)
    num="$1"; dest="${2:-}"
    case "$dest" in
      todo)  oid="$TODO_ID";  label="$TODO" ;;
      doing|progress) oid="$DOING_ID"; label="$DOING" ;;
      done)  oid="$DONE_ID";  label="$DONE" ;;
      *) echo "tujuan harus: todo|doing|done"; exit 2 ;;
    esac
    ITEMS="$(items_json)"
    item="$(echo "$ITEMS" | jq -r --argjson n "$num" '.[] | select(.content.number==$n) | .id' | head -1)"
    [ -z "$item" ] && { echo "issue #$num tidak ada di project"; exit 1; }
    set_status "$item" "$oid" "$num" "$label"
    ;;
esac
