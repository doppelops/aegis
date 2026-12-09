#!/usr/bin/env bash
set -euo pipefail

BASE_REF="${1:-origin/main}"
WARN_LOC="${WARN_LOC:-400}"
MAX_LOC="${MAX_LOC:-600}"
ALLOW_LARGE_PR="${ALLOW_LARGE_PR:-false}"

MERGE_BASE="$(git merge-base "${BASE_REF}" HEAD)"
net_added=0

is_generated() {
  local file="$1"
  local awk_prog='NR <= 5 && /^\/\/ Code generated/ { found = 1 } END { exit !found }'
  if [[ -f "$file" ]]; then
    awk "$awk_prog" "$file"
    return $?
  fi
  git show "${MERGE_BASE}:${file}" 2>/dev/null | awk "$awk_prog"
}

count_code_diff() {
  local file="$1"
  git diff -U0 --no-renames "${BASE_REF}...HEAD" -- "$file" | awk '
    /^@@ / { in_hunk = 1; next }
    !in_hunk { next }
    /^\+/ {
      line = substr($0, 2)
      sub(/^[ \t]+/, "", line)
      if (line != "" && substr(line, 1, 2) != "//") added++
    }
    /^-/ {
      line = substr($0, 2)
      sub(/^[ \t]+/, "", line)
      if (line != "" && substr(line, 1, 2) != "//") deleted++
    }
    END { printf "%d\t%d\n", added + 0, deleted + 0 }
  '
}

while IFS= read -r file; do
  [[ -z "${file:-}" ]] && continue
  [[ "$file" != *.go ]] && continue
  [[ "$file" == *_test.go ]] && continue
  if is_generated "$file"; then
    continue
  fi
  IFS=$'\t' read -r added deleted < <(count_code_diff "$file")
  delta=$((added - deleted))
  net_added=$((net_added + delta))
  printf "%+5d  %s (+%s/-%s)\n" "$delta" "$file" "$added" "$deleted"
done < <(git diff --name-only --no-renames "${BASE_REF}...HEAD" -- '*.go')

echo "----------------------------------------"
echo "Net added non-test Go code LOC: ${net_added} (warn: ${WARN_LOC}, limit: ${MAX_LOC}; excludes blank & // comment lines)"

if (( net_added > MAX_LOC )); then
  if [[ "$ALLOW_LARGE_PR" == "true" ]]; then
    echo "WARNING: Exceeds ${MAX_LOC} LOC limit, allowed by large-pr-ok label."
    exit 0
  fi
  echo "ERROR: Net added non-test Go code LOC (${net_added}) exceeds ${MAX_LOC}." >&2
  exit 1
fi

if (( net_added > WARN_LOC )); then
  echo "::warning::Net added non-test Go code LOC (${net_added}) exceeds soft target ${WARN_LOC} (hard limit: ${MAX_LOC}); consider splitting if practical."
fi
