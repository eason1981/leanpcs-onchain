# Sourced by deny-list.sh and the pre-push hook, from the repository's root. Patterns are extended regular expressions,
# case-sensitive, matched by the system grep; lines are split at CR or LF and trimmed, and blank lines and lines
# starting with # are dropped. Text in another encoding (UTF-16, compressed) is not matched.
# Byte-wise matching: under a UTF-8 locale BSD grep and cut skip or fail on bytes that are not valid UTF-8.
export LC_ALL=C
strip() { tr '\r' '\n' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | grep -vE '^(#|$)' || true; }
# The patterns that would themselves disclose what they guard against: .deny-list.local and DENY_LIST_EXTRA.
write_extra_patterns() {
  if [ -f .deny-list.local ]; then strip <.deny-list.local; fi
  if [ -n "${DENY_LIST_EXTRA:-}" ]; then printf '%s\n' "$DENY_LIST_EXTRA" | strip; fi
}
# Every pattern: scripts/deny-list.txt's, then the extra ones.
write_patterns() {
  strip <scripts/deny-list.txt
  write_extra_patterns
}
# Fail on a pattern grep refuses: it would make every search fail and the check pass.
check_patterns() {
  local rc=0
  grep -E -f "$1" /dev/null 2>/dev/null || rc=$?
  if [ "$rc" -ge 2 ]; then
    echo "deny-list: an invalid pattern" >&2
    exit 2
  fi
}
# Search standard input (one file's bytes, named $1 in messages) with the patterns that apply to it: every pattern,
# but only the extra ones for scripts/deny-list.txt (which lists the generic ones). $2 and $3: the two pattern files.
# A match is reported as "name:line" only: neither the matched text nor the pattern is printed.
search_as() {
  local name=$1 patterns=$2 lines rc=0
  if [ "$name" = scripts/deny-list.txt ]; then
    [ -s "$3" ] || return 1
    patterns=$3
  fi
  # grep's status is the result (0 match, 1 none, 2 error); cut failing is an error, never "no match".
  lines=$(
    grep -anE -f "$patterns" 2>/dev/null | cut -d: -f1
    s=("${PIPESTATUS[@]}")
    [ "${s[1]}" -eq 0 ] || exit 2
    exit "${s[0]}"
  ) || rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  printf '%s\n' "$lines" | while IFS= read -r n; do printf '%s:%s: matches the deny-list\n' "$name" "$n"; done
}
