#!/usr/bin/env bash
# Fail if a file's name or content matches a deny-listed pattern (scripts/deny-list-patterns.sh): the given files, or
# else every tracked and untracked (not ignored) file. A content match is reported as file:line, never its text.
# Binary files are searched as text, a symlink by its target's path; a file that cannot be read fails the check.
# Exported fixtures are checked like any other file; check a new export before adding it:
#   scripts/deny-list.sh fixtures/<name>/*.json
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd -P)
# File arguments relative to the repository's root, resolved from where the script was called; only files in it.
args=()
for f in "$@"; do
  { [ -f "$f" ] || [ -L "$f" ]; } || { echo "deny-list: no file $f" >&2; exit 2; }
  abs="$(cd "$(dirname "$f")" && pwd -P)/$(basename "$f")"
  case "$abs" in "$root"/*) args+=("${abs#"$root"/}") ;; *) echo "deny-list: $f is outside the repository" >&2; exit 2 ;; esac
done
set -- ${args[@]+"${args[@]}"}
cd "$root"
all=$(mktemp)
extra=$(mktemp)
trap 'rm -f "$all" "$extra"' EXIT
# shellcheck source=scripts/deny-list-patterns.sh
. scripts/deny-list-patterns.sh
write_patterns >"$all"
write_extra_patterns >"$extra"
check_patterns "$all"
list() {
  if [ $# -gt 0 ]; then printf '%s\0' "$@"; else
    { git ls-files -z; git ls-files -z --others --exclude-standard; }
  fi
}
status=0
names=$(list "$@" | tr '\0' '\n' | grep -E -f "$all" 2>/dev/null || true)
if [ -n "$names" ]; then
  # A matching name is itself the matched text: in CI (whose log is public) only their count is printed, and the
  # check stops before any later message could name such a file.
  if [ -n "${CI:-}${GITHUB_ACTIONS:-}" ]; then
    echo "deny-list: $(printf '%s\n' "$names" | wc -l | tr -d ' ') file name(s) match (not shown in CI)" >&2
    exit 1
  fi
  echo "deny-list: forbidden file names:" >&2
  echo "$names" >&2
  status=1
fi
while IFS= read -r -d '' f; do
  rc=0
  if [ -L "$f" ]; then
    readlink "$f" | search_as "$f" "$all" "$extra" >&2 || rc=$?
  elif [ -f "$f" ] && [ -r "$f" ]; then
    search_as "$f" "$all" "$extra" <"$f" >&2 || rc=$?
  elif [ -e "$f" ]; then
    echo "deny-list: $f cannot be read" >&2
    rc=2
  else
    rc=1 # a tracked file deleted from the working tree is skipped: the tree no longer has it
  fi
  case $rc in 0) status=1 ;; 1) ;; *) echo "deny-list: searching $f failed" >&2; exit 2 ;; esac
done < <(list "$@")
if [ "$status" -ne 0 ]; then
  echo "deny-list: forbidden content found (above, as file:line)" >&2
  exit 1
fi
echo "deny-list: clean ($(wc -l <"$all" | tr -d ' ') patterns)"
