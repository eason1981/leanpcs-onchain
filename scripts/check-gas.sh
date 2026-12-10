#!/usr/bin/env bash
# The CI gas check: recompute each committed report from its fixture and check it against gas/thresholds.json and the
# committed report. Regenerate a report after an intended change with:
#   cargo run --release -p lpevm-cli -- report fixtures/<name> <name> gas
# LPEVM_DATA=<dir> checks the fixtures/ and gas/ of another directory with this repository's toolbox.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
data=$(cd "${LPEVM_DATA:-$root}" && pwd)
cd "$root"
shopt -s nullglob
dirs=("$data"/fixtures/*/)
[ ${#dirs[@]} -gt 0 ] || { echo "no instance under $data/fixtures" >&2; exit 2; }
for dir in "${dirs[@]}"; do
  name=$(basename "$dir")
  cargo run --quiet --release -p lpevm-cli -- check-gas "$data/fixtures/$name" "$name" "$data/gas"
done
