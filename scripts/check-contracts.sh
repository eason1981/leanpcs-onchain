#!/usr/bin/env bash
# The committed contracts (contracts/<name>.hex: runtime code with the instance's public-input adapter;
# contracts/<name>.sol: the NatSpec interface) are what the compiler emits from the committed fixtures. Regenerate
# with: scripts/check-contracts.sh --write
# LPEVM_DATA=<dir> checks the fixtures/ and contracts/ of another directory with this repository's toolbox.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
data=$(cd "${LPEVM_DATA:-$root}" && pwd)
cd "$root"
shopt -s nullglob
dirs=("$data"/fixtures/*/)
[ ${#dirs[@]} -gt 0 ] || { echo "no instance under $data/fixtures" >&2; exit 2; }
write=${1:-}
case $write in "" | --write) ;; *) echo "usage: $0 [--write]" >&2; exit 2 ;; esac
status=0
for dir in "${dirs[@]}"; do
  name=$(basename "$dir")
  adapter=$(cargo run --quiet --release -p lpevm-cli -- adapter "$dir")
  hex=$(cargo run --quiet --release -p lpevm-cli -- compile "$dir/program.json" --adapter "$adapter")
  iface=IVerifier$(printf '%s' "${name%%-*}" | awk '{ print toupper(substr($0, 1, 1)) substr($0, 2) }')
  sol=$(cargo run --quiet --release -p lpevm-cli -- interface "$dir" "$iface")
  if [ "$write" = "--write" ]; then
    mkdir -p "$data/contracts"
    printf '%s\n' "$hex" >"$data/contracts/$name.hex"
    printf '%s\n' "$sol" >"$data/contracts/$name.sol"
  else
    for ext in hex sol; do
      file="$data/contracts/$name.$ext"
      want=$hex; [ "$ext" = sol ] && want=$sol
      # Byte for byte, the final newline included.
      if [ ! -f "$file" ]; then echo "$file is missing" >&2; status=1
      elif ! printf '%s\n' "$want" | cmp -s - "$file"; then echo "$file differs from the compiler's output" >&2; status=1; fi
    done
  fi
done
exit $status
