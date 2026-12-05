#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
skill=.agents/skills/migrate-post-quantum
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
out=$(realpath -m -- "$1")
mkdir -p -- "$out"
fixture=examples/service.cnf
config="$work/service.cnf"
cp "$fixture" "$config"

verify() {
  local expect=$1 mode=$2 filename=$3 actual=0
  python3 "$skill/scripts/hybrid_tls.py" verify "$config" --section service --mode "$mode" > "$out/$filename" || actual=$?
  if [[ $actual != "$expect" ]]; then
    cat "$out/$filename"
    return 1
  fi
}
verify 0 baseline baseline.json
verify 1 strict unchanged-strict-negative.json
python3 "$skill/scripts/hybrid_tls.py" plan "$config" --section service --mode strict > "$out/strict.patch"
cmp "$fixture" "$config"
python3 "$skill/scripts/hybrid_tls.py" apply "$config" --section service --mode strict > "$work/applied.patch"
cmp "$out/strict.patch" "$work/applied.patch"
verify 0 strict strict.json
python3 "$skill/scripts/hybrid_tls.py" apply "$config" --section service --mode transition > "$out/transition.patch"
verify 0 transition transition.json
sed -i 's@X25519MLKEM768/X25519@X25519MLKEM768:X25519@' "$config"
verify 1 transition same-tuple-negative.json
python3 -m unittest discover -s tests -v 2>&1 | tee "$out/tests.txt"
