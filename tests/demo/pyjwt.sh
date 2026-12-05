#!/usr/bin/env bash
# Replay the steps from the terminal recording. Use an isolated PyJWT checkout.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
skill="$root/.agents/skills/migrate-post-quantum/scripts"
: "${PQC_DEMO_REPO:?Set PQC_DEMO_REPO to a clean PyJWT 2.10.1 checkout}"
: "${PQC_DEMO_OUTPUT:?Set PQC_DEMO_OUTPUT to an empty working directory}"
py=${PQC_DEMO_PYTHON:-python3}
repo=$(realpath "$PQC_DEMO_REPO")
out=$(realpath "$PQC_DEMO_OUTPUT")
pin=3ebbb22f30f2b1b41727b269a08b427e9a85d6bb
[[ "$(git -C "$repo" rev-parse HEAD)" == "$pin" ]]
[[ -z "$(git -C "$repo" status --porcelain --untracked-files=all)" ]]
[[ -d "$out" && "$out" != "$repo" && "$out" != "$repo/"* ]]

case "${1:-}" in
  source)
    printf 'Project  %s\n' 'jpadilla/pyjwt'
    printf 'Tag      %s\n' "$(git -C "$repo" describe --exact-match --tags)"
    printf 'Commit   %s\n' "$(git -C "$repo" rev-parse HEAD)"
    ;;
  inventory)
    "$py" "$skill/inventory.py" "$repo" > "$out/inventory.json"
    jq -r '"Source files scanned   \(.coverage.scanned)",
           "Static candidate rows  \(.findings | length)"' "$out/inventory.json"
    printf '\nSelected signature registrations in jwt/algorithms.py\n'
    jq -r '.findings[] | select(.path == "jwt/algorithms.py" and .rule == "signature_or_key"
          and (.line == 119 or .line == 122 or .line == 132)) | .line' "$out/inventory.json" |
    while read -r line; do
      algorithm=$(sed -n "${line}p" "$repo/jwt/algorithms.py" | cut -d '"' -f 2)
      printf '  line %-5s %s\n' "$line" "$algorithm"
    done
    ;;
  trace)
    "$py" "$skill/vvah_pqc.py" "$repo" --file jwt/algorithms.py --line 119 --trace > "$out/vvah.json"
    jq -r '"VVAH SDK  \(.vvah_version)    Plugin  \(.plugin) \(.plugin_version)",
           "Graph     \(.graph_nodes) nodes / \(.graph_edges) edges",
           (.findings[] | select(.rule == "signature_or_key")
            | "Finding   \(.path):\(.line)  \(.rule)",
              "Owner     \(.owner.symbol)\n",
              "Package callers", (.caller_paths[] | .[0] | select(.file | startswith("jwt/"))
                 | "  \(.file):\(.line)  \(.symbol)"))' "$out/vvah.json"
    ;;
  tls)
    cp "$root/examples/service.cnf" "$out/demo-service.cnf"
    printf 'Target   %s\n' 'included OpenSSL TLS fixture'
    "$py" "$skill/hybrid_tls.py" apply "$out/demo-service.cnf" --section service --mode strict > "$out/strict.patch"
    cat "$out/strict.patch"
    "$py" "$skill/hybrid_tls.py" verify "$out/demo-service.cnf" --section service --mode strict > "$out/strict.json"
    jq -r '.openssl, (.checks[] | select(.check=="hybrid_only_peer" or .check=="classical_only_peer")
          | "  \(.check)  \(.negotiated // .result)"), .verdict' "$out/strict.json"
    ;;
  *) printf >&2 'Usage: bash tests/demo/pyjwt.sh {source|inventory|trace|tls}\n'; exit 2 ;;
esac
