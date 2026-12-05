#!/usr/bin/env bash
# Reproduce the two repository scans shown in the AWS infrastructure recording.
set -euo pipefail

case "${1:-}" in
  govuk)
    project=alphagov/govuk-infrastructure
    revision=4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d
    ;;
  widdix)
    project=widdix/aws-cf-templates
    revision=25d193a7bfba38e5e3a79bf980b4fc6de39684ae
    ;;
  *) echo 'Usage: bash tests/demo/aws.sh {govuk|widdix} DIRECTORY_WITH_CHECKOUTS' >&2; exit 2 ;;
esac

sources=${2:?Supply the directory containing both pinned checkouts}
repo="$sources/${project##*/}"
script_dir=$(cd "$(dirname "$0")/../../.agents/skills/migrate-post-quantum/scripts" && pwd)
if [[ "$(git -C "$repo" rev-parse HEAD)" != "$revision" ||
      -n "$(git -C "$repo" status --porcelain --untracked-files=all)" ]]; then
  echo "Use a clean checkout of $project at $revision" >&2
  exit 1
fi

report=$(mktemp)
trap 'rm -f "$report"' EXIT
printf '%s  @  %.12s\n' "$project" "$revision"
printf 'Running AWS IaC inventory on the full checkout ...\n'
if ! "${PQC_DEMO_PYTHON:-python3}" "$script_dir/inventory.py" "$repo" --require-aws-iac > "$report"; then
  jq -r '.aws_iac_gaps[]? | "  \(.path): \(.reason)"' "$report" >&2
  exit 2
fi
jq -er '"Source and config files read: \(.coverage.scanned)"' "$report"

if [[ "$1" == govuk ]]; then
  printf '\nTwo declared KMS signing keys\n'
  jq -er '
    [.findings[] | select(.aws_iac.classification == "classical_asymmetric" and
      .aws_iac.key_usage == "SIGN_VERIFY" and
      (.path == "terraform/deployments/ecr/signing-key.tf" or
       .path == "terraform/deployments/mobile-backend/signing-key.tf"))]
    | if length != 2 then error("expected both signing key declarations")
      else .[] | "  \(.path):\(.line)\n    \(.aws_iac.value)   \(.aws_iac.key_usage)"
      end' "$report"
else
  printf '\nDeclared listener policies\n'
  jq -er '
    [.findings[] | select(.aws_iac.classification == "classical_policy")]
    | length as $total
    | (map(select(.path == "fargate/cluster.yaml")) | .[])
    | "  \(.path):\(.line)   \(.aws_iac.resource)\n    \(.aws_iac.value)\n  Classical policy declarations in checkout: \($total)"' "$report"
fi
printf '\nScope: static configuration. No deployed behavior measured.\n'
