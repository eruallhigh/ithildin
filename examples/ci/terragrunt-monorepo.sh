#!/usr/bin/env sh
set -eu

# Run `terragrunt run-all show -json` per stack and feed all plans into one cross-state ithildin check.
OUT_DIR="${1:-/tmp/ithildin-plans}"
mkdir -p "$OUT_DIR"

PLANS=""
for dir in $(find . -name terragrunt.hcl -not -path '*/.terragrunt-cache/*' -exec dirname {} \; | sort -u); do
  name="$(echo "$dir" | sed 's|^\./||; s|/|_|g')"
  if [ -f "$dir/tfplan" ]; then
    terragrunt --terragrunt-working-dir "$dir" show -json tfplan > "$OUT_DIR/${name}.json"
    PLANS="$PLANS $OUT_DIR/${name}.json"
  fi
done

if [ -z "$PLANS" ]; then
  echo "No tfplan files found." >&2
  exit 0
fi

# shellcheck disable=SC2086
ithildin plan-impact $PLANS --format markdown --fail-on block
