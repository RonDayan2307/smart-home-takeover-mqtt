#!/usr/bin/env bash
# Fast guardrails, not a substitute for human security review.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"

printf 'Preflight — checking repository files for forbidden sensitive names...\n'
found=0
while IFS= read -r -d '' file; do
  case "/$file" in
    */ca.key|*/server.key|*.key|*.pem|*.p12|*.pfx|*/passwords|*/passwords.*|*/passwd|*/passwd.*|*/data/*|*/log/*|*/logs/*|*/.env|*/.env.*|*/ca.srl)
      printf 'BLOCKED sensitive path: %s\n' "$file" >&2
      found=1
      ;;
  esac
done < <(find . -type f -print0)

if [[ "$found" -ne 0 ]]; then
  printf 'Stop: remove sensitive files from the project folder before committing.\n' >&2
  exit 1
fi

# Scan textual project files for private-key material without printing its contents.
# This loop avoids non-portable GNU grep --include flags on macOS.
while IFS= read -r -d '' file; do
  case "$file" in
    *.md|*.yaml|*.conf|*.crt|*.cnf|*.csr|*.ext|*.example)
      if grep -E -q -- '-----BEGIN ((RSA|EC|DSA|ENCRYPTED) )?PRIVATE KEY-----' "$file"; then
        printf 'BLOCKED private-key PEM material in: %s\n' "$file" >&2
        exit 1
      fi
      ;;
  esac
done < <(find README.md SECURITY.md docs mac raspberry-pi scripts -type f -print0)

# Ensure the deployment config is captured, not just the example.
if [[ ! -f raspberry-pi/mosquitto/compose.yaml || ! -f raspberry-pi/mosquitto/config/mosquitto.conf ]]; then
  printf 'NOTE: Actual Pi config not yet captured. Run: bash scripts/capture-current-state.sh\n' >&2
fi

printf 'Basic path/private-key checks passed. MANUALLY INSPECT files for secrets before GitHub upload.\n'
