#!/usr/bin/env bash
# Scan staged changes with gitleaks default rules, plus optional local-only extra rules
# (an untracked TOML file that each developer may keep in .local/).
set -euo pipefail
if ! command -v gitleaks >/dev/null 2>&1; then
  echo "gitleaks is not installed; install it from https://github.com/gitleaks/gitleaks/releases" >&2
  exit 1
fi
gitleaks git --staged --no-banner --redact .
extra=".local/gitleaks-private.toml"
if [[ -f "$extra" ]]; then
  gitleaks git --staged --no-banner --redact --config "$extra" .
fi
