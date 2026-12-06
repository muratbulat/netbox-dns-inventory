#!/usr/bin/env bash
# Regenerates exporter_output.json by running the real exporters/windows/Export-DnsInventory.ps1 against the stub
# DnsServer module in this directory (needs docker or a local pwsh 7). Run from anywhere; commit the result.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../../../../.." && pwd)"
fixtures="$here/.."
inner='$env:PSModulePath = "$env:HARNESS"; $env:DNSINV_DATASET = "$env:FIXTURES/dataset.json";'
inner+=' & "$env:REPO/exporters/windows/Export-DnsInventory.ps1" -ComputerName dns01.example.test -OutFile "$env:FIXTURES/exporter_output.json"'
if command -v pwsh >/dev/null 2>&1; then
    HARNESS="$here" FIXTURES="$fixtures" REPO="$repo" pwsh -NoProfile -Command "$inner"
else
    sudo -n docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$repo:/w" \
        -e HARNESS=/w/tests/unit/providers/fixtures/windows/exporter_harness \
        -e FIXTURES=/w/tests/unit/providers/fixtures/windows -e REPO=/w \
        mcr.microsoft.com/powershell:7.4-ubuntu-22.04 pwsh -NoProfile -Command "$inner"
fi
