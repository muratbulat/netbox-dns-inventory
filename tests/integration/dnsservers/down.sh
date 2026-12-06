#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
${DOCKER:-docker} compose down --remove-orphans
rm -rf .run
