#!/usr/bin/env bash
# Start the integration DNS servers with freshly generated TSIG secrets (never committed).
set -euo pipefail
cd "$(dirname "$0")"
DOCKER="${DOCKER:-docker}"
umask 077
rm -rf .run && mkdir -p .run/bind .run/knot
secret() { python3 -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())'; }
INTERNAL="$(secret)"; EXTERNAL="$(secret)"; KNOT="$(secret)"
sed -e "s|@INTERNAL_SECRET@|$INTERNAL|" -e "s|@EXTERNAL_SECRET@|$EXTERNAL|" bind/named.conf.tmpl > .run/bind/named.conf
sed -e "s|@KNOT_SECRET@|$KNOT|" knot/knot.conf.tmpl > .run/knot/knot.conf
# Containers run as non-root users; the rendered configs only need to be readable inside them.
chmod 755 .run .run/bind .run/knot && chmod 644 .run/bind/named.conf .run/knot/knot.conf
cat > .run/env <<ENV
DNSINV_IT_BIND_HOST=127.0.0.1
DNSINV_IT_BIND_PORT=15353
DNSINV_IT_BIND_INTERNAL_KEY=internal-key
DNSINV_IT_BIND_INTERNAL_SECRET=$INTERNAL
DNSINV_IT_BIND_EXTERNAL_KEY=external-key
DNSINV_IT_BIND_EXTERNAL_SECRET=$EXTERNAL
DNSINV_IT_KNOT_HOST=127.0.0.1
DNSINV_IT_KNOT_PORT=15354
DNSINV_IT_KNOT_KEY=knot-key
DNSINV_IT_KNOT_SECRET=$KNOT
DNSINV_IT_ALGORITHM=hmac-sha256
ENV
chmod 600 .run/env
$DOCKER compose up -d --wait --wait-timeout 60
echo "Integration DNS servers are up. Test settings: $(pwd)/.run/env"
