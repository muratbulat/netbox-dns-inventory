#!/usr/bin/env bash
# Run the Phase 7 benchmark, one size per process, each in a fresh Django test database (see docs/benchmarks.md).
#
#   DNSINV_BENCH_SIZES=10000,50000 tests/perf/run_bench.sh
#
# Environment:
#   NETBOX_ROOT          NetBox checkout (default /opt/netbox)
#   DNSINV_BENCH_CONFIG  directory with a NetBox configuration module for the benchmark; it must set the database
#                        name to "netbox_bench" (the runner creates "test_netbox_bench") and use isolated Redis
#                        databases. Default: a generated one that extends DNSINV_BENCH_BASE_CONFIG.
#   DNSINV_BENCH_BASE_CONFIG  module name of a test configuration to extend (default dnsinv_test_config)
#   DNSINV_BENCH_BASE_PATH    directory containing that module
#   DNSINV_BENCH_OUT     output directory (default /tmp/claude-1000/dnsinv-bench)
#   DNSINV_BENCH_SIZES   comma separated record counts (default 10000,50000,100000,500000,1000000)
#
# It never touches the production or lab database: the test database is created and destroyed by Django's runner.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
netbox_root="${NETBOX_ROOT:-/opt/netbox}"
out="${DNSINV_BENCH_OUT:-/tmp/claude-1000/dnsinv-bench}"
sizes="${DNSINV_BENCH_SIZES:-10000,50000,100000,500000,1000000}"
base_module="${DNSINV_BENCH_BASE_CONFIG:-dnsinv_test_config}"
base_path="${DNSINV_BENCH_BASE_PATH:-}"
config_dir="${DNSINV_BENCH_CONFIG:-$out/config}"

mkdir -p "$out" "$config_dir"
if [ ! -f "$config_dir/dnsinv_bench_config.py" ]; then
  cat > "$config_dir/dnsinv_bench_config.py" <<EOF
import copy

from ${base_module} import *  # noqa: F403
from ${base_module} import DATABASE as _DATABASE

DATABASE = copy.deepcopy(_DATABASE)
DATABASE["NAME"] = "netbox_bench"  # Django creates "test_netbox_bench"
EOF
fi
commit="$(git -C "$root" rev-parse --short HEAD)"

IFS=',' read -r -a size_list <<< "$sizes"
for size in "${size_list[@]}"; do
  echo "== benchmark size $size (commit $commit) ==" | tee -a "$out/run-$size.log"
  df -h /var/lib/postgresql /tmp | tee -a "$out/run-$size.log"
  (
    cd "$netbox_root/netbox"
    PYTHONPATH="$config_dir:$base_path:$root" \
      NETBOX_CONFIGURATION=dnsinv_bench_config \
      DNSINV_BENCH=1 DNSINV_BENCH_SIZES="$size" DNSINV_BENCH_OUT="$out" DNSINV_BENCH_COMMIT="$commit" \
      "$netbox_root/venv/bin/python" manage.py test netbox_dns_inventory.tests.perf --noinput
  ) 2>&1 | tee -a "$out/run-$size.log" || echo "size $size stopped with a failure; see $out/run-$size.log"
done
