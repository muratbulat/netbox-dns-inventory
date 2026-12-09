"""Phase 7 benchmark: 10k to 1M synthetic records through the real code paths (opt-in).

Run one size per invocation (a fresh test database per size), see docs/benchmarks.md:

    DNSINV_BENCH=1 DNSINV_BENCH_SIZES=100000 manage.py test netbox_dns_inventory.tests.perf --noinput

Without ``DNSINV_BENCH=1`` the test is skipped. The harness is a ``TransactionTestCase`` (not Django's
``TestCase``), so everything is really committed, exactly as in production; the runner flushes the tables
afterwards. The database is the Django test database created by the runner; the lab database is never touched. Results are written to ``results-<size>.json`` after every
phase, so an interrupted run keeps what was measured. Nothing is estimated or extrapolated.
"""

# ruff: noqa: S311  (a seeded pseudo-random generator picks sample objects, not for security)

from __future__ import annotations

import ctypes
import gc
import json
import math
import os
import platform
import random
import signal
import statistics
import sys
import tempfile
import time
import unittest
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest import mock

from django.db import connection
from django.test import TransactionTestCase, override_settings
from django.utils import timezone

ENABLED = os.environ.get("DNSINV_BENCH") == "1"
OUT_DIR = Path(os.environ.get("DNSINV_BENCH_OUT", str(Path(tempfile.gettempdir()) / "dnsinv-bench")))
PHASE_TIMEOUT = int(os.environ.get("DNSINV_BENCH_PHASE_TIMEOUT", str(90 * 60)))
SEED = int(os.environ.get("DNSINV_BENCH_SEED", "1"))
REPO_ROOT = Path(__file__).resolve().parents[3]
SLOW_STATEMENT_SECONDS = 1.0
EXPLAIN = os.environ.get("DNSINV_BENCH_EXPLAIN") == "1"
STAGING_INSERT = 'INSERT INTO "netbox_dns_inventory_syncstagedrecord"'


class PhaseTimeout(Exception):
    """A single phase exceeded the per-phase limit (default 90 minutes)."""


class PhaseError(Exception):
    """A phase failed or timed out; the size stops here and keeps what was measured."""


# -- measurement helpers ----------------------------------------------------------------------------------------------
class Counter:
    """Counts statements issued through Django's cursor wrapper (staging inserts separately) and their DB time."""

    def __init__(self) -> None:
        self.statements = 0
        self.staging_inserts = 0
        self.db_seconds = 0.0
        self.slowest: list[tuple[float, str, Any]] = []  # the slowest few statements of the current phase

    def __call__(self, execute: Callable[..., Any], sql: str, params: Any, many: bool, context: Any) -> Any:
        start = time.perf_counter()
        try:
            return execute(sql, params, many, context)
        finally:
            elapsed = time.perf_counter() - start
            self.db_seconds += elapsed
            self.statements += 1
            if sql.startswith(STAGING_INSERT):
                self.staging_inserts += 1
            elif elapsed >= SLOW_STATEMENT_SECONDS and not many:
                self.slowest = sorted([*self.slowest, (elapsed, sql, params)], key=lambda t: -t[0])[:3]

    def snapshot(self) -> tuple[int, int, float]:
        return self.statements, self.staging_inserts, self.db_seconds


def _proc_status(field: str) -> int | None:
    try:
        with open("/proc/self/status", encoding="ascii") as fh:
            for line in fh:
                if line.startswith(field + ":"):
                    return int(line.split()[1]) // 1024  # kB -> MiB
    except OSError:
        return None
    return None


def reset_peak_rss() -> bool:
    """Reset the resident set high-water mark (Linux: writing 5 to clear_refs). False when not supported."""
    try:
        with open("/proc/self/clear_refs", "w", encoding="ascii") as fh:
            fh.write("5")
    except OSError:
        return False
    return True


def trim_heap() -> None:
    """Give freed heap memory back to the OS, so the resident set of a phase starts from what is really in use."""
    try:
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except OSError:  # pragma: no cover - not glibc
        return


@contextmanager
def deadline(seconds: int) -> Iterator[None]:
    def handler(signum: int, frame: Any) -> None:
        raise PhaseTimeout(f"phase exceeded {seconds} seconds")

    previous = signal.signal(signal.SIGALRM, handler)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def _median(values: Sequence[float]) -> float:
    return statistics.median(values) if values else 0.0


def _pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, math.ceil(p * len(ordered)) - 1)]


def summarize_units(units: list[dict[str, Any]]) -> dict[str, Any]:
    """Statements per unit (staging inserts excluded) against the unit size: evidence for constant query counts."""
    if not units:
        return {}
    stmts = [u["statements"] - u["staging_inserts"] for u in units]
    sizes = [u["records"] for u in units]
    order = sorted(range(len(units)), key=lambda i: sizes[i])
    quarter = max(1, len(order) // 4)
    small, large = order[:quarter], order[-quarter:]
    return {
        "units": len(units),
        "records_min": min(sizes),
        "records_max": max(sizes),
        "statements_min": min(stmts),
        "statements_median": _median([float(s) for s in stmts]),
        "statements_max": max(stmts),
        "statements_median_smallest_quarter": _median([float(stmts[i]) for i in small]),
        "statements_median_largest_quarter": _median([float(stmts[i]) for i in large]),
        "staging_inserts_total": sum(u["staging_inserts"] for u in units),
        "seconds_per_1000_records_smallest_quarter": _per_thousand(units, small),
        "seconds_per_1000_records_largest_quarter": _per_thousand(units, large),
    }


def _per_thousand(units: list[dict[str, Any]], idx: list[int]) -> float:
    records = sum(units[i]["records"] for i in idx)
    seconds = sum(units[i]["seconds"] for i in idx)
    return round(seconds / records * 1000, 4) if records else 0.0


@unittest.skipUnless(ENABLED, "set DNSINV_BENCH=1 to run the benchmark (see docs/benchmarks.md)")
class BenchmarkTest(TransactionTestCase):
    """One size per run; see the module docstring. TransactionTestCase: data is committed, not rolled back."""

    databases = {"default"}

    def setUp(self) -> None:
        sys.path.insert(0, str(REPO_ROOT))
        self.counter = Counter()
        self.results: dict[str, Any] = {"phases": {}, "units": {}}
        self.unit_log: list[dict[str, Any]] = []
        self.sizes_by_zone: dict[str, int] = {}
        self.current_phase = ""

    # -- infrastructure -------------------------------------------------------------------------------------------
    def phase(self, name: str, fn: Callable[[], Any], *, units: str | None = None) -> Any:
        """Run ``fn`` once, recording wall time, statements, DB time and peak RSS of this phase."""
        gc.collect()
        trim_heap()
        reset_ok = reset_peak_rss()
        rss_before = _proc_status("VmRSS")
        self.unit_log = []
        self.counter.slowest = []
        self.current_phase = name
        s0, i0, d0 = self.counter.snapshot()
        error: str | None = None
        value: Any = None
        started = time.perf_counter()
        try:
            with deadline(PHASE_TIMEOUT):
                value = fn()
        except PhaseTimeout as exc:
            error = f"timeout: {exc}"
        except Exception as exc:
            error = f"{type(exc).__name__}: {str(exc)[:300]}"
        seconds = time.perf_counter() - started
        s1, i1, d1 = self.counter.snapshot()
        slow = self.explain_slowest() if EXPLAIN and error is None else []
        self.counter.statements, self.counter.staging_inserts, self.counter.db_seconds = s1, i1, d1
        peak = _proc_status("VmHWM") if reset_ok else None
        entry: dict[str, Any] = {
            "seconds": round(seconds, 3),
            "statements": s1 - s0,
            "staging_inserts": i1 - i0,
            "db_seconds": round(d1 - d0, 3),
            "rss_before_mib": rss_before,
            "peak_rss_mib": peak,
            "peak_rss_basis": "VmHWM since phase start" if reset_ok else "not available",
            "error": error,
        }
        if isinstance(value, dict):
            entry["detail"] = value
        if slow:
            entry["slow_statements"] = slow
        self.results["phases"][name] = entry
        if units:
            kinds = sorted({u["kind"] for u in self.unit_log})
            self.results["units"][units] = {
                "summary": {k: summarize_units([u for u in self.unit_log if u["kind"] == k]) for k in kinds},
                "per_unit": self.unit_log,
            }
        self.write_results()
        print(f"[bench] {name}: {entry['seconds']} s, {entry['statements']} statements, peak {peak} MiB", flush=True)  # noqa: T201
        if error:
            raise PhaseError(f"{name}: {error}")
        return value

    def explain_slowest(self) -> list[dict[str, Any]]:
        """EXPLAIN (ANALYZE, BUFFERS) of the slowest statements of the phase, rolled back (opt-in, test database)."""
        from django.db import transaction  # noqa: PLC0415

        class Rollback(Exception):
            pass

        out: list[dict[str, Any]] = []
        for elapsed, sql, params in list(self.counter.slowest):
            plan: list[str] = []
            try:
                with transaction.atomic(), connection.cursor() as cursor:
                    cursor.execute("EXPLAIN (ANALYZE, BUFFERS) " + sql, params)
                    plan = [row[0] for row in cursor.fetchall()]
                    raise Rollback
            except Rollback:
                pass
            except Exception as exc:
                plan = [f"explain failed: {type(exc).__name__}: {str(exc)[:200]}"]
            out.append({"seconds": round(elapsed, 3), "sql": sql[:6000], "plan": plan[:150]})
        return out

    def diagnose_unused(self) -> dict[str, Any]:
        """Planner statistics and plan of the unused-report query for the largest forward zone, before and after
        ``ANALYZE`` (opt-in, to investigate a slow report phase)."""
        from netbox_dns_inventory.models import DNSZone  # noqa: PLC0415
        from netbox_dns_inventory.reports import unused as unused_module  # noqa: PLC0415
        from netbox_dns_inventory.reports.settings import get_report_settings  # noqa: PLC0415

        report_settings = get_report_settings()
        content_types = unused_module._content_types()
        now = timezone.now()
        zones = {z.name: z for z in DNSZone.objects.all()}
        per_zone: list[dict[str, Any]] = []

        def time_zones(label: str) -> None:
            budget = time.perf_counter() + 240
            for name, count in sorted(self.sizes_by_zone.items(), key=lambda kv: -kv[1]):
                if time.perf_counter() > budget:
                    break
                zone_params = unused_module._params(zones[name], now, report_settings, content_types)
                t0 = time.perf_counter()
                with connection.cursor() as cursor:
                    cursor.execute(unused_module.SQL_UNUSED, zone_params)
                    cursor.fetchall()
                entry = next((e for e in per_zone if e["zone"] == name), None)
                if entry is None:
                    entry = {"zone": name, "records": count}
                    per_zone.append(entry)
                entry[label] = round(time.perf_counter() - t0, 3)

        # plans first (plan only, no execution), so they show the statistics as they are right after correlation
        plans: dict[str, list[str]] = {}
        for name in self.sizes_by_zone:
            zone_params = unused_module._params(zones[name], now, report_settings, content_types)
            with connection.cursor() as cursor:
                cursor.execute("EXPLAIN " + unused_module.SQL_UNUSED, zone_params)
                plans[name] = [r[0] for r in cursor.fetchall()]
        top_cost = {n: float(pl[0].split("..")[1].split(" ")[0]) for n, pl in plans.items()}
        worst = max(top_cost, key=lambda n: top_cost[n])
        time_zones("seconds_before_analyze")
        slowest = max(per_zone, key=lambda e: e["seconds_before_analyze"])
        zone = zones[slowest["zone"]]
        params = unused_module._params(zone, now, report_settings, content_types)
        out: dict[str, Any] = {"zone": zone.name, "zone_records": slowest["records"], "per_zone": per_zone}

        def statistics_freshness() -> list[list[Any]]:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT relname, n_live_tup, n_mod_since_analyze, last_analyze IS NOT NULL, "
                    "last_autoanalyze IS NOT NULL FROM pg_stat_user_tables "
                    "WHERE relname LIKE 'netbox_dns_inventory\\_%%' ORDER BY relname"
                )
                return [list(r) for r in cursor.fetchall()]

        def plan() -> list[str]:
            with connection.cursor() as cursor:
                cursor.execute("EXPLAIN " + unused_module.SQL_UNUSED, params)
                return [r[0] for r in cursor.fetchall()]

        out["freshness_before"] = statistics_freshness()
        out["plan_before"] = plans[worst][:200]
        out["plan_cost_before"] = top_cost
        out["plan_worst_zone"] = worst
        with connection.cursor() as cursor:
            cursor.execute("ANALYZE")
        out["freshness_after"] = statistics_freshness()
        out["plan_after"] = plan()[:200]
        time_zones("seconds_after_analyze")
        return out

    def write_results(self) -> None:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        (OUT_DIR / f"results-{self.results['size']}.json").write_text(
            json.dumps(self.results, indent=1, sort_keys=True), encoding="utf-8"
        )

    @contextmanager
    def instrument(self) -> Iterator[None]:
        """Wrap per-unit steps (sync unit, correlation zone, report zone) to log statements and time per unit."""
        from netbox_dns_inventory.correlation import run as corr_run  # noqa: PLC0415
        from netbox_dns_inventory.reports import run as rep_run  # noqa: PLC0415
        from netbox_dns_inventory.sync.engine import SyncEngine  # noqa: PLC0415

        counter = self.counter

        def logged(kind: str, zone_name: str) -> Callable[[], None]:
            before = counter.snapshot()
            t0 = time.perf_counter()

            def done() -> None:
                after = counter.snapshot()
                self.unit_log.append(
                    {
                        "kind": kind,
                        "zone": zone_name,
                        "records": self.sizes_by_zone.get(zone_name, 0),
                        "statements": after[0] - before[0],
                        "staging_inserts": after[1] - before[1],
                        "seconds": round(time.perf_counter() - t0, 4),
                    }
                )

            return done

        orig_unit, orig_corr, orig_rep = SyncEngine._process_unit, corr_run.correlate_one_zone, rep_run.run_zone_reports

        def process_unit(engine: Any, provider: Any, run: Any, unit: Any, *args: Any, **kwargs: Any) -> Any:
            done = logged("sync_unit", unit.zone.name)
            try:
                return orig_unit(engine, provider, run, unit, *args, **kwargs)
            finally:
                done()

        def correlate(zone: Any, *args: Any, **kwargs: Any) -> Any:
            done = logged("correlation_zone", zone.name)
            try:
                return orig_corr(zone, *args, **kwargs)
            finally:
                done()

        def reports(zone: Any, *args: Any, **kwargs: Any) -> Any:
            done = logged("report_zone", zone.name)
            try:
                return orig_rep(zone, *args, **kwargs)
            finally:
                done()

        with (
            mock.patch.object(SyncEngine, "_process_unit", process_unit),
            mock.patch.object(corr_run, "correlate_one_zone", correlate),
            mock.patch.object(rep_run, "run_zone_reports", reports),
        ):
            yield

    # -- the benchmark ---------------------------------------------------------------------------------------------
    def test_benchmark(self) -> None:
        sizes = [int(s) for s in os.environ.get("DNSINV_BENCH_SIZES", "10000").split(",") if s.strip()]
        if len(sizes) != 1:
            self.fail("run one size per invocation (a fresh test database per size); see docs/benchmarks.md")
        size = sizes[0]
        self.results["size"] = size
        self.results["seed"] = SEED
        with connection.execute_wrapper(self.counter):
            self.run_size(size)

    def run_size(self, size: int) -> None:  # noqa: PLR0915
        from tests.fixtures import generate, netbox_side  # noqa: PLC0415

        zones = int(os.environ.get("DNSINV_BENCH_ZONES", str(max(10, round(size / 20000)))))
        data_dir = OUT_DIR / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        self.results["environment"] = self.environment()

        # -- dataset (generated before any measurement; not part of the measured phases) ---------------------------
        t0 = time.perf_counter()
        dataset = generate.generate(SEED, size, zones)
        changed = generate.mutate(dataset, SEED + 1, 0.01)
        original_path = generate.write_json(dataset, data_dir / f"plugin-{size}-seed{SEED}.json")
        changed_path = generate.write_json(changed, data_dir / f"plugin-{size}-seed{SEED}-changed.json")
        names = [(z.name, z.reverse, len(z.records)) for z in dataset.zones]
        self.sizes_by_zone = {n: c for n, _, c in names}
        before = {(z.name, r) for z, r in dataset.iter_records()}
        after = {(z.name, r) for z, r in changed.iter_records()}
        diff_added, diff_removed = len(after - before), len(before - after)
        del before, after
        self.results["dataset"] = {
            "records": dataset.record_count,
            "records_changed_variant": changed.record_count,
            "changed_records_added_or_value_changed": diff_added,
            "changed_records_removed_or_value_changed": diff_removed,
            "zones_forward": sum(1 for _, rev, _ in names if not rev),
            "zones_reverse": sum(1 for _, rev, _ in names if rev),
            "largest_zone_records": max(c for _, _, c in names),
            "smallest_zone_records": min(c for _, _, c in names),
            "distinct_addresses": len(dataset.addresses),
            "json_bytes": original_path.stat().st_size,
            "by_type": self.count_types(dataset),
            "generation_seconds": round(time.perf_counter() - t0, 2),
        }
        problems = generate.check_reserved(dataset)
        self.assertEqual(problems[:5], [], "dataset contains data outside the documentation-reserved ranges")

        # -- NetBox side -----------------------------------------------------------------------------------------
        def populate(ds: Any = dataset) -> dict[str, Any]:
            return {"objects": netbox_side.populate(ds, seed=SEED, share=0.7).as_dict()}

        self.phase("setup_netbox_objects", populate)
        del dataset, changed
        gc.collect()

        source, user = self.create_inventory(names)

        def engine(path: Path, *, correlate: bool) -> Any:
            from netbox_dns_inventory.correlation.run import CorrelationSettings  # noqa: PLC0415
            from netbox_dns_inventory.providers import FileImportProvider, Limits  # noqa: PLC0415
            from netbox_dns_inventory.sync.engine import SyncEngine  # noqa: PLC0415
            from netbox_dns_inventory.sync.settings import SyncSettings  # noqa: PLC0415

            def factory(_source: Any, _settings: Any) -> Any:
                limits = Limits(max_records_per_zone=size + 1000, max_bytes_per_zone=2**31, max_seconds_per_zone=36000)
                return FileImportProvider({"format": "json"}, payload=path.read_bytes(), limits=limits)

            return SyncEngine(
                source,
                settings=SyncSettings(retry_backoff_seconds=0.0),
                provider_factory=factory,
                correlation=CorrelationSettings(correlate_after_sync=correlate),
            )

        def run_sync(path: Path, *, correlate: bool) -> dict[str, Any]:
            from netbox_dns_inventory.models import DNSRecordChange  # noqa: PLC0415

            source.refresh_from_db()
            changes_before = DNSRecordChange.objects.count()
            run = engine(path, correlate=correlate).run()
            totals = {k: v for k, v in (run.counters or {}).items() if k != "zones"}
            return {
                "status": run.status,
                "new_record_changes": DNSRecordChange.objects.count() - changes_before,
                "counters_totals": totals,
            }

        def object_changes() -> int:
            from core.models import ObjectChange  # noqa: PLC0415

            return ObjectChange.objects.count()

        report_off = override_settings(PLUGINS_CONFIG=self.plugins_config(reports_after_correlation=False))
        with self.instrument():
            self.phase("sync_full", lambda: run_sync(original_path, correlate=False), units="sync_full")
            self.snapshot_sizes("after_sync_full")
            oc_before = object_changes()
            with report_off:
                self.phase("correlation_recompute", self.recompute, units="correlation")
            if os.environ.get("DNSINV_BENCH_DIAG") == "1":
                self.phase("diag_unused_statistics", self.diagnose_unused)
            self.phase("report_unused", lambda: self.reports(unused=True, consistency=False), units="report_unused")
            self.phase(
                "report_consistency", lambda: self.reports(unused=False, consistency=True), units="report_consistency"
            )
            self.snapshot_sizes("after_correlation_and_reports")
            oc_mid = object_changes()
            self.phase("sync_unchanged", lambda: run_sync(original_path, correlate=False), units="sync_unchanged")
            self.results["a7"] = {
                "object_changes_before_unchanged_sync": oc_mid,
                "object_changes_after": object_changes(),
                "object_changes_created_by_sync_full": oc_mid - oc_before,
                "new_record_changes_in_unchanged_sync": self.results["phases"]["sync_unchanged"]
                .get("detail", {})
                .get("new_record_changes"),
            }
            self.phase(
                "sync_unchanged_with_correlation",
                lambda: run_sync(original_path, correlate=True),
                units="sync_unchanged_with_correlation",
            )
            self.phase("sync_changed", lambda: run_sync(changed_path, correlate=False), units="sync_changed")
            self.phase(
                "sync_changed_with_correlation",
                lambda: run_sync(original_path, correlate=True),
                units="sync_changed_with_correlation",
            )
        self.snapshot_sizes("after_resyncs")
        self.phase("prune_dry_run_now", lambda: self.prune_dry_run(0))
        self.phase("prune_dry_run_in_500_days", lambda: self.prune_dry_run(500))
        self.read_paths(user)
        self.snapshot_sizes("final")
        self.write_results()

    # -- pieces ----------------------------------------------------------------------------------------------------
    @staticmethod
    def count_types(dataset: Any) -> dict[str, int]:
        counts: dict[str, int] = {}
        for _zone, rec in dataset.iter_records():
            counts[rec.type] = counts.get(rec.type, 0) + 1
        return counts

    @staticmethod
    def plugins_config(**overrides: Any) -> dict[str, Any]:
        from django.conf import settings  # noqa: PLC0415

        config = {k: dict(v) if isinstance(v, dict) else v for k, v in settings.PLUGINS_CONFIG.items()}
        config.setdefault("netbox_dns_inventory", {}).update(overrides)
        return config

    def create_inventory(self, names: list[tuple[str, bool, int]]) -> tuple[Any, Any]:
        from django.contrib.auth import get_user_model  # noqa: PLC0415

        from netbox_dns_inventory.models import DNSSource, DNSView, DNSZone  # noqa: PLC0415

        view = DNSView.objects.create(name="bench.internal.example")
        DNSZone.objects.bulk_create([self.zone_object(view, n) for n, _, _ in names])
        source = DNSSource.objects.create(
            name="bench-import", provider="file_import", view=view, config={"format": "json"}
        )
        user = get_user_model().objects.create_superuser("bench-admin", "bench@example.test", "bench-" + "x" * 12)
        return source, user

    @staticmethod
    def zone_object(view: Any, name: str) -> Any:
        from netbox_dns_inventory.models import DNSZone  # noqa: PLC0415

        zone = DNSZone(view=view, name=name)
        zone._derive()  # fills name_ci and is_reverse exactly like save() does
        return zone

    def recompute(self) -> dict[str, Any]:
        from netbox_dns_inventory.correlation.run import recompute  # noqa: PLC0415

        result = recompute()
        return result.as_dict()

    def reports(self, *, unused: bool, consistency: bool) -> dict[str, Any]:
        from netbox_dns_inventory.reports.run import run_reports  # noqa: PLC0415

        return run_reports(unused=unused, consistency=consistency).as_dict()

    def prune_dry_run(self, days_ahead: int) -> dict[str, Any]:
        from netbox_dns_inventory.retention import prune  # noqa: PLC0415

        result = prune(now=timezone.now() + timedelta(days=days_ahead), dry_run=True)
        return result.as_dict()

    def environment(self) -> dict[str, Any]:
        import django  # noqa: PLC0415
        from django.conf import settings  # noqa: PLC0415

        from netbox_dns_inventory import __version__  # noqa: PLC0415

        with connection.cursor() as cursor:
            cursor.execute("SELECT version()")
            version = cursor.fetchone()[0]
            pg: dict[str, str] = {}
            for name in (
                "shared_buffers",
                "work_mem",
                "effective_cache_size",
                "maintenance_work_mem",
                "max_wal_size",
                "synchronous_commit",
                "fsync",
                "autovacuum",
                "random_page_cost",
                "max_parallel_workers_per_gather",
            ):
                cursor.execute(f"SHOW {name}")  # nosec B608 - fixed list of setting names
                pg[name] = cursor.fetchone()[0]
            cursor.execute("SELECT current_database()")
            database = cursor.fetchone()[0]
        return {
            "python": platform.python_version(),
            "django": django.get_version(),
            "netbox": getattr(settings, "RELEASE", None) and str(settings.RELEASE.version),
            "plugin_version": __version__,
            "plugin_commit": os.environ.get("DNSINV_BENCH_COMMIT", "unknown"),
            "postgresql_version": version,
            "postgresql_settings": pg,
            "database": database,
            "kernel": platform.release(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "peak_rss_reset_supported": reset_peak_rss(),
        }

    def snapshot_sizes(self, label: str) -> None:
        from netbox_dns_inventory import models as plugin_models  # noqa: PLC0415

        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT c.relname, pg_total_relation_size(c.oid), pg_relation_size(c.oid), pg_indexes_size(c.oid)
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relkind = 'r'
                  AND (c.relname LIKE 'netbox_dns_inventory\\_%%'
                       OR c.relname IN ('ipam_ipaddress', 'ipam_prefix', 'virtualization_virtualmachine',
                                        'virtualization_vminterface', 'extras_taggeditem', 'core_objectchange'))
                ORDER BY 2 DESC
                """
            )
            tables = {
                name: {"total_bytes": total, "table_bytes": table, "index_bytes": index}
                for name, total, table, index in cursor.fetchall()
            }
            cursor.execute("SELECT pg_database_size(current_database())")
            database_bytes = cursor.fetchone()[0]
        counts: dict[str, int] = {}
        for name in ("DNSRecord", "DNSRRset", "DNSRecordSighting", "IPAssociation", "DNSRecordChange", "DNSFinding"):
            model = getattr(plugin_models, name)
            counts[model._meta.db_table] = model.objects.count()
        plugin_total = sum(v["total_bytes"] for k, v in tables.items() if k.startswith("netbox_dns_inventory_"))
        self.results.setdefault("tables", {})[label] = {
            "tables": tables,
            "row_counts": counts,
            "plugin_tables_total_bytes": plugin_total,
            "database_bytes": database_bytes,
        }
        self.write_results()

    def read_paths(self, user: Any) -> None:  # noqa: PLR0915
        from django.test import Client  # noqa: PLC0415
        from ipam.models import IPAddress  # noqa: PLC0415

        from netbox_dns_inventory.correlation import names_for_object, resolve_rrset  # noqa: PLC0415
        from netbox_dns_inventory.models import DNSRRset  # noqa: PLC0415

        rng = random.Random(SEED)
        client = Client()
        client.force_login(user)
        base = "/plugins/dns-inventory"
        rrset_total = DNSRRset.objects.count()
        rrset_bounds = (
            DNSRRset.objects.order_by("pk").values_list("pk", flat=True).first(),
            DNSRRset.objects.order_by("-pk").values_list("pk", flat=True).first(),
        )
        ip_bounds = (
            IPAddress.objects.order_by("pk").values_list("pk", flat=True).first(),
            IPAddress.objects.order_by("-pk").values_list("pk", flat=True).first(),
        )

        def sample_ids(model: Any, bounds: tuple[int, int], n: int) -> list[int]:
            wanted: list[int] = []
            while len(wanted) < n:
                probe = [rng.randint(bounds[0], bounds[1]) for _ in range(n * 2)]
                wanted += list(model.objects.filter(pk__in=probe).values_list("pk", flat=True)[: n - len(wanted)])
            return wanted

        def timed(label: str, fn: Callable[[], Any], repeats: int = 3) -> None:
            def run() -> dict[str, Any]:
                seconds: list[float] = []
                statements: list[float] = []
                statuses: list[Any] = []
                for _ in range(repeats):
                    s0 = self.counter.statements
                    t0 = time.perf_counter()
                    statuses.append(fn())
                    seconds.append(time.perf_counter() - t0)
                    statements.append(self.counter.statements - s0)
                return {
                    "repeats": repeats,
                    "median_seconds": round(_median(seconds), 4),
                    "max_seconds": round(max(seconds), 4),
                    "median_statements": _median(statements),
                    "status": statuses[-1],
                }

            self.phase(label, run)

        def get(url: str) -> int:
            return int(client.get(url).status_code)

        per_page = 50
        timed("read_rrset_list_page1", lambda: get(f"{base}/rrsets/?per_page={per_page}"))
        mid = max(1, rrset_total // per_page // 2)
        timed("read_rrset_list_middle_page", lambda: get(f"{base}/rrsets/?per_page={per_page}&page={mid}"))
        timed("read_rrset_list_search", lambda: get(f"{base}/rrsets/?per_page={per_page}&q=h1f"))
        timed("read_rrset_list_filter_rrtype_cname", lambda: get(f"{base}/rrsets/?per_page={per_page}&rrtype=5"))

        rrset_ids = sample_ids(DNSRRset, rrset_bounds, 100)
        ip_ids = sample_ids(IPAddress, ip_bounds, 100)

        def per_item(label: str, ids: list[int], fn: Callable[[int], Any]) -> None:
            def run() -> dict[str, Any]:
                seconds, statements, bad = [], [], 0
                for pk in ids:
                    s0 = self.counter.statements
                    t0 = time.perf_counter()
                    result = fn(pk)
                    seconds.append(time.perf_counter() - t0)
                    statements.append(self.counter.statements - s0)
                    if result is None or (isinstance(result, int) and result != 200):
                        bad += 1
                return {
                    "items": len(ids),
                    "median_seconds": round(_median(seconds), 4),
                    "p95_seconds": round(_pct(seconds, 0.95), 4),
                    "max_seconds": round(max(seconds), 4),
                    "median_statements": _median(statements),
                    "max_statements": max(statements),
                    "not_ok": bad,
                }

            self.phase(label, run)

        per_item("read_resolve_rrset_x100", rrset_ids, lambda pk: resolve_rrset(pk, user))
        per_item("read_rrset_detail_page_x100", rrset_ids, lambda pk: get(f"{base}/rrsets/{pk}/"))
        per_item(
            "read_ip_names_for_object_x100", ip_ids, lambda pk: names_for_object(IPAddress.objects.get(pk=pk), user)
        )
        per_item("read_ip_dns_tab_x100", ip_ids, lambda pk: get(f"/ipam/ip-addresses/{pk}/dns/"))
