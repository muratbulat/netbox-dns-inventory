"""Render the Markdown tables of docs/benchmarks.md from the measured ``results-<size>.json`` files.

    python tests/perf/render_tables.py /tmp/claude-1000/dnsinv-bench

Numbers are copied from the files, never computed from other numbers except unit conversions (bytes to MiB) and
ratios that are labelled as such. A phase that did not run or failed is shown as ``not measured`` with the reason.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SYNC_PHASES = (
    ("sync_full", "First full sync (correlation off)"),
    ("sync_unchanged", "Second sync, unchanged (correlation off)"),
    ("sync_changed", "Third sync, about 1 % changed (correlation off)"),
    ("sync_unchanged_with_correlation", "Unchanged sync with correlation and reports after each zone"),
    ("sync_changed_with_correlation", "Sync back to the original (about 1 % changed), with correlation and reports"),
    ("correlation_recompute", "Correlation recompute, all zones (reports off)"),
    ("report_unused", "Unused report, all zones"),
    ("report_consistency", "Consistency report, all zones"),
    ("prune_dry_run_now", "Prune dry run (retention periods, now)"),
    ("prune_dry_run_in_500_days", "Prune dry run (clock set 500 days ahead)"),
    ("setup_netbox_objects", "Setup: NetBox objects (prefixes, IPs, VMs, VIPs), not part of the plugin"),
)
READ_PHASES = (
    ("read_rrset_list_page1", "RRset list, page 1 (50 rows, VIP column)"),
    ("read_rrset_list_middle_page", "RRset list, middle page"),
    ("read_rrset_list_search", "RRset list, search `q=h1f`"),
    ("read_rrset_list_filter_rrtype_cname", "RRset list, filter rrtype=CNAME"),
    ("read_resolve_rrset_x100", "`resolve_rrset`, 100 random RRsets (per call)"),
    ("read_rrset_detail_page_x100", "RRset detail page, 100 random RRsets (per page)"),
    ("read_ip_names_for_object_x100", "`names_for_object`, 100 random IPs (per call)"),
    ("read_ip_dns_tab_x100", "IP address DNS tab, 100 random IPs (per page)"),
)


def load(directory: Path) -> dict[int, dict[str, Any]]:
    results: dict[int, dict[str, Any]] = {}
    for path in sorted(directory.glob("results-*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        results[int(data["size"])] = data
    return dict(sorted(results.items()))


def secs(v: float) -> str:
    if v >= 100:
        return f"{v:,.0f}"
    if v >= 10:
        return f"{v:.1f}"
    return f"{v:.2f}" if v >= 0.01 else f"{v:.3f}"


def cell(phase: dict[str, Any] | None, field: str) -> str:
    if phase is None:
        return "not measured"
    if phase.get("error"):
        return "failed"
    value = phase.get(field)
    return "n/a" if value is None else (secs(value) if isinstance(value, float) else f"{value:,}")


def table(results: dict[int, dict[str, Any]], phases: tuple[tuple[str, str], ...], field: str, title: str) -> str:
    sizes = list(results)
    lines = [
        f"| {title} | " + " | ".join(f"{s:,}" for s in sizes) + " |",
        "| --- | " + " | ".join("---:" for _ in sizes) + " |",
    ]
    for key, label in phases:
        cells = [cell(results[s]["phases"].get(key), field) for s in sizes]
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def read_table(results: dict[int, dict[str, Any]]) -> str:
    sizes = list(results)
    head = "| Read path (median seconds; median statements) | " + " | ".join(f"{s:,}" for s in sizes) + " |"
    lines = [head, "| --- | " + " | ".join("---:" for _ in sizes) + " |"]
    for key, label in READ_PHASES:
        cells = []
        for s in sizes:
            phase = results[s]["phases"].get(key)
            detail = (phase or {}).get("detail")
            if phase is None or phase.get("error") or not detail:
                cells.append("not measured")
            else:
                cells.append(f"{detail['median_seconds']} s; {detail['median_statements']:g}")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def units_table(results: dict[int, dict[str, Any]]) -> str:
    sizes = list(results)
    lines = [
        "| Per-zone statements, staging inserts excluded: median of the smallest / largest quarter of zones (min-max) | "
        + " | ".join(f"{s:,}" for s in sizes)
        + " |",
        "| --- | " + " | ".join("---:" for _ in sizes) + " |",
    ]
    for unit_key, kind, label in (
        ("sync_full", "sync_unit", "Sync unit, first full sync"),
        ("sync_unchanged", "sync_unit", "Sync unit, unchanged"),
        ("sync_changed", "sync_unit", "Sync unit, about 1 % changed"),
        ("correlation", "correlation_zone", "Correlation of one zone"),
        ("report_unused", "report_zone", "Unused report of one zone"),
        ("report_consistency", "report_zone", "Consistency report of one zone"),
    ):
        cells = []
        for s in sizes:
            summary = results[s].get("units", {}).get(unit_key, {}).get("summary", {}).get(kind)
            if not summary:
                cells.append("not measured")
            else:
                cells.append(
                    f"{summary['statements_median_smallest_quarter']:g} / {summary['statements_median_largest_quarter']:g}"
                    f" ({summary['statements_min']}-{summary['statements_max']})"
                )
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def mib(value: int) -> str:
    return f"{value / 1024 / 1024:,.0f}"


def sizes_table(results: dict[int, dict[str, Any]], label: str = "after_resyncs") -> str:
    sizes = list(results)
    lines = [
        "| Table size on disk (MiB, data + indexes), after all syncs | " + " | ".join(f"{s:,}" for s in sizes) + " |"
    ]
    lines.append("| --- | " + " | ".join("---:" for _ in sizes) + " |")
    names = [
        "netbox_dns_inventory_dnsrecord",
        "netbox_dns_inventory_dnsrrset",
        "netbox_dns_inventory_dnsrecordsighting",
        "netbox_dns_inventory_dnsrecordchange",
        "netbox_dns_inventory_ipassociation",
        "netbox_dns_inventory_dnsfinding",
        "netbox_dns_inventory_syncstagedrecord",
    ]
    for name in names:
        cells = []
        for s in sizes:
            t = results[s].get("tables", {}).get(label, {}).get("tables", {}).get(name)
            cells.append(mib(t["total_bytes"]) if t else "not measured")
        lines.append(f"| `{name.removeprefix('netbox_dns_inventory_')}` | " + " | ".join(cells) + " |")
    for key, title in (("plugin_tables_total_bytes", "All plugin tables"), ("database_bytes", "Whole test database")):
        cells = [
            mib(results[s]["tables"][label][key]) if label in results[s].get("tables", {}) else "not measured"
            for s in sizes
        ]
        lines.append(f"| **{title}** | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def dataset_table(results: dict[int, dict[str, Any]]) -> str:
    sizes = list(results)
    rows = (
        ("records", "Records"),
        ("zones_forward", "Forward zones"),
        ("zones_reverse", "Reverse zones"),
        ("largest_zone_records", "Largest zone (records)"),
        ("smallest_zone_records", "Smallest zone (records)"),
        ("distinct_addresses", "Distinct A/AAAA addresses"),
        ("json_bytes", "JSON document (MiB)"),
    )
    lines = [
        "| Dataset | " + " | ".join(f"{s:,}" for s in sizes) + " |",
        "| --- | " + " | ".join("---:" for _ in sizes) + " |",
    ]
    for key, label in rows:
        cells = [
            mib(results[s]["dataset"][key]) if key == "json_bytes" else f"{results[s]['dataset'][key]:,}" for s in sizes
        ]
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    results = load(Path(argv[1]) if len(argv) > 1 else Path("/tmp/claude-1000/dnsinv-bench"))  # noqa: S108
    if not results:
        print("no results found")  # noqa: T201
        return 1
    parts = [
        dataset_table(results),
        table(results, SYNC_PHASES, "seconds", "Wall time (seconds)"),
        table(results, SYNC_PHASES, "statements", "Statements issued through Django's cursor"),
        table(results, SYNC_PHASES, "peak_rss_mib", "Peak resident set size (MiB, high-water mark during the phase)"),
        units_table(results),
        read_table(results),
        sizes_table(results),
    ]
    print("\n\n".join(parts))  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
