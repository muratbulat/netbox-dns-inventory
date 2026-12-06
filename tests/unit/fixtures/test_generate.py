"""The synthetic dataset generator is deterministic and produces documentation-reserved data only."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

import pytest

from netbox_dns_inventory.providers.plugin_json import validate_plugin_json
from tests.fixtures import generate as gen


def _digest(ds: gen.Dataset) -> str:
    return hashlib.sha256(gen.json_bytes(ds)).hexdigest()


def test_same_seed_is_byte_identical() -> None:
    assert _digest(gen.generate(7, 3000, 6)) == _digest(gen.generate(7, 3000, 6))


def test_other_seed_differs() -> None:
    assert _digest(gen.generate(7, 3000, 6)) != _digest(gen.generate(8, 3000, 6))


@pytest.mark.parametrize(("records", "zones"), [(2000, 4), (10_000, 10), (30_000, 25)])
def test_exact_record_count_and_reserved_data_only(records: int, zones: int) -> None:
    ds = gen.generate(3, records, zones)
    assert ds.record_count == records
    assert gen.check_reserved(ds) == []


def test_json_document_is_valid_plugin_json_v1() -> None:
    ds = gen.generate(1, 5000, 8)
    doc = json.loads(gen.json_bytes(ds))
    assert validate_plugin_json(doc) == []
    assert sum(len(z["records"]) for z in doc["views"][0]["zones"]) == 5000


def test_mix_is_close_to_the_target_shares() -> None:
    ds = gen.generate(1, 20_000, 10)
    counts = Counter(r.type for _, r in ds.iter_records())
    total = ds.record_count
    assert 0.50 <= counts["A"] / total <= 0.60
    assert 0.08 <= counts["AAAA"] / total <= 0.12
    assert 0.13 <= counts["CNAME"] / total <= 0.17
    assert 0.10 <= counts["PTR"] / total <= 0.13
    for rtype in ("MX", "TXT", "SRV", "SOA", "NS"):
        assert counts[rtype] > 0
    assert any(r.name.startswith("*.") for _, r in ds.iter_records())  # wildcards
    assert len({r.ttl for _, r in ds.iter_records()}) >= 5  # TTL variety


def test_no_duplicate_records_and_unique_zones() -> None:
    ds = gen.generate(5, 20_000, 10)
    keys = [(z.name, r.name, r.type, r.data) for z, r in ds.iter_records()]
    assert len(keys) == len(set(keys))
    assert len({z.name for z in ds.zones}) == len(ds.zones)


def test_has_multi_record_sets_cname_chains_and_reverse_zones() -> None:
    ds = gen.generate(2, 20_000, 10)
    sizes = Counter((z.name, r.name, r.type) for z, r in ds.iter_records())
    assert max(sizes.values()) >= 2
    cname = {r.name: r.data for _, r in ds.iter_records() if r.type == "CNAME"}
    assert any(target in cname for target in cname.values())  # a chain of at least two hops
    reverse = [z for z in ds.zones if z.reverse]
    assert reverse
    assert all(z.name.endswith(".in-addr.arpa.") for z in reverse)
    assert all(r.type in ("SOA", "NS", "PTR") for z in reverse for r in z.records)


def test_check_reserved_flags_real_looking_data() -> None:
    ds = gen.generate(1, 2000, 4)
    ds.zones[0].records.append(gen.Rec("host.corp.local.", "A", 300, "100.64.0.1"))
    assert gen.check_reserved(ds)


def test_mutate_is_deterministic_and_changes_about_one_percent() -> None:
    ds = gen.generate(1, 20_000, 10)
    a, b = gen.mutate(ds, 2, 0.01), gen.mutate(ds, 2, 0.01)
    assert _digest(a) == _digest(b)
    before = {(z.name, r) for z, r in ds.iter_records() if r.type != "SOA"}
    after = {(z.name, r) for z, r in a.iter_records() if r.type != "SOA"}
    changed = len(before - after) + len(after - before)
    assert 0.005 * 20_000 <= changed <= 0.03 * 20_000
    assert gen.check_reserved(a) == []
    assert ds.record_count == 20_000  # the original is untouched


def test_zone_files_and_cli(tmp_path: Path) -> None:
    argv = ["--seed", "1", "--records", "2000", "--zones", "3", "--out", str(tmp_path), "--zone-files", "--changed"]
    assert gen.main(argv) == 0
    assert (tmp_path / "plugin-2000-seed1.json").stat().st_size > 0
    assert (tmp_path / "plugin-2000-seed1-changed.json").exists()
    files = list((tmp_path / "zones").glob("*.zone"))
    assert files
    assert files[0].read_text().startswith("$ORIGIN ")


def test_too_few_records_is_rejected() -> None:
    with pytest.raises(ValueError, match="too few"):
        gen.generate(1, 50, 10)
    with pytest.raises(ValueError, match="at least 1"):
        gen.generate(1, 1000, 0)
