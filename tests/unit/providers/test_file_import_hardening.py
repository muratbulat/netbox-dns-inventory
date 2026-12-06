"""file_import hardening: $GENERATE spellings, limits during parsing, deadline, pseudo-types, zone names."""

from __future__ import annotations

import json
from typing import Any

import pytest

from netbox_dns_inventory.providers import (
    FileImportProvider,
    LimitExceeded,
    Limits,
    ViewRef,
    ZoneError,
    fetch_snapshot,
)

from .test_file_import import plugin_doc, provider


class TestGenerateBypassVariants:
    """Every spelling of a huge $GENERATE must stop at the record limit while parsing (never expand fully)."""

    @pytest.mark.parametrize(
        "text",
        [
            '$GENERATE "1-4000000000" h$ 300 IN A 192.0.2.1\n',
            "$GENERATE 1-4000000000( h$ 300 IN A 192.0.2.1 )\n",
            "$GENERATE ( 1-4000000000 h$ 300 IN A 192.0.2.1 )\n",
            "$GENERATE 1-4000000000 ; comment\n h$ 300 IN A 192.0.2.1\n",
            "$GENERATE\n1-4000000000 h$ 300 IN A 192.0.2.1\n",
            "$GENERATE 1-4000000000 h$ 300 IN A 192.0.2.1 ; trailing comment\n",
            "  $generate 1-4000000000 h$ 300 IN A 192.0.2.1\n",
            "$GENERATE 1-4000000000/1 h$ 300 IN A 192.0.2.1\n",
        ],
    )
    def test_huge_generate_never_expands(self, text: str) -> None:
        p = provider("zone", text, Limits(max_records_per_zone=500), origin="example.test.")
        # dnspython may report a syntax error for some spellings; none may succeed or expand
        with pytest.raises((LimitExceeded, ZoneError)):
            p.list_views()

    def test_parenthesized_generate_hits_the_record_limit(self) -> None:
        text = "$GENERATE 1-4000000000 ( h$ 300 IN A 192.0.2.1 )\n"
        p = provider("zone", text, Limits(max_records_per_zone=500), origin="example.test.")
        with pytest.raises(LimitExceeded):
            p.list_views()

    def test_records_at_the_limit_are_accepted(self) -> None:
        limits = Limits(max_records_per_zone=5)
        ok = provider("zone", "$GENERATE 1-5 h$ 300 IN A 192.0.2.1\n", limits, origin="example.test.")
        assert ok.list_views()
        over = provider("zone", "$GENERATE 1-6 h$ 300 IN A 192.0.2.1\n", limits, origin="example.test.")
        with pytest.raises(LimitExceeded):
            over.list_views()

    def test_deadline_applies_to_load(self) -> None:
        ticks = iter([0.0] + [1000.0] * 100)
        p = FileImportProvider(
            {"format": "zone", "origin": "example.test."},
            payload="a 300 IN A 192.0.2.1\n",
            limits=Limits(max_seconds_per_zone=5),
            clock=lambda: next(ticks),
        )
        with pytest.raises(LimitExceeded, match="time limit"):
            p.list_views()

    def test_default_import_byte_limit_is_lower(self) -> None:
        assert FileImportProvider({"format": "zone"}, payload="").limits.max_bytes_per_zone == 32 * 1024 * 1024


class TestPseudoTypesAndZoneNames:
    def test_wins_and_wins_r_import_from_exporter_shaped_json(self) -> None:
        rec = [
            {"name": "example.test.", "type": "WINS", "ttl": 300, "data": "L1 C1 192.0.2.5"},
            {"name": "example.test.", "type": "WINSR", "ttl": 300, "data": "L1 C1 corp.example.test."},
            {"name": "x.example.test.", "type": "WINS-R", "ttl": 300, "data": "corp.example.test."},
            {"name": "x.example.test.", "type": "TYPE65280", "ttl": 300, "data": "\\# 1 00"},
        ]
        doc = plugin_doc(views=[{"name": "v", "zones": [{"name": "example.test.", "records": rec}]}])
        p = provider("json", json.dumps(doc))
        zone = p.list_zones(ViewRef("v"))[0]
        types = [r.rrtype for r in fetch_snapshot(p, ViewRef("v"), zone).records]
        assert types == ["WINS", "WINS-R", "WINS-R", "TYPE65280"]

    def test_wins_in_csv(self) -> None:
        p = provider("csv", "name,type,ttl,data,zone\na.example.test.,wins,5,L1 192.0.2.5,example.test\n")
        assert p.list_zones(ViewRef("default"))[0].name == "example.test."

    def test_zone_names_are_canonical_in_json_and_csv(self) -> None:
        rec = {"name": "a.example.test.", "type": "A", "ttl": 1, "data": "192.0.2.1"}
        doc = plugin_doc(views=[{"name": "v", "zones": [{"name": "Example.Test", "records": [rec]}]}])
        assert [z.name for z in provider("json", json.dumps(doc)).list_zones(ViewRef("v"))] == ["example.test."]
        csv_text = (
            "name,type,ttl,data,zone\n"
            "a.example.test.,A,1,192.0.2.1,example.test\n"
            "b.example.test.,A,1,192.0.2.1,EXAMPLE.test.\n"
        )
        zones = provider("csv", csv_text).list_zones(ViewRef("default"))
        assert [z.name for z in zones] == ["example.test."]

    def test_duplicate_zone_spellings_are_rejected_in_json(self) -> None:
        z: dict[str, Any] = {"records": []}
        doc = plugin_doc(views=[{"name": "v", "zones": [dict(z, name="example.test."), dict(z, name="EXAMPLE.test")]}])
        with pytest.raises(ZoneError, match="duplicate"):
            provider("json", json.dumps(doc)).list_views()

    def test_owner_outside_zone_is_rejected(self) -> None:
        rec = {"name": "www.example.net.", "type": "A", "ttl": 1, "data": "192.0.2.1"}
        doc = plugin_doc(views=[{"name": "v", "zones": [{"name": "example.test.", "records": [rec]}]}])
        with pytest.raises(ZoneError, match="not inside the zone"):
            provider("json", json.dumps(doc)).list_views()
        with pytest.raises(ZoneError, match="not inside"):
            provider("csv", "name,type,ttl,data,zone\nwww.example.net.,A,1,192.0.2.1,example.test.\n").list_views()

    def test_zone_file_ttl_above_int4_is_clamped_by_guard(self) -> None:
        text = "$TTL 4000000000\n@ IN SOA ns1 h 1 2 3 4 5\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
        p = provider("zone", text, origin="example.test.")
        snap = fetch_snapshot(p, ViewRef("default"), p.list_zones(ViewRef("default"))[0])
        assert {r.ttl for r in snap.records} == {0}
