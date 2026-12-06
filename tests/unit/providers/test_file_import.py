"""file_import provider: contract suite for all three formats, schema validation and malicious input."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import dns.zone
import pytest

from netbox_dns_inventory.providers import (
    ConfigError,
    FileImportProvider,
    LimitExceeded,
    Limits,
    ViewRef,
    ZoneError,
    ZoneRef,
    fetch_snapshot,
    guarded_fetch,
    validate_plugin_json,
)
from netbox_dns_inventory.providers.plugin_json import SCHEMA_ID, load_schema

from .contract import Case, ProviderContract

ZONE_TEXT = """\
$ORIGIN example.test.
$TTL 3600
@   IN SOA ns1.example.test. hostmaster.example.test. 2026120601 3600 900 604800 300
@   IN NS  ns1
ns1 IN A   192.0.2.53
www IN A   192.0.2.10
www IN AAAA 2001:db8::10
note IN TXT "=cmd|' /C calc'!A0"
"""

CSV_TEXT = """name,type,ttl,data,view,zone,scope,server
www.example.test.,A,300,192.0.2.10,internal,example.test.,,dns1.internal.example
www.example.test.,A,300,192.0.2.11,internal,example.test.,,dns1.internal.example
www.example.test.,A,300,203.0.113.10,external,example.test.,,dns2.internal.example
"""


def plugin_doc(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema": SCHEMA_ID,
        "generated": "2026-12-06T10:00:00Z",
        "source": {"server": "dns1.internal.example", "provider": "windows_dns"},
        "views": [
            {
                "name": "default",
                "zones": [
                    {
                        "name": "example.test.",
                        "serial": 42,
                        "kind": "primary",
                        "scope": None,
                        "dynamic_update": True,
                        "records": [
                            {
                                "name": "www.example.test.",
                                "type": "A",
                                "ttl": 300,
                                "data": "192.0.2.10",
                                "timestamp": "2026-12-05T08:00:00+00:00",
                                "meta": {"static": False},
                            },
                            {"name": "mail.example.test.", "type": "a", "ttl": 300, "data": "192.0.2.25"},
                        ],
                    },
                    {
                        "name": "example.test.",
                        "serial": 7,
                        "kind": "primary",
                        "scope": "branch-a",
                        "dynamic_update": None,
                        "records": [{"name": "www.example.test.", "type": "A", "ttl": 60, "data": "192.0.2.77"}],
                    },
                ],
            }
        ],
    }
    doc.update(overrides)
    return doc


def provider(fmt: str, payload: str | bytes, limits: Limits | None = None, **config: Any) -> FileImportProvider:
    return FileImportProvider({"format": fmt, **config}, payload=payload, limits=limits)


class TestZoneContract(ProviderContract):
    @pytest.fixture
    def case(self) -> Case:
        return Case(
            provider("zone", ZONE_TEXT),
            ViewRef("default"),
            ZoneRef("example.test."),
            expected_count=6,
            broken=provider("bogus", ZONE_TEXT),
        )


class TestJsonContract(ProviderContract):
    @pytest.fixture
    def case(self) -> Case:
        return Case(
            provider("json", json.dumps(plugin_doc())),
            ViewRef("default"),
            ZoneRef("example.test.", scope=None),
            expected_count=2,
            broken=provider("json", "{}", **{"path": "/etc/hosts"}),
        )


class TestCsvContract(ProviderContract):
    @pytest.fixture
    def case(self) -> Case:
        return Case(
            provider("csv", CSV_TEXT),
            ViewRef("internal"),
            ZoneRef("example.test."),
            expected_count=2,
            broken=FileImportProvider({"format": "csv"}),
        )


class TestZoneFormat:
    def test_records_and_serial(self) -> None:
        p = provider("zone", ZONE_TEXT, server="dns1.internal.example")
        snap = fetch_snapshot(p, ViewRef("default"), p.list_zones(ViewRef("default"))[0])
        assert snap.complete.serial == 2026120601
        owners = {(r.owner, r.rrtype, r.rdata_text) for r in snap.records}
        assert ("www.example.test.", "A", "192.0.2.10") in owners
        assert ("ns1.example.test.", "A", "192.0.2.53") in owners
        assert all(r.server == "dns1.internal.example" for r in snap.records)
        assert p.list_zones(ViewRef("default"))[0].serial == 2026120601

    def test_origin_from_config(self) -> None:
        p = provider("zone", "@ 300 IN A 192.0.2.1\nwww 300 IN A 192.0.2.2\n", origin="example.net.", view="ext")
        assert [v.name for v in p.list_views()] == ["ext"]
        assert p.list_zones(ViewRef("ext"))[0].name == "example.net."
        assert p.list_zones(ViewRef("ext"))[0].serial is None

    def test_no_origin_is_an_error(self) -> None:
        with pytest.raises(ZoneError):
            provider("zone", "www 300 IN A 192.0.2.2\n").list_views()

    def test_bytes_payload_and_bom(self) -> None:
        p = provider("zone", b"\xef\xbb\xbf" + ZONE_TEXT.encode())
        assert p.list_zones(ViewRef("default"))

    def test_test_connection_reports_counts(self) -> None:
        result = provider("zone", ZONE_TEXT).test_connection()
        assert result.ok
        assert result.details["records"] == 6

    def test_test_connection_failure_is_generic(self) -> None:
        result = provider("zone", "$INCLUDE /etc/passwd\n", origin="example.test.").test_connection()
        assert not result.ok
        assert "passwd" not in result.message

    def test_unknown_zone(self) -> None:
        p = provider("zone", ZONE_TEXT)
        with pytest.raises(ZoneError):
            list(p.fetch_zone(ViewRef("default"), ZoneRef("other.example.test.")))
        assert p.list_zones(ViewRef("nope")) == []


class TestMaliciousZoneFiles:
    def test_include_is_refused(self) -> None:
        target = "/etc/passwd"
        p = provider("zone", f"$INCLUDE {target}\n@ 300 IN A 192.0.2.1\n", origin="example.test.")
        with pytest.raises(ZoneError) as info:
            p.list_views()
        assert "root:" not in str(info.value)

    def test_include_with_origin_is_refused(self, tmp_path: Path) -> None:
        inc = tmp_path / "inc.zone"
        inc.write_text("evil 300 IN A 192.0.2.66\n")
        p = provider("zone", f"$INCLUDE {inc} example.test.\n", origin="example.test.")
        with pytest.raises(ZoneError):
            p.list_views()

    def test_generate_hits_record_limit_before_expansion(self) -> None:
        p = provider(
            "zone",
            "$GENERATE 1-10000000 host-$ 300 IN A 192.0.2.1\n",
            Limits(max_records_per_zone=1000),
            origin="example.test.",
        )
        with pytest.raises(LimitExceeded):
            p.list_views()

    def test_generate_cumulative_and_stepped(self) -> None:
        text = "$GENERATE 1-600 a$ 300 IN A 192.0.2.1\n$GENERATE 1-600 b$ 300 IN A 192.0.2.1\n"
        with pytest.raises(LimitExceeded):
            provider("zone", text, Limits(max_records_per_zone=1000), origin="example.test.").list_views()
        stepped = "$GENERATE 1-10000000/100000 c$ 300 IN A 192.0.2.1\n"
        p = provider("zone", stepped, Limits(max_records_per_zone=1000), origin="example.test.")
        assert len(list(p.fetch_zone(ViewRef("default"), p.list_zones(ViewRef("default"))[0]))) == 101

    def test_small_generate_works(self) -> None:
        p = provider("zone", "$GENERATE 1-3 h$ 300 IN A 192.0.2.$\n", origin="example.test.")
        snap = fetch_snapshot(p, ViewRef("default"), p.list_zones(ViewRef("default"))[0])
        assert len(snap.records) == 3

    def test_bad_generate_range_is_a_syntax_error(self) -> None:
        with pytest.raises(ZoneError):
            provider("zone", "$GENERATE nonsense h$ 300 IN A 192.0.2.1\n", origin="example.test.").list_views()

    def test_oversized_file_refused_before_parsing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def explode(*args: object, **kwargs: object) -> None:
            raise AssertionError("parser must not run")

        monkeypatch.setattr(dns.zone, "from_text", explode)
        p = provider("zone", "a 300 IN A 192.0.2.1\n" * 1000, Limits(max_bytes_per_zone=1024), origin="example.test.")
        with pytest.raises(LimitExceeded):
            p.list_views()

    def test_extremely_long_line(self) -> None:
        line = 't 300 IN TXT "' + "A" * (70 * 1024) + '"\n'
        with pytest.raises(LimitExceeded):
            provider("zone", line, origin="example.test.").list_views()

    def test_too_many_lines(self) -> None:
        with pytest.raises(LimitExceeded):
            provider("zone", "\n" * 20_000, Limits(max_records_per_zone=10), origin="example.test.").list_views()

    def test_record_limit(self) -> None:
        text = "".join(f"h{i} 300 IN A 192.0.2.1\n" for i in range(20))
        with pytest.raises(LimitExceeded):
            provider("zone", text, Limits(max_records_per_zone=10), origin="example.test.").list_views()

    @pytest.mark.parametrize(
        "payload", [b"\x00\x01\x02garbage", b"\xff\xfe\x00\x00", bytes(range(256)) * 4, b"((((((((("]
    )
    def test_binary_garbage(self, payload: bytes) -> None:
        with pytest.raises(ZoneError):
            provider("zone", payload, origin="example.test.").list_views()

    def test_invalid_utf8(self) -> None:
        with pytest.raises(ZoneError, match="UTF-8"):
            provider("zone", b"www 300 IN A 192.0.2.1\n\xc3\x28\n", origin="example.test.").list_views()

    def test_error_text_has_no_control_characters(self) -> None:
        with pytest.raises(ZoneError) as info:
            provider("zone", "www 300 IN BOGUS \x1b[31mred\n", origin="example.test.").list_views()
        assert "\x1b" not in str(info.value)

    def test_syntax_error(self) -> None:
        with pytest.raises(ZoneError):
            provider("zone", "www 300 IN A not-an-address\n", origin="example.test.").list_views()


class TestPaths:
    def test_path_disabled_without_roots(self, tmp_path: Path) -> None:
        f = tmp_path / "z.zone"
        f.write_text(ZONE_TEXT)
        p = FileImportProvider({"format": "zone", "path": str(f)})
        assert any("disabled" in m for m in p.validate_config())
        with pytest.raises(ConfigError):
            p.list_views()

    def test_path_inside_root(self, tmp_path: Path) -> None:
        f = tmp_path / "z.zone"
        f.write_text(ZONE_TEXT)
        p = FileImportProvider({"format": "zone", "path": str(f)}, import_roots=[str(tmp_path)])
        assert p.validate_config() == []
        assert p.list_zones(ViewRef("default"))[0].name == "example.test."

    def test_path_outside_root_and_traversal(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        outside = tmp_path / "outside.zone"
        outside.write_text(ZONE_TEXT)
        for path in (str(outside), str(root / ".." / "outside.zone")):
            p = FileImportProvider({"format": "zone", "path": path}, import_roots=[str(root)])
            assert any("outside" in m for m in p.validate_config())
            with pytest.raises(ConfigError):
                p.list_views()

    def test_symlink_escape_refused(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        target = tmp_path / "secret.zone"
        target.write_text(ZONE_TEXT)
        os.symlink(target, root / "link.zone")
        p = FileImportProvider({"format": "zone", "path": str(root / "link.zone")}, import_roots=[str(root)])
        with pytest.raises(ConfigError):
            p.list_views()

    def test_relative_path_and_both_sources(self, tmp_path: Path) -> None:
        p = FileImportProvider({"format": "zone", "path": "rel.zone"}, payload="x", import_roots=[str(tmp_path)])
        problems = p.validate_config()
        assert any("exactly one" in m for m in problems)
        assert any("absolute" in m for m in problems)

    def test_file_size_limit_and_special_files(self, tmp_path: Path) -> None:
        f = tmp_path / "big.zone"
        f.write_text(ZONE_TEXT * 100)
        p = FileImportProvider(
            {"format": "zone", "path": str(f)}, import_roots=[str(tmp_path)], limits=Limits(max_bytes_per_zone=100)
        )
        with pytest.raises(LimitExceeded):
            p.list_views()
        d = tmp_path / "dir"
        d.mkdir()
        with pytest.raises(ZoneError):
            FileImportProvider({"format": "zone", "path": str(d)}, import_roots=[str(tmp_path)]).list_views()
        with pytest.raises(ZoneError):
            FileImportProvider(
                {"format": "zone", "path": str(tmp_path / "missing")}, import_roots=[str(tmp_path)]
            ).list_views()

    def test_config_types(self) -> None:
        p = FileImportProvider({"format": "zone", "origin": 5, "view": 1}, payload="x")
        assert len(p.validate_config()) == 2


class TestPluginJson:
    def test_roundtrip_with_scopes_and_timestamps(self) -> None:
        p = provider("json", json.dumps(plugin_doc()))
        view = p.list_views()[0]
        zones = p.list_zones(view)
        assert [(z.name, z.scope, z.serial, z.dynamic_update) for z in zones] == [
            ("example.test.", None, 42, True),
            ("example.test.", "branch-a", 7, None),
        ]
        first = fetch_snapshot(p, view, zones[0])
        assert first.records[0].meta == {"static": False, "timestamp": "2026-12-05T08:00:00+00:00"}
        assert first.records[1].rrtype == "A"
        assert first.records[0].server == "dns1.internal.example"
        scoped = fetch_snapshot(p, view, zones[1])
        assert scoped.records[0].scope == "branch-a"
        assert scoped.complete.serial == 7

    def test_valid_document_has_no_errors(self) -> None:
        assert validate_plugin_json(plugin_doc()) == []

    def test_machine_schema_is_consistent(self) -> None:
        schema = load_schema()
        assert schema["properties"]["schema"]["const"] == SCHEMA_ID
        assert set(schema["required"]) == {"schema", "generated", "source", "views"}

    @pytest.mark.parametrize(
        ("doc", "fragment"),
        [
            ([], "must be an object"),
            ({"schema": "netbox-dns-inventory/v2"}, "unsupported schema version"),
            ({"schema": "other"}, "must be"),
            ({"schema": SCHEMA_ID}, "missing required property 'generated'"),
            (plugin_doc(extra=1), "unknown property 'extra'"),
            (plugin_doc(generated="yesterday"), "generated: is not a valid ISO 8601"),
            (plugin_doc(generated=5), "generated: must be an ISO 8601 string"),
            (plugin_doc(source=[]), "source: must be an object"),
            (plugin_doc(source={"server": "x"}), "missing required property 'provider'"),
            (plugin_doc(views={}), "views: must be an array"),
            (plugin_doc(views=[1]), "views[0]: must be an object"),
            (plugin_doc(views=[{"zones": []}]), "missing required property 'name'"),
            (plugin_doc(views=[{"name": "v", "zones": {}}]), "views[0].zones: must be an array"),
            (plugin_doc(views=[{"name": "v", "zones": [3]}]), "views[0].zones[0]: must be an object"),
            (plugin_doc(views=[{"name": "v", "zones": [{"name": "z."}]}]), "missing required property 'records'"),
            (plugin_doc(views=[{"name": "v", "zones": [{"name": "z.", "records": {}}]}]), "records: must be an array"),
            (plugin_doc(views=[{"name": "v", "zones": [{"name": "z.", "records": [], "serial": -1}]}]), "serial"),
            (plugin_doc(views=[{"name": "v", "zones": [{"name": "z.", "records": [], "serial": True}]}]), "serial"),
            (
                plugin_doc(views=[{"name": "v", "zones": [{"name": "z.", "records": [], "dynamic_update": "yes"}]}]),
                "dynamic_update",
            ),
            (
                plugin_doc(views=[{"name": "v", "zones": [{"name": "z.", "records": [], "kind": 5}]}]),
                "kind: must be a string",
            ),
        ],
    )
    def test_invalid_documents(self, doc: Any, fragment: str) -> None:
        errors = validate_plugin_json(doc)
        assert any(fragment in e for e in errors), errors

    @pytest.mark.parametrize(
        ("record", "fragment"),
        [
            (5, "records[0]: must be an object"),
            ({"name": "a.", "type": "A", "ttl": 1}, "missing required property 'data'"),
            ({"name": "a.", "type": "A", "ttl": -1, "data": "x"}, "ttl: must be an integer"),
            ({"name": "a.", "type": "A", "ttl": 1.5, "data": "x"}, "ttl: must be an integer"),
            ({"name": "a.", "type": "A", "ttl": 2**31, "data": "x"}, "ttl: must be an integer"),
            ({"name": "", "type": "A", "ttl": 1, "data": "x"}, "name: must not be empty"),
            ({"name": "a." * 600, "type": "A", "ttl": 1, "data": "x"}, "name: is longer"),
            ({"name": "a\x00.", "type": "A", "ttl": 1, "data": "x"}, "NUL"),
            ({"name": "a.", "type": 1, "ttl": 1, "data": "x"}, "type: must be a string"),
            ({"name": "a.", "type": "A", "ttl": 1, "data": "x", "timestamp": "never"}, "timestamp"),
            ({"name": "a.", "type": "A", "ttl": 1, "data": "x", "meta": []}, "meta: must be an object"),
            ({"name": "a.", "type": "A", "ttl": 1, "data": "x", "bogus": 1}, "unknown property 'bogus'"),
        ],
    )
    def test_invalid_records(self, record: Any, fragment: str) -> None:
        doc = plugin_doc(views=[{"name": "v", "zones": [{"name": "z.", "records": [record]}]}])
        errors = validate_plugin_json(doc)
        assert any(fragment in e for e in errors), errors

    def test_error_paths_are_precise(self) -> None:
        doc = plugin_doc()
        doc["views"][0]["zones"][1]["records"][0]["ttl"] = "x"
        assert validate_plugin_json(doc) == [
            "views[0].zones[1].records[0].ttl: must be an integer between 0 and 2147483647"
        ]

    def test_errors_are_capped(self) -> None:
        records = [{"name": "", "type": "", "ttl": -1, "data": ""} for _ in range(50)]
        doc = plugin_doc(views=[{"name": "v", "zones": [{"name": "z.", "records": records}]}])
        assert len(validate_plugin_json(doc)) == 20

    def test_record_limit_in_validator(self) -> None:
        records = [{"name": "a.", "type": "A", "ttl": 1, "data": "192.0.2.1"}] * 5
        doc = plugin_doc(views=[{"name": "v", "zones": [{"name": "z.", "records": records}]}])
        assert any("limit" in e for e in validate_plugin_json(doc, max_records=3))
        with pytest.raises(LimitExceeded):
            provider("json", json.dumps(doc), Limits(max_records_per_zone=3)).list_views()

    def test_metadata_depth_is_bounded(self) -> None:
        meta: dict[str, Any] = {}
        node = meta
        for _ in range(20):
            node["n"] = {}
            node = node["n"]
        rec = {"name": "a.", "type": "A", "ttl": 1, "data": "192.0.2.1", "meta": meta}
        doc = plugin_doc(views=[{"name": "v", "zones": [{"name": "z.", "records": [rec]}]}])
        assert any("nested deeper" in e for e in validate_plugin_json(doc))

    def test_meta_lists_are_checked(self) -> None:
        rec = {
            "name": "a.",
            "type": "A",
            "ttl": 1,
            "data": "192.0.2.1",
            "meta": {"l": [1, {"x": [[[[[[[[[[1]]]]]]]]]]}]},
        }
        doc = plugin_doc(views=[{"name": "v", "zones": [{"name": "z.", "records": [rec]}]}])
        assert any("nested deeper" in e for e in validate_plugin_json(doc))

    def test_unknown_record_type_is_rejected_on_import(self) -> None:
        rec = {"name": "a.z.", "type": "NOSUCHTYPE", "ttl": 1, "data": "x"}
        doc = plugin_doc(views=[{"name": "v", "zones": [{"name": "z.", "records": [rec]}]}])
        with pytest.raises(ZoneError, match="unknown record type"):
            provider("json", json.dumps(doc)).list_views()

    def test_duplicate_zone_rejected(self) -> None:
        z = {"name": "z.", "records": []}
        doc = plugin_doc(views=[{"name": "v", "zones": [z, z]}])
        with pytest.raises(ZoneError, match="duplicate"):
            provider("json", json.dumps(doc)).list_views()

    def test_import_error_lists_paths(self) -> None:
        doc = plugin_doc(schema="netbox-dns-inventory/v9")
        with pytest.raises(ZoneError, match="unsupported schema version"):
            provider("json", json.dumps(doc)).list_views()

    @pytest.mark.parametrize(
        "payload", ["{", "", "[" * 100_000, '{"a": NaN}', '{"schema": Infinity}', "1" * 5000, "\u0000"]
    )
    def test_malformed_and_hostile_json(self, payload: str) -> None:
        with pytest.raises(ZoneError):
            provider("json", payload).list_views()

    def test_deeply_nested_json(self) -> None:
        payload = '{"a":' * 50_000 + "1" + "}" * 50_000
        with pytest.raises(ZoneError):
            provider("json", payload).list_views()

    def test_oversized_json_refused(self) -> None:
        with pytest.raises(LimitExceeded):
            provider("json", json.dumps(plugin_doc()), Limits(max_bytes_per_zone=100)).list_views()

    def test_invalid_utf8_json(self) -> None:
        with pytest.raises(ZoneError, match="UTF-8"):
            provider("json", b'{"schema": "\xff"}').list_views()


class TestCsv:
    def test_views_and_zones(self) -> None:
        p = provider("csv", CSV_TEXT)
        assert [v.name for v in p.list_views()] == ["internal", "external"]
        snap = fetch_snapshot(p, ViewRef("external"), ZoneRef("example.test."))
        assert [r.rdata_text for r in snap.records] == ["203.0.113.10"]
        assert snap.records[0].server == "dns2.internal.example"

    def test_default_columns_and_options(self) -> None:
        p = provider(
            "csv",
            "name,type,ttl,data\nwww.example.test.,A,300,192.0.2.10\n",
            zone="example.test.",
            server="s1.internal.example",
        )
        snap = fetch_snapshot(p, ViewRef("default"), ZoneRef("example.test."))
        assert snap.records[0].server == "s1.internal.example"

    def test_scope_column(self) -> None:
        p = provider(
            "csv",
            "name,type,ttl,data,scope\na.example.test.,A,1,192.0.2.1,s1\na.example.test.,A,1,192.0.2.2,\n",
            zone="example.test.",
        )
        assert [(z.name, z.scope) for z in p.list_zones(ViewRef("default"))] == [
            ("example.test.", "s1"),
            ("example.test.", None),
        ]

    @pytest.mark.parametrize("cell", ["=1+1", "+SUM(A1)", "-2+3", "@SUM(1)", "=cmd|' /C calc'!A0", "\t=x", "'=x"])
    def test_formula_cells_are_kept_verbatim(self, cell: str) -> None:
        text = 'name,type,ttl,data\nn.example.test.,TXT,60,"' + cell.replace('"', '""') + '"\n'
        p = provider("csv", text, zone="example.test.")
        snap = fetch_snapshot(p, ViewRef("default"), ZoneRef("example.test."))
        assert snap.records[0].rdata_text == cell

    @pytest.mark.parametrize(
        ("text", "fragment"),
        [
            ("", "empty"),
            ("name,type,ttl\nx,A,1\n", "missing required columns"),
            ("name,type,ttl,data,bogus\n", "unknown or duplicate"),
            ("name,type,ttl,data,name\n", "unknown or duplicate"),
            ("name,type,ttl,data\nx.,A,1\n", "expected 4 columns"),
            ("name,type,ttl,data\n,A,1,192.0.2.1\n", "'name' is empty"),
            ("name,type,ttl,data\nx.,A,abc,192.0.2.1\n", "ttl must be an integer"),
            ("name,type,ttl,data\nx.,A,-5,192.0.2.1\n", "ttl is out of range"),
            ("name,type,ttl,data,zone\nx.z.,NOPE,5,192.0.2.1,z.\n", "unknown record type"),
            ("name,type,ttl,data\nx.,A,5,192.0.2.1\n", "no zone"),
            ('name,type,ttl,data\nx.,A,5,"unterminated\n', "could not be parsed"),
        ],
    )
    def test_malformed_csv(self, text: str, fragment: str) -> None:
        with pytest.raises(ZoneError, match=fragment):
            provider("csv", text).list_views()

    def test_row_limit(self) -> None:
        text = "name,type,ttl,data,zone\n" + "x.example.test.,A,1,192.0.2.1,example.test.\n" * 20
        with pytest.raises(LimitExceeded):
            provider("csv", text, Limits(max_records_per_zone=10)).list_views()

    def test_blank_lines_ignored_and_invalid_utf8(self) -> None:
        p = provider("csv", "name,type,ttl,data\n\nx.example.test.,A,1,192.0.2.1\n\n", zone="example.test.")
        assert len(fetch_snapshot(p, ViewRef("default"), ZoneRef("example.test.")).records) == 1
        with pytest.raises(ZoneError, match="UTF-8"):
            provider("csv", b"name,type,ttl,data\n\xff,A,1,x\n", zone="example.test.").list_views()

    def test_nul_bytes_rejected(self) -> None:
        with pytest.raises(ZoneError, match="NUL"):
            provider("csv", "name,type,ttl,data\nx\x00,A,1,x\n", zone="example.test.").list_views()

    def test_oversized_field_is_rejected(self) -> None:
        text = 'name,type,ttl,data\nx.,TXT,1,"' + "A" * 200_000 + '"\n'
        with pytest.raises(ZoneError):
            provider("csv", text, zone="example.test.").list_views()


def test_guard_accepts_file_import_stream() -> None:
    p = provider("zone", ZONE_TEXT)
    items = list(guarded_fetch(p, ViewRef("default"), ZoneRef("example.test.")))
    assert items[-1].count == 6  # type: ignore[union-attr]


def test_plugin_json_accepts_zone_meta_from_windows_exporter() -> None:
    doc = {
        "schema": "netbox-dns-inventory/v1",
        "generated": "2026-12-06T10:00:00+00:00",
        "source": {"server": "dns1.internal.example", "provider": "windows_dns_exporter"},
        "views": [
            {
                "name": "default",
                "zones": [
                    {
                        "name": "example.test.",
                        "serial": 1,
                        "kind": "primary",
                        "scope": None,
                        "dynamic_update": True,
                        "meta": {"is_ds_integrated": True, "replication_scope": "Domain", "is_reverse": False},
                        "records": [],
                    }
                ],
            }
        ],
    }
    assert validate_plugin_json(doc) == []
    doc["views"][0]["zones"][0]["meta"] = "not-an-object"  # type: ignore[index]
    assert any("meta" in err for err in validate_plugin_json(doc))
