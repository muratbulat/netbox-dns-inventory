"""windows_dns provider with a fake WinRM runner: conversion, parity with the exporter, limits and safety."""

from __future__ import annotations

import importlib.util
import json
import logging
import re
from types import SimpleNamespace
from typing import Any

import pytest

from netbox_dns_inventory.normalize import normalize_rdata
from netbox_dns_inventory.providers import (
    AuthError,
    Capability,
    ConfigError,
    FileImportProvider,
    LimitExceeded,
    Limits,
    ProviderPermissionError,
    RawRecord,
    TargetNotAllowed,
    TargetPolicy,
    TransientError,
    ViewRef,
    WindowsDnsProvider,
    ZoneComplete,
    ZoneError,
    ZoneRef,
    available_providers,
    fetch_snapshot,
    guarded_fetch,
)
from netbox_dns_inventory.providers import windows_dns as wd

from . import windows_support as ws
from .contract import Case, ProviderContract

HAS_PYPSRP = importlib.util.find_spec("pypsrp") is not None
MODES = ["mapping", pytest.param("clixml", marks=pytest.mark.skipif(not HAS_PYPSRP, reason="pypsrp not installed"))]
VIEW = ViewRef("default")
ZONE = ZoneRef(name="example.test.", kind="primary")
INSECURE = {"allow_insecure_winrm": True}


def make(
    config: dict[str, Any] | None = None,
    *,
    runner: Any = None,
    mode: str = "mapping",
    secrets: dict[str, str] | None = None,
    limits: Limits | None = None,
    target_policy: TargetPolicy | None = None,
    operator: dict[str, Any] | None = None,
) -> tuple[WindowsDnsProvider, ws.Factory]:
    factory = ws.Factory(runner if runner is not None else ws.FakeRunner(mode=mode))
    cfg = {"host": ws.HOST, **(config or {})}
    provider = WindowsDnsProvider(
        cfg,
        secrets,
        runner_factory=factory,
        limits=limits,
        target_policy=target_policy or ws.policy(),
        operator=operator,
    )
    return provider, factory


def records_of(provider: WindowsDnsProvider, zone: ZoneRef) -> tuple[list[RawRecord], ZoneComplete]:
    snapshot = fetch_snapshot(provider, VIEW, zone)
    return snapshot.records, snapshot.complete


# -- shared contract ---------------------------------------------------------------------------------------
class TestWindowsContract(ProviderContract):
    @pytest.fixture
    def case(self) -> Case:
        provider, _ = make(secrets={"username": ws.USERNAME, "password": ws.PASSWORD}, config={"auth": "ntlm"})
        broken = WindowsDnsProvider({}, runner_factory=ws.Factory(), target_policy=ws.policy())
        return Case(
            provider=provider,
            view=VIEW,
            zone=ZONE,
            expected_count=11,
            secrets=[ws.USERNAME, ws.PASSWORD],
            broken=broken,
        )


def test_identity_and_capabilities() -> None:
    caps = WindowsDnsProvider.capabilities
    assert WindowsDnsProvider.key == "windows_dns"
    assert frozenset({5986, 5985}) == WindowsDnsProvider.DEFAULT_PORTS
    assert WindowsDnsProvider.secret_fields == ("username", "password")
    expected = (
        Capability.ZONE_ENUMERATION
        | Capability.RECORD_ENUMERATION
        | Capability.FULL_SNAPSHOT
        | Capability.SERIAL
        | Capability.ZONE_SCOPES
    )
    assert caps == expected
    # honest flags: no views, no deltas, no resolver observations, no offline import
    for flag in (Capability.VIEWS, Capability.INCREMENTAL, Capability.POINT_QUERY, Capability.OFFLINE_IMPORT):
        assert flag not in caps
    assert available_providers(refresh=True)["windows_dns"] is WindowsDnsProvider


# -- listing ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("mode", MODES)
def test_list_zones_scopes_and_exclusions(mode: str) -> None:
    provider, _ = make(mode=mode)
    refs = provider.list_zones(VIEW)
    assert [(r.name, r.scope) for r in refs] == [
        ("example.test.", None),
        ("example.test.", "internal"),
        ("2.0.192.in-addr.arpa.", None),
        ("example.net.", None),
        ("fwd.example.org.", None),
    ]  # TrustAnchors and the auto-created zone are excluded; the default scope is the zone itself
    by_name = {(r.name, r.scope): r for r in refs}
    primary = by_name[("example.test.", None)]
    assert primary.kind == "primary"
    assert primary.dynamic_update is True
    assert primary.meta == {
        "is_ds_integrated": True,
        "replication_scope": "Domain",
        "is_reverse": False,
        "is_auto_created": False,
    }
    assert by_name[("2.0.192.in-addr.arpa.", None)].meta["is_reverse"] is True
    assert by_name[("example.net.", None)].kind == "secondary"
    assert by_name[("example.net.", None)].dynamic_update is False
    forwarder = by_name[("fwd.example.org.", None)]
    assert (forwarder.kind, forwarder.dynamic_update, dict(forwarder.meta)) == ("forwarder", None, {})
    assert [v.name for v in provider.list_views()] == ["default"]
    assert [v.name for v in make({"view": "windows"})[0].list_views()] == ["windows"]


def test_list_zones_options() -> None:
    runner = ws.FakeRunner()
    provider, _ = make({"zone_scopes": False, "zones": ["EXAMPLE.test."]}, runner=runner)
    assert [(r.name, r.scope) for r in provider.list_zones(VIEW)] == [("example.test.", None)]
    assert {c for c, _ in runner.calls} == {"Get-DnsServerZone"}  # no scope enumeration when switched off
    provider, _ = make({"exclude_zones": ["example.net", "TrustAnchors"]})
    assert "example.net." not in [r.name for r in provider.list_zones(VIEW)]


def test_list_zones_skips_unusable_names(caplog: pytest.LogCaptureFixture) -> None:
    runner = ws.FakeRunner()
    runner.dataset["zones"][0]["zone"]["ZoneName"] = "müller.example.test"
    provider, _ = make(runner=runner)
    with caplog.at_level(logging.WARNING):
        names = [r.name for r in provider.list_zones(VIEW)]
    assert not any("ller" in n for n in names)
    assert "unsupported name" in caplog.text


def test_list_zones_scope_name_filter(caplog: pytest.LogCaptureFixture) -> None:
    runner = ws.FakeRunner()
    runner.dataset["zones"][0]["scopes"] = ["example.test", "", "bad scope!", "ok-scope"]
    provider, _ = make(runner=runner)
    scopes = [r.scope for r in provider.list_zones(VIEW) if r.name == "example.test."]
    assert scopes == [None, "ok-scope"]


# -- records and parity with the exporter -------------------------------------------------------------------
def by_key(zones: list[Any]) -> dict[tuple[str, str | None], Any]:
    return {(z["name"], z.get("scope")): z for z in zones}


@pytest.mark.parametrize("mode", MODES)
def test_provider_and_exporter_produce_identical_records(mode: str) -> None:
    exporter_json = json.dumps(ws.load_exporter_output())
    file_provider = FileImportProvider({"format": "json"}, payload=exporter_json)
    file_view = file_provider.list_views()[0]
    file_zones = {(z.name, z.scope): z for z in file_provider.list_zones(file_view)}

    provider, _ = make(mode=mode)
    refs = provider.list_zones(VIEW)
    assert {(r.name, r.scope) for r in refs} == set(file_zones)
    total = 0
    for ref in refs:
        expected = file_zones[(ref.name, ref.scope)]
        assert (ref.kind, ref.dynamic_update) == (expected.kind, expected.dynamic_update)
        assert {k: v for k, v in expected.meta.items() if k != "skipped_types"} == dict(ref.meta)
        snapshot = fetch_snapshot(provider, VIEW, ref)
        expected_snapshot = fetch_snapshot(file_provider, file_view, expected)
        assert snapshot.records == expected_snapshot.records
        assert snapshot.complete.serial == expected_snapshot.complete.serial
        assert snapshot.complete.count == expected_snapshot.complete.count
        assert dict(snapshot.complete.meta.get("skipped_types", {})) == dict(expected.meta.get("skipped_types", {}))
        for record in snapshot.records:
            assert record.server == ws.HOST == expected_snapshot.records[0].server
            normalize_rdata(record.owner, record.rrtype, record.rdata_text)  # every record normalizes
        total += len(snapshot.records)
    assert total == 11 + 2 + 4 + 5


@pytest.mark.parametrize("mode", MODES)
def test_record_details(mode: str) -> None:
    provider, _ = make(mode=mode)
    records, complete = records_of(provider, ZONE)
    assert complete.serial == 2026120601
    assert complete.count == len(records) == 11
    by = {(r.owner, r.rrtype): r for r in records}
    assert by[("example.test.", "SOA")].rdata_text == (
        "ns1.example.test. hostmaster.example.test. 2026120601 900 600 86400 3600"
    )
    assert by[("example.test.", "MX")].rdata_text == "10 mail.example.test."
    assert by[("_sip._tcp.example.test.", "SRV")].rdata_text == "10 60 5060 sip.example.test."
    assert by[("www.example.test.", "AAAA")].rdata_text == "2001:db8::10"
    assert by[("app.example.test.", "CNAME")].rdata_text == "www.example.test."
    assert by[("txt.example.test.", "TXT")].rdata_text == (
        r'"v=spf1 -all" "second string with \"quote\" and \\ backslash"'
    )
    wins = by[("legacy.example.test.", "WINS")]
    assert wins.rdata_text == "192.0.2.20 192.0.2.21"
    assert dict(wins.meta) == {
        "windows_class": "DnsServerResourceRecordWins",
        "cache_timeout": 900,
        "lookup_timeout": 10,
        "replicate": False,
    }
    winsr = by[("example.test.", "WINS-R")]
    assert winsr.rdata_text == "example.test."
    assert dict(winsr.meta)["replicate"] is True
    dynamic = next(r for r in records if r.owner == "www.example.test." and r.rrtype == "A")
    assert dynamic.meta["timestamp"] == "2026-12-01T10:00:00.0000000Z"
    assert dynamic.ttl == 1200
    static = by[("ns1.example.test.", "A")]
    assert "timestamp" not in static.meta
    assert static.scope is None


def test_zone_scope_records_and_reverse_zone() -> None:
    provider, _ = make()
    records, complete = records_of(provider, ZoneRef("example.test.", scope="internal"))
    assert {(r.owner, r.rdata_text, r.scope) for r in records} == {
        ("www.example.test.", "198.51.100.10", "internal"),
        ("db.example.test.", "10.0.0.5", "internal"),
    }
    assert complete.serial is None  # scopes carry no SOA
    reverse, done = records_of(provider, ZoneRef("2.0.192.in-addr.arpa.", kind="primary"))
    assert ("10.2.0.192.in-addr.arpa.", "PTR", "www.example.test.") in {
        (r.owner, r.rrtype, r.rdata_text) for r in reverse
    }
    assert done.serial == 2026120602


def test_unsupported_types_are_skipped_and_counted(caplog: pytest.LogCaptureFixture) -> None:
    provider, _ = make()
    with caplog.at_level(logging.WARNING):
        records, complete = records_of(provider, ZoneRef("example.net.", kind="secondary"))
    assert complete.meta["skipped_types"] == {"DS": 2, "NAPTR": 1}
    assert complete.count == len(records) == 5
    assert "unsupported types were skipped" in caplog.text
    assert not any(r.rrtype in ("DS", "NAPTR") for r in records)


def test_txt_long_and_control_characters() -> None:
    provider, _ = make()
    records, _ = records_of(provider, ZoneRef("example.net.", kind="secondary"))
    by = {r.owner: r for r in records if r.rrtype == "TXT"}
    assert by["ctl.example.net."].rdata_text == r'"tab\009here"'
    long_text = by["long.example.net."].rdata_text
    pieces = re.findall(r'"([^"]*)"', long_text)
    assert len(pieces) == 2
    assert all(len(p.encode("utf-8")) <= 255 for p in pieces)
    assert "".join(pieces) == "a" * 300 + "é" * 10


def test_zone_serial() -> None:
    provider, _ = make()
    assert provider.zone_serial(VIEW, ZONE) == 2026120601
    assert provider.zone_serial(VIEW, ZoneRef("example.test.", scope="internal")) is None
    runner = ws.FakeRunner()
    runner.override[("Get-DnsServerResourceRecord", "example.test")] = []
    provider, _ = make(runner=runner)
    with pytest.raises(ZoneError, match="no SOA"):
        provider.zone_serial(VIEW, ZONE)


def test_root_zone_name_is_passed_without_trailing_dot() -> None:
    runner = ws.FakeRunner()
    provider, _ = make(runner=runner)
    list(provider.fetch_zone(VIEW, ZONE))
    assert runner.calls[-1] == ("Get-DnsServerResourceRecord", {"ZoneName": "example.test"})
    assert provider._zone_parameters(ZoneRef(".")) == {"ZoneName": "."}


# -- parameters, cmdlets: the JEA role ---------------------------------------------------------------------
def test_only_allowed_cmdlets_and_parameters_are_used() -> None:
    runner = ws.FakeRunner()
    provider, _ = make(runner=runner)
    for ref in provider.list_zones(VIEW):
        list(provider.fetch_zone(VIEW, ref))
    provider.zone_serial(VIEW, ZONE)
    provider.test_connection()
    assert runner.calls
    for cmdlet, params in runner.calls:
        assert cmdlet in wd.ALLOWED_CMDLETS
        assert set(params) <= set(wd.ALLOWED_CMDLETS[cmdlet])
        assert "ComputerName" not in params
        assert "CimSession" not in params


def parse_role_capability(text: str) -> dict[str, dict[str, Any]]:
    """Cmdlets of the .psrc with, per parameter, the ValidatePattern text or the ValidateSet values (None: no rule)."""
    role: dict[str, dict[str, Any]] = {}
    for block in re.split(r"@\{\s*Name\s*=\s*'DnsServer.", text)[1:]:
        cmdlet = block.split("'", 1)[0]
        role[cmdlet] = {}
        pattern = r"Name\s*=\s*'(\w+)'(?:\s*;\s*Validate(Pattern|Set)\s*=\s*((?:'[^']*'[\s,]*)+))?"
        for m in re.finditer(pattern, block):
            values = re.findall(r"'([^']*)'", m.group(3) or "")
            role[cmdlet][m.group(1)] = (
                None if m.group(2) is None else (values[0] if m.group(2) == "Pattern" else values)
            )
    return role


def test_provider_table_matches_role_capability_file() -> None:
    text = (ws.FIXTURES.parents[4] / "exporters" / "windows" / "DnsInventoryReader.psrc").read_text("utf-8")
    role = parse_role_capability(text)
    assert set(role) == set(wd.ALLOWED_CMDLETS)
    for cmdlet, params in wd.ALLOWED_CMDLETS.items():
        assert set(role[cmdlet]) == set(params), cmdlet
        for name, rule in params.items():
            if isinstance(rule, re.Pattern):
                assert rule.pattern == role[cmdlet][name], (cmdlet, name)
            elif rule:
                assert {v.upper() for v in role[cmdlet][name]} == set(rule), (cmdlet, name)
            else:
                assert role[cmdlet][name] is None
    # the cmdlets the provider really issues are a subset of the role and carry no -ComputerName or -CimSession
    assert not any("ComputerName" in p or "CimSession" in p for p in wd.ALLOWED_CMDLETS.values())


def test_all_cmdlets_in_the_sources_are_read_only() -> None:
    root = ws.FIXTURES.parents[4] / "netbox_dns_inventory" / "providers"
    for module in ("windows_dns.py", "winrm_runner.py"):
        source = (root / module).read_text("utf-8")
        for cmdlet in re.findall(r'"([A-Z][a-z]+-[A-Za-z]+)"', source):
            assert cmdlet.startswith("Get-"), cmdlet
        assert not re.search(r"\b(Set|Add|Remove|New|Clear|Invoke|Update|Register)-[A-Z]", source)


def test_invoke_refuses_unknown_cmdlets_and_values() -> None:
    runner = ws.FakeRunner()
    provider, _ = make(runner=runner)
    with pytest.raises(ConfigError, match="not allowed"):
        list(provider._invoke(runner, "Remove-DnsServerZone", {}, 10, 10))
    with pytest.raises(ZoneError, match="does not allow"):
        list(provider._invoke(runner, "Get-DnsServerZone", {"ComputerName": "x"}, 10, 10))
    with pytest.raises(ZoneError, match="does not allow"):
        list(provider._invoke(runner, "Get-DnsServerResourceRecord", {"ZoneName": "a b; Remove-Item"}, 10, 10))
    with pytest.raises(ZoneError, match="does not allow"):
        list(provider._invoke(runner, "Get-DnsServerResourceRecord", {"ZoneName": "a.test", "RRType": "BOGUS"}, 10, 10))
    assert not runner.calls
    ok = list(
        provider._invoke(runner, "Get-DnsServerResourceRecord", {"ZoneName": "example.test", "RRType": "soa"}, 9, 9)
    )
    assert ok == []  # the dataset has no record named like the (missing) Name filter; the call reached the runner
    assert runner.calls


def test_zone_names_with_special_characters_are_refused_before_sending() -> None:
    runner = ws.FakeRunner()
    provider, _ = make(runner=runner)
    with pytest.raises(ZoneError, match="does not allow"):
        list(provider.fetch_zone(VIEW, ZoneRef("evil zone;calc.test.")))
    with pytest.raises(ZoneError, match="does not allow"):
        list(provider.fetch_zone(VIEW, ZoneRef("example.test.", scope="x y")))
    assert not runner.calls


# -- allow-list and pinning ---------------------------------------------------------------------------------
def test_denied_target_never_opens_a_connection() -> None:
    provider, factory = make(target_policy=TargetPolicy([]))
    with pytest.raises(TargetNotAllowed):
        provider.list_zones(VIEW)
    with pytest.raises(TargetNotAllowed):
        list(provider.fetch_zone(VIEW, ZONE))
    with pytest.raises(TargetNotAllowed):
        provider.zone_serial(VIEW, ZONE)
    result = provider.test_connection()
    assert not result.ok
    assert factory.connections == []


@pytest.mark.parametrize("port", [22, 8080, 5987])
def test_ports_are_deny_by_default(port: int) -> None:
    provider, factory = make({"port": port})
    with pytest.raises(TargetNotAllowed):
        provider.list_zones(VIEW)
    assert factory.connections == []


def test_default_ports_and_allowed_ports_override() -> None:
    provider, factory = make({"ssl": False}, operator=INSECURE)
    provider.list_zones(VIEW)
    assert (factory.connections[-1].port, factory.connections[-1].ssl) == (5985, False)
    provider, factory = make({"port": 5999}, target_policy=ws.policy(allowed_ports=[5999]))
    provider.list_zones(VIEW)
    assert factory.connections[-1].port == 5999


def test_connection_is_pinned_to_the_checked_address() -> None:
    resolutions: list[tuple[str, int]] = []

    def resolver(host: str, port: int) -> list[str]:
        resolutions.append((host, port))
        return ["192.0.2.53"] if len(resolutions) == 1 else ["127.0.0.1"]  # a second lookup would be rebinding

    provider, factory = make(target_policy=TargetPolicy([ws.HOST], resolver=resolver))
    provider.list_zones(VIEW)
    conn = factory.connections[0]
    assert (conn.address, conn.host, conn.port) == ("192.0.2.53", ws.HOST, 5986)
    assert resolutions == [(ws.HOST, 5986)]  # resolved once; the host name is kept for TLS and Kerberos only


def test_next_address_is_tried_after_a_transient_failure(caplog: pytest.LogCaptureFixture) -> None:
    factory = ws.Factory(fail=[TransientError("down")])
    provider = WindowsDnsProvider(
        {"host": ws.HOST},
        runner_factory=factory,
        target_policy=ws.policy(["192.0.2.53", "192.0.2.54"]),
    )
    provider.list_zones(VIEW)
    assert [c.address for c in factory.connections] == ["192.0.2.53", "192.0.2.54"]
    # all addresses down: the transient error is reported
    factory = ws.Factory(fail=[TransientError("a"), TransientError("b")])
    provider = WindowsDnsProvider(
        {"host": ws.HOST},
        runner_factory=factory,
        target_policy=ws.policy(["192.0.2.53", "192.0.2.54"]),
    )
    with pytest.raises(TransientError):
        provider.list_zones(VIEW)


@pytest.mark.parametrize(
    ("failure", "expected"),
    [(AuthError("no"), AuthError), (ConfigError("x"), ConfigError), (RuntimeError("boom"), ZoneError)],
)
def test_factory_failures_are_typed(failure: BaseException, expected: type[Exception]) -> None:
    provider = WindowsDnsProvider(
        {"host": ws.HOST}, runner_factory=ws.Factory(fail=[failure]), target_policy=ws.policy()
    )
    with pytest.raises(expected):
        provider.list_zones(VIEW)


# -- TLS and authentication settings -------------------------------------------------------------------------
def test_tls_verification_is_on_by_default() -> None:
    provider, factory = make()
    provider.list_zones(VIEW)
    conn = factory.connections[0]
    assert conn.verify is True
    assert (conn.auth, conn.configuration_name, conn.service, conn.ssl) == ("negotiate", "DnsInventory", "WSMAN", True)
    assert conn.username is None
    assert conn.password is None


def test_ca_bundle_and_insecure_option(caplog: pytest.LogCaptureFixture) -> None:
    provider, factory = make(
        {"ca_bundle": "/etc/ssl/dnsinv/ca.pem", "configuration_name": "Custom.Ep"},
        operator={"ca_dirs": ["/etc/ssl/dnsinv"]},
    )
    provider.list_zones(VIEW)
    assert factory.connections[0].verify == "/etc/ssl/dnsinv/ca.pem"
    assert factory.connections[0].configuration_name == "Custom.Ep"
    provider, factory = make({"insecure_skip_verify": True}, operator=INSECURE)
    with caplog.at_level(logging.WARNING):
        provider.list_zones(VIEW)
    assert factory.connections[0].verify is False
    assert "verification is disabled" in caplog.text
    assert provider.validate_config() == []
    both, _ = make({"insecure_skip_verify": True, "ca_bundle": "/x/ca.pem"}, operator={**INSECURE, "ca_dirs": ["/x"]})
    assert any("cannot be combined" in p for p in both.validate_config())


def test_credentials_travel_as_secret_objects() -> None:
    provider, factory = make({"auth": "ntlm"}, secrets={"username": ws.USERNAME, "password": ws.PASSWORD})
    provider.list_zones(VIEW)
    conn = factory.connections[0]
    assert conn.username == ws.USERNAME
    assert conn.password is not None
    assert conn.password.reveal() == ws.PASSWORD
    assert ws.PASSWORD not in repr(conn)
    assert ws.PASSWORD not in repr(provider)


@pytest.mark.parametrize(
    ("config", "secrets", "fragment"),
    [
        ({"host": ""}, None, "host must be"),
        ({"host": "bad host"}, None, "host must be"),
        ({"host": 5}, None, "host must be"),
        ({"port": 0}, None, "port must be"),
        ({"port": True}, None, "port must be"),
        ({"port": 70000}, None, "port must be"),
        ({"auth": "basic"}, None, "auth must be one of"),
        ({"auth": "ntlm"}, None, "ntlm authentication needs"),
        ({}, {"username": "svc-user"}, "together"),
        ({"ssl": "yes"}, None, "ssl must be true or false"),
        ({"configuration_name": "a b"}, None, "configuration_name"),
        ({"configuration_name": 7}, None, "configuration_name"),
        ({"service": "a/b"}, None, "service must be"),
        ({"ca_bundle": "relative.pem"}, None, "ca_bundle must be an absolute path"),
        ({"view": 3}, None, "view must be a string"),
        ({"zones": "example.test"}, None, "zones must be a list"),
        ({"exclude_zones": ["bad name"]}, None, "exclude_zones must be a list"),
    ],
)
def test_validate_config_problems(config: dict[str, Any], secrets: dict[str, str] | None, fragment: str) -> None:
    provider, _ = make(config, secrets=secrets)
    problems = provider.validate_config()
    assert any(fragment in p for p in problems), problems


def test_validate_config_accepts_ip_hosts_and_reports_missing_pypsrp(monkeypatch: pytest.MonkeyPatch) -> None:
    assert make({"host": "192.0.2.53"})[0].validate_config() == []
    assert make({"host": "2001:db8::53"})[0].validate_config() == []
    default = WindowsDnsProvider({"host": ws.HOST})
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
    assert any("pypsrp" in p for p in default.validate_config())
    with pytest.raises(ConfigError, match="pypsrp"):
        default.list_zones(VIEW)


def test_missing_host_stops_every_operation() -> None:
    provider = WindowsDnsProvider({}, runner_factory=ws.Factory(), target_policy=ws.policy())
    for call in (
        lambda: provider.list_zones(VIEW),
        lambda: provider.zone_serial(VIEW, ZONE),
        lambda: list(provider.fetch_zone(VIEW, ZONE)),
    ):
        with pytest.raises(ConfigError):
            call()


# -- connection test ---------------------------------------------------------------------------------------
def test_connection_test_reports_one_generic_failure(caplog: pytest.LogCaptureFixture) -> None:
    ok, _ = make()
    result = ok.test_connection()
    assert result.ok
    runner = ws.FakeRunner()
    runner.error = AuthError(f"login failed for {ws.USERNAME} with {ws.PASSWORD}", secrets=[])
    bad, _ = make(runner=runner, secrets={"username": ws.USERNAME, "password": ws.PASSWORD}, config={"auth": "ntlm"})
    with caplog.at_level(logging.DEBUG):
        failed = bad.test_connection()
    assert not failed.ok
    assert failed.message == "The connection test failed."
    assert not failed.details
    assert ws.PASSWORD not in caplog.text
    assert "AuthError" in caplog.text
    runner.closed = 0
    runner.error = None
    ok.test_connection()


@pytest.mark.parametrize("error", [TransientError("t"), ProviderPermissionError("p"), ConfigError("c"), ZoneError("z")])
def test_connection_test_never_distinguishes_failures(error: Exception) -> None:
    runner = ws.FakeRunner()
    runner.error = error
    provider, _ = make(runner=runner)
    result = provider.test_connection()
    assert (result.ok, result.message) == (False, "The connection test failed.")


# -- errors and secrets --------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "error", [TransientError("t"), AuthError("a"), ProviderPermissionError("p"), ConfigError("c"), ZoneError("z")]
)
def test_runner_errors_propagate_with_their_type(error: Exception) -> None:
    runner = ws.FakeRunner()
    runner.error = error
    provider, _ = make(runner=runner)
    for call in (lambda: provider.list_zones(VIEW), lambda: list(provider.fetch_zone(VIEW, ZONE))):
        with pytest.raises(type(error)):
            call()
    assert runner.closed == 2  # the session is closed after every operation


def test_unexpected_runner_exceptions_become_zone_errors_without_text() -> None:
    runner = ws.FakeRunner()
    runner.error = RuntimeError(f"secret detail {ws.PASSWORD}")
    provider, _ = make(runner=runner, secrets={"password": ws.PASSWORD, "username": ws.USERNAME})
    with pytest.raises(ZoneError) as info:
        provider.list_zones(VIEW)
    assert ws.PASSWORD not in str(info.value)
    assert "RuntimeError" in str(info.value)


def test_error_messages_are_scrubbed_of_secrets() -> None:
    runner = ws.FakeRunner()
    runner.error = ZoneError(f"the server said {ws.PASSWORD} for {ws.USERNAME}")
    provider, _ = make(runner=runner, secrets={"password": ws.PASSWORD, "username": ws.USERNAME})
    with pytest.raises(ZoneError) as info:
        provider.list_zones(VIEW)
    assert ws.PASSWORD not in str(info.value)
    assert ws.USERNAME not in str(info.value)


def test_fetch_stops_midway_with_the_runner_error() -> None:
    runner = ws.FakeRunner()
    runner.error_after = (3, TransientError("connection lost"))
    provider, _ = make(runner=runner)
    seen: list[Any] = []
    with pytest.raises(TransientError):
        for item in provider.fetch_zone(VIEW, ZONE):
            seen.append(item)
    assert len(seen) == 3
    assert not any(isinstance(i, ZoneComplete) for i in seen)  # no completeness marker: the zone is incomplete


# -- limits and hostile data --------------------------------------------------------------------------------
def test_record_limit_applies_while_converting() -> None:
    provider, _ = make(limits=Limits(max_records_per_zone=5))
    with pytest.raises(LimitExceeded):
        list(provider.fetch_zone(VIEW, ZONE))
    runner = ws.FakeRunner()
    runner.enforce_limit = False  # a runner that does not stop by itself is still bounded by the provider
    provider, _ = make(runner=runner, limits=Limits(max_records_per_zone=5))
    with pytest.raises(LimitExceeded, match="record limit"):
        list(provider.fetch_zone(VIEW, ZONE))


def test_byte_limit_applies_while_converting() -> None:
    provider, _ = make(limits=Limits(max_bytes_per_zone=100))
    with pytest.raises(LimitExceeded, match="size limit"):
        list(provider.fetch_zone(VIEW, ZONE))


def test_time_limit_applies_while_converting(monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = iter(range(0, 10_000, 100))
    monkeypatch.setattr(wd, "time", SimpleNamespace(monotonic=lambda: float(next(ticks))))
    provider, _ = make(limits=Limits(max_seconds_per_zone=50))
    with pytest.raises(LimitExceeded, match="time limit"):
        list(provider.fetch_zone(VIEW, ZONE))


def test_guarded_fetch_accepts_the_stream() -> None:
    provider, _ = make()
    items = list(guarded_fetch(provider, VIEW, ZONE))
    assert isinstance(items[-1], ZoneComplete)
    assert items[-1].count == len(items) - 1


def hostile_record(**changes: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "HostName": "www",
        "RecordType": "A",
        "TimeToLive": {"@ts": "PT1H"},
        "Timestamp": None,
        "RecordData": {"@types": [], "IPv4Address": {"@tostring": "192.0.2.10"}},
    }
    record.update(changes)
    return record


def serve(records: list[Any]) -> WindowsDnsProvider:
    runner = ws.FakeRunner()
    runner.dataset["zones"][0]["records"][ws.DEFAULT_KEY] = records
    provider, _ = make(runner=runner)
    return provider


@pytest.mark.parametrize(
    "record",
    [
        hostile_record(HostName="evil.example.org."),  # outside the zone
        hostile_record(HostName="a\x07b"),  # control character
        hostile_record(HostName="a b"),  # whitespace
        hostile_record(HostName="a\x00b"),
        hostile_record(RecordType="NOPE"),  # not a type we know: skipped, see the next test
        hostile_record(TimeToLive={"@ts": "garbage"}),
        hostile_record(TimeToLive={"@ts": "PT-5S"}),
        hostile_record(TimeToLive={"@ts": "P"}),
        hostile_record(TimeToLive={"@ts": "PT"}),
        hostile_record(TimeToLive={"@ts": "P99999999D"}),
        hostile_record(TimeToLive=None),
        hostile_record(TimeToLive=True),
        hostile_record(Timestamp={"@dt": "yesterday"}),
        hostile_record(Timestamp={"@dt": "2026-13-45T10:00:00Z"}),
        hostile_record(RecordData=None),
        hostile_record(RecordData={"IPv4Address": {"@tostring": "not an ip"}}),
        hostile_record(RecordData={"IPv4Address": {"@tostring": "2001:db8::1"}}),  # wrong family
        hostile_record(RecordData={"IPv4Address": {"@list": ["192.0.2.1"]}}),  # wrong shape
        hostile_record(RecordData={"IPv4Address": {"x": 1}}),
        hostile_record(RecordData={}),
        hostile_record(RecordType="MX", RecordData={"Preference": 99999, "MailExchange": "m.example.test."}),
        hostile_record(RecordType="MX", RecordData={"Preference": -1, "MailExchange": "m.example.test."}),
        hostile_record(RecordType="MX", RecordData={"Preference": True, "MailExchange": "m.example.test."}),
        hostile_record(RecordType="MX", RecordData={"Preference": "ten", "MailExchange": "m.example.test."}),
        hostile_record(RecordType="MX", RecordData={"Preference": 1.5, "MailExchange": "m.example.test."}),
        hostile_record(RecordType="CNAME", RecordData={"HostNameAlias": "a\x1bb.example.test."}),
        hostile_record(RecordType="CNAME", RecordData={"HostNameAlias": "x" * 2000}),
        hostile_record(RecordType="SRV", RecordData={"Priority": 1, "Weight": 1, "Port": 70000, "DomainName": "a."}),
        hostile_record(RecordType="WINS", RecordData={"WinsServers": {"@list": []}}),
        hostile_record(RecordType="WINS", RecordData={"WinsServers": {"@list": ["2001:db8::1"]}}),
        hostile_record(RecordType="WINS", RecordData={"WinsServers": {"x": 1}}),
        hostile_record(RecordType="SOA", RecordData={"SerialNumber": 2**33}),
        "not an object",
        None,
    ],
    ids=lambda r: str(r)[:60],
)
def test_hostile_records_fail_the_zone(record: Any) -> None:
    if isinstance(record, dict) and record.get("RecordType") == "NOPE":
        records, complete = records_of(serve([record]), ZONE)
        assert (records, complete.meta["skipped_types"]) == ([], {"NOPE": 1})
        return
    with pytest.raises(ZoneError) as info:
        list(serve([record]).fetch_zone(VIEW, ZONE))
    assert "\x07" not in str(info.value)
    assert "\x00" not in str(info.value)


def test_hostile_values_do_not_leak_into_messages() -> None:
    record = hostile_record(RecordData={"IPv4Address": {"@tostring": "x\x1b[31mred\x00"}})
    with pytest.raises(ZoneError) as info:
        list(serve([record]).fetch_zone(VIEW, ZONE))
    assert "\x1b" not in str(info.value)


def test_hostile_zone_objects() -> None:
    for zone in (
        {"ZoneName": None, "ZoneType": "Primary"},
        {"ZoneName": "a\x07b.test", "ZoneType": "Primary"},
        {"ZoneName": "ok.test", "ZoneType": ["Primary"]},
        "not an object",
    ):
        runner = ws.FakeRunner()
        runner.dataset["zones"] = [{"zone": zone, "scopes": [], "records": {}}]
        provider, _ = make(runner=runner)
        try:
            refs = provider.list_zones(VIEW)
        except ZoneError:
            continue
        assert refs == []  # skipped, never trusted


def test_scope_enumeration_failure_is_not_hidden() -> None:
    runner = ws.FakeRunner()
    runner.override[("Get-DnsServerZoneScope", "example.test")] = ["not an object"]
    provider, _ = make(runner=runner)
    with pytest.raises(ZoneError):
        provider.list_zones(VIEW)


def test_header_validation_rejects_oversized_meta() -> None:
    runner = ws.FakeRunner()
    runner.dataset["zones"][0]["zone"]["ReplicationScope"] = "x" * 100_000
    provider, _ = make(runner=runner)
    provider.list_zones(VIEW)  # long strings inside meta are allowed (the schema bounds meta depth only)
    runner.dataset["zones"][0]["zone"]["ZoneName"] = "a" * 300 + ".test"
    assert "a" * 300 not in "".join(r.name for r in provider.list_zones(VIEW))


# -- value readers -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("text", "seconds"),
    [("PT3600S", 3600), ("PT1H", 3600), ("P1D", 86400), ("P1DT2H3M4.5S", 93784), ("PT0S", 0), (45, 45), (7.0, 7)],
)
def test_durations(text: Any, seconds: int) -> None:
    assert wd.as_seconds(text, "x") == seconds


@pytest.mark.parametrize("bad", ["", "1H", "-PT1S", "P", "PT", "P1DT", "PT1X", 2**40, -1, None])
def test_bad_durations(bad: Any) -> None:
    with pytest.raises(ZoneError):
        wd.as_seconds(bad, "x")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-12-01T10:00:00.0000000Z", "2026-12-01T10:00:00.0000000Z"),
        ("2026-12-01T10:00:00Z", "2026-12-01T10:00:00.0000000Z"),
        ("2026-12-01T10:00:00", "2026-12-01T10:00:00.0000000Z"),
        ("2026-12-01T12:30:00.5+02:00", "2026-12-01T10:30:00.5000000Z"),
        ("2026-12-01T01:00:00-03:30", "2026-12-01T04:30:00.0000000Z"),
        (None, None),
    ],
)
def test_timestamps(text: Any, expected: str | None) -> None:
    assert wd.as_timestamp(text, "x") == expected


def test_object_readers() -> None:
    assert wd.object_types({"__types__": ["a"]}) == ["a"]
    assert wd.object_types(SimpleNamespace(types=["b"])) == ["b"]
    assert wd.object_types(SimpleNamespace(types="oops")) == []
    assert wd.class_name(["x", "Microsoft.Management.Infrastructure.CimInstance#root/x/DnsServerResourceRecordA"]) == (
        "DnsServerResourceRecordA"
    )
    assert wd.class_name(["System.Object"]) is None
    assert wd.as_text(None, "x") == ""
    assert wd.as_text(True, "x") == "True"
    assert wd.as_text(5, "x") == "5"
    assert wd.as_text({"IPAddressToString": "192.0.2.1"}, "x") == "192.0.2.1"
    assert wd.as_list(None, "x") == []
    assert wd.as_list("a", "x") == ["a"]
    assert wd.as_list(("a", "b"), "x") == ["a", "b"]
    assert wd.as_list(SimpleNamespace(property_sets=[["a"]]), "x") == ["a"]
    assert wd.as_list(SimpleNamespace(to_string="a"), "x")
    with pytest.raises(ZoneError):
        wd.as_list(SimpleNamespace(property_sets=[]), "x")
    with pytest.raises(ZoneError):
        wd.as_text(object(), "x")
    with pytest.raises(ZoneError):
        wd.object_properties(5)
    assert wd.object_properties(SimpleNamespace(adapted_properties={"A": 1}, extended_properties={"B": 2})) == {
        "a": 1,
        "b": 2,
    }
    assert wd.as_uint("12", "x", 100) == 12
    assert wd.as_uint(5.0, "x", 100) == 5
    assert wd.zone_kind("Stub") == "stub"
    assert wd.zone_kind("Cache") == "other"
    assert wd.absolute_name("@", "Example.Test") == "example.test."
    assert wd.absolute_name("WWW.", "example.test") == "www."
    assert wd.host_text("", "x") == "."
    assert wd.wins_meta({"replicate": "x"}) == {}


# -- operator policy: TLS opt-out and CA bundle location (Gate 7 M1, L4) ----------------------------------------
@pytest.mark.parametrize("config", [{"ssl": False}, {"insecure_skip_verify": True}])
def test_tls_opt_out_is_refused_by_default(config: dict[str, Any]) -> None:
    provider, factory = make(config)
    assert any("allow_insecure_winrm" in p for p in provider.validate_config())
    with pytest.raises(ConfigError, match="allow_insecure_winrm"):
        provider.list_zones(VIEW)
    assert factory.connections == []


@pytest.mark.parametrize("value", [False, None, "true", 1])
def test_only_a_true_operator_setting_allows_insecure_winrm(value: object) -> None:
    provider, _ = make({"insecure_skip_verify": True}, operator={"allow_insecure_winrm": value})
    assert any("allow_insecure_winrm" in p for p in provider.validate_config())


def test_tls_opt_out_is_allowed_when_the_operator_enables_it() -> None:
    for config in ({"ssl": False}, {"insecure_skip_verify": True}):
        provider, _ = make(config, operator=INSECURE)
        assert provider.validate_config() == []


def test_check_source_config_applies_the_operator_policy() -> None:
    cfg = {"host": ws.HOST, "insecure_skip_verify": True}
    assert any(
        "allow_insecure_winrm" in p
        for p in WindowsDnsProvider.check_source_config(cfg, secret_supplied=False, operator={})
    )
    problems = WindowsDnsProvider.check_source_config(cfg, secret_supplied=False, operator=INSECURE)
    assert not any("allow_insecure_winrm" in p for p in problems)


def test_ca_bundle_must_be_inside_ca_dirs(tmp_path: Any) -> None:
    ca_dir = tmp_path / "ca"
    ca_dir.mkdir()
    bundle = ca_dir / "ca.pem"
    bundle.write_text("x")
    outside = tmp_path / "other.pem"
    outside.write_text("x")
    link = ca_dir / "link.pem"
    link.symlink_to(outside)
    operator = {"ca_dirs": [str(ca_dir)]}
    assert make({"ca_bundle": str(bundle)}, operator=operator)[0].validate_config() == []
    for denied in (str(outside), str(link), str(ca_dir / ".." / "other.pem"), str(ca_dir)):
        problems = make({"ca_bundle": denied}, operator=operator)[0].validate_config()
        assert any("ca_dirs" in p for p in problems), denied
    # No ca_dirs: every bundle path is denied.
    assert any("ca_dirs" in p for p in make({"ca_bundle": str(bundle)})[0].validate_config())
