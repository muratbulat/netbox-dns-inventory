"""axfr provider with a fake transport (no network), plus error mapping and allow-list enforcement."""

from __future__ import annotations

import base64
import secrets as stdlib_secrets
import socket
from typing import Any

import dns.exception
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rrset
import dns.tsig
import dns.xfr
import dns.zone
import pytest

from netbox_dns_inventory.providers import (
    AuthError,
    AxfrProvider,
    Limits,
    ProviderPermissionError,
    TargetNotAllowed,
    TargetPolicy,
    TransientError,
    ViewRef,
    ZoneError,
    ZoneRef,
    fetch_snapshot,
    guarded_fetch,
)
from netbox_dns_inventory.providers.axfr import DnspythonTransport, map_exception

from .contract import Case, ProviderContract

ZONE_TEXT = """\
$TTL 3600
@ IN SOA ns1.example.test. hostmaster.example.test. 2026120601 3600 900 604800 300
@ IN NS ns1.example.test.
ns1 IN A 192.0.2.53
www IN A 192.0.2.10
www IN AAAA 2001:db8::10
"""
SECRET = base64.b64encode(stdlib_secrets.token_bytes(32)).decode()
POLICY = TargetPolicy(["192.0.2.0/24"], allowed_ports=[53, 5353])


class FakeTransport:
    """Builds zones from text and records every call. Offers only read operations."""

    def __init__(self, error: BaseException | None = None, serial: int = 2026120601) -> None:
        self.error = error
        self.serial = serial
        self.transfers: list[tuple[str, int, str, dns.message.Message]] = []
        self.queries: list[tuple[str, int, dns.message.Message]] = []
        self.rcode = dns.rcode.Rcode.NOERROR

    def transfer(  # noqa: PLR0917
        self,
        address: str,
        port: int,
        zone: str,
        query: dns.message.Message,
        timeout: float,
        lifetime: float,
        **limits: int,
    ) -> dns.zone.Zone:
        self.transfers.append((address, port, zone, query))
        if self.error is not None:
            raise self.error
        if zone != "example.test.":
            raise dns.xfr.TransferError(dns.rcode.Rcode.REFUSED)
        return dns.zone.from_text(ZONE_TEXT, origin=zone, relativize=False)

    def query_tcp(self, address: str, port: int, message: dns.message.Message, timeout: float) -> dns.message.Message:
        self.queries.append((address, port, message))
        if self.error is not None:
            raise self.error
        response = dns.message.make_response(message)
        response.set_rcode(self.rcode)
        if self.rcode == dns.rcode.Rcode.NOERROR:
            soa = f"ns1.example.test. hostmaster.example.test. {self.serial} 1 1 1 1"
            response.answer.append(dns.rrset.from_text("example.test.", 3600, "IN", "SOA", soa))
        return response


def make(transport: FakeTransport | None = None, **config: Any) -> AxfrProvider:
    cfg: dict[str, Any] = {
        "servers": [{"host": "192.0.2.53", "port": 5353}],
        "zones": ["example.test."],
        "tsig_key_name": "key.example.test.",
    }
    cfg.update(config)
    return AxfrProvider(cfg, {"tsig_secret": SECRET}, target_policy=POLICY, transport=transport or FakeTransport())


VIEW = ViewRef("default")
ZONE = ZoneRef("example.test.")


class TestAxfrContract(ProviderContract):
    @pytest.fixture
    def case(self) -> Case:
        return Case(make(), VIEW, ZONE, expected_count=5, secrets=[SECRET], broken=make(servers=[]))


class TestFetch:
    def test_records_server_and_serial(self) -> None:
        snap = fetch_snapshot(make(), VIEW, ZONE)
        assert snap.complete.serial == 2026120601
        assert {(r.owner, r.rrtype, r.rdata_text) for r in snap.records} >= {("www.example.test.", "A", "192.0.2.10")}
        assert all(r.server == "192.0.2.53:5353" for r in snap.records)

    def test_connects_to_pinned_address_with_tsig(self) -> None:
        transport = FakeTransport()
        provider = AxfrProvider(
            {
                "servers": [{"host": "ns1.example.test", "port": 5353}],
                "zones": ["example.test."],
                "tsig_key_name": "key.example.test.",
            },
            {"tsig_secret": SECRET},
            target_policy=TargetPolicy(
                ["ns1.example.test", "192.0.2.0/24"], allowed_ports=[5353], resolver=lambda h, p: ["192.0.2.53"]
            ),
            transport=transport,
        )
        fetch_snapshot(provider, VIEW, ZONE)
        address, port, zone, query = transport.transfers[0]
        assert (address, port, zone) == ("192.0.2.53", 5353, "example.test.")
        assert query.keyname == dns.name.from_text("key.example.test.")
        assert query.keyalgorithm == dns.tsig.HMAC_SHA256
        assert query.had_tsig

    def test_without_tsig(self) -> None:
        transport = FakeTransport()
        provider = AxfrProvider(
            {"servers": [{"host": "192.0.2.53"}], "zones": ["example.test."]}, target_policy=POLICY, transport=transport
        )
        fetch_snapshot(provider, VIEW, ZONE)
        assert not transport.transfers[0][3].had_tsig
        assert transport.transfers[0][1] == 53

    def test_list_zones_does_not_touch_the_network(self) -> None:
        transport = FakeTransport()
        assert [z.name for z in make(transport).list_zones(VIEW)] == ["example.test."]
        assert transport.transfers == transport.queries == []

    def test_view_name_from_config(self) -> None:
        assert make(view="internal").list_views()[0].name == "internal"

    def test_failover_to_second_server_on_transient_error(self) -> None:
        calls: list[str] = []

        class Flaky(FakeTransport):
            def transfer(  # noqa: PLR0917
                self,
                address: str,
                port: int,
                zone: str,
                query: dns.message.Message,
                timeout: float,
                lifetime: float,
                **limits: int,
            ) -> dns.zone.Zone:
                calls.append(address)
                if address == "192.0.2.1":
                    raise TimeoutError
                return super().transfer(address, port, zone, query, timeout, lifetime, **limits)

        provider = make(Flaky(), servers=[{"host": "192.0.2.1"}, {"host": "192.0.2.2"}])
        assert fetch_snapshot(provider, VIEW, ZONE).complete.count == 5
        assert calls == ["192.0.2.1", "192.0.2.2"]

    def test_all_servers_fail_prefers_non_transient_error(self) -> None:
        class Mixed(FakeTransport):
            def transfer(  # noqa: PLR0917
                self,
                address: str,
                port: int,
                zone: str,
                query: dns.message.Message,
                timeout: float,
                lifetime: float,
                **limits: int,
            ) -> dns.zone.Zone:
                if address == "192.0.2.1":
                    raise TimeoutError
                raise dns.xfr.TransferError(dns.rcode.Rcode.REFUSED)

        provider = make(Mixed(), servers=[{"host": "192.0.2.1"}, {"host": "192.0.2.2"}])
        with pytest.raises(ProviderPermissionError):
            list(provider.fetch_zone(VIEW, ZONE))

    def test_all_transient(self) -> None:
        with pytest.raises(TransientError):
            list(make(FakeTransport(TimeoutError())).fetch_zone(VIEW, ZONE))

    def test_unknown_zone_refused(self) -> None:
        with pytest.raises(ProviderPermissionError):
            list(make().fetch_zone(VIEW, ZoneRef("other.example.test.")))


class TestSerial:
    def test_serial_via_tsig_signed_tcp_query(self) -> None:
        transport = FakeTransport(serial=77)
        assert make(transport).zone_serial(VIEW, ZONE) == 77
        address, port, message = transport.queries[0]
        assert (address, port) == ("192.0.2.53", 5353)
        assert message.had_tsig

    def test_refused(self) -> None:
        transport = FakeTransport()
        transport.rcode = dns.rcode.Rcode.REFUSED
        with pytest.raises(ProviderPermissionError):
            make(transport).zone_serial(VIEW, ZONE)

    def test_servfail_and_missing_soa(self) -> None:
        transport = FakeTransport()
        transport.rcode = dns.rcode.Rcode.SERVFAIL
        with pytest.raises(ZoneError, match="SERVFAIL"):
            make(transport).zone_serial(VIEW, ZONE)

        class NoSoa(FakeTransport):
            def query_tcp(
                self, address: str, port: int, message: dns.message.Message, timeout: float
            ) -> dns.message.Message:
                return dns.message.make_response(message)

        with pytest.raises(ZoneError, match="SOA"):
            make(NoSoa()).zone_serial(VIEW, ZONE)

    def test_connection_probe(self) -> None:
        assert make().test_connection().ok
        failed = make(FakeTransport(TimeoutError())).test_connection()
        assert not failed.ok
        assert dict(failed.details) == {}
        assert failed.message == "The connection test failed."


class TestErrorMapping:
    @pytest.mark.parametrize(
        ("exc", "expected"),
        [
            (dns.xfr.TransferError(dns.rcode.Rcode.REFUSED), ProviderPermissionError),
            (dns.xfr.TransferError(dns.rcode.Rcode.NOTAUTH), ProviderPermissionError),
            (dns.xfr.TransferError(dns.rcode.Rcode.SERVFAIL), ZoneError),
            (dns.tsig.BadSignature(), AuthError),
            (dns.tsig.PeerBadKey(), AuthError),
            (dns.tsig.BadKey(), AuthError),
            (dns.exception.Timeout(), TransientError),
            (TimeoutError(), TransientError),
            (ConnectionRefusedError(), TransientError),
            (EOFError(), TransientError),
            (dns.query.BadResponse(), ZoneError),
            (ValueError("boom"), ZoneError),
            (TargetNotAllowed("x"), TargetNotAllowed),
        ],
    )
    def test_mapping(self, exc: BaseException, expected: type[Exception]) -> None:
        assert type(map_exception(exc)) is expected

    def test_mapped_messages_are_generic(self) -> None:
        text = str(map_exception(ConnectionResetError(f"peer said {SECRET}")))
        assert SECRET not in text

    def test_secret_never_in_failure_text(self) -> None:
        provider = make(FakeTransport(dns.tsig.BadSignature(SECRET)))
        with pytest.raises(AuthError) as info:
            list(provider.fetch_zone(VIEW, ZONE))
        assert SECRET not in str(info.value)


class TestConfig:
    @pytest.mark.parametrize(
        ("config", "fragment"),
        [
            ({"servers": []}, "servers must be"),
            ({"servers": ["x"]}, "servers[0].host"),
            ({"servers": [{"host": "192.0.2.1", "port": 0}]}, "port"),
            ({"servers": [{"host": "192.0.2.1", "port": True}]}, "port"),
            ({"zones": []}, "zones must be"),
            ({"zones": ["a" * 70 + ".example.test."]}, "not a valid DNS name"),
            ({"tsig_key_name": None}, "tsig_key_name is required"),
            ({"tsig_key_name": "bad..name"}, "tsig_key_name is not a valid"),
            ({"tsig_algorithm": "hmac-md5-nope"}, "not supported"),
            ({"tsig_algorithm": ""}, "tsig_algorithm must be"),
            ({"tsig_algorithm": "a..b"}, "valid algorithm"),
        ],
    )
    def test_invalid(self, config: dict[str, Any], fragment: str) -> None:
        problems = make(**config).validate_config()
        assert any(fragment in p for p in problems), problems

    def test_secret_requirements(self) -> None:
        no_secret = AxfrProvider(
            {"servers": [{"host": "192.0.2.1"}], "zones": ["example.test."], "tsig_key_name": "k.example.test."}
        )
        assert any("tsig_secret is required" in p for p in no_secret.validate_config())
        bad = AxfrProvider(
            {"servers": [{"host": "192.0.2.1"}], "zones": ["example.test."], "tsig_key_name": "k.example.test."},
            {"tsig_secret": "not base64!!"},
        )
        problems = bad.validate_config()
        assert any("base64" in p for p in problems)
        assert not any("not base64!!" in p for p in problems)

    def test_invalid_config_blocks_network_use(self) -> None:
        transport = FakeTransport()
        with pytest.raises(Exception, match="servers"):
            list(make(transport, servers=[]).fetch_zone(VIEW, ZONE))
        assert transport.transfers == []

    def test_supported_algorithms(self) -> None:
        assert make(tsig_algorithm="hmac-sha512").validate_config() == []


class TestAllowList:
    def test_denied_target_raises_before_any_io(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def boom(*args: object, **kwargs: object) -> None:
            raise AssertionError("network I/O before the allow-list check")

        monkeypatch.setattr(socket, "socket", boom)
        monkeypatch.setattr(socket, "create_connection", boom)
        for policy in (TargetPolicy([]), TargetPolicy(["198.51.100.0/24"])):
            provider = AxfrProvider(
                {"servers": [{"host": "192.0.2.53"}], "zones": ["example.test."]}, target_policy=policy
            )  # default (real) transport
            assert isinstance(provider._transport, DnspythonTransport)
            with pytest.raises(TargetNotAllowed):
                list(provider.fetch_zone(VIEW, ZONE))
            with pytest.raises(TargetNotAllowed):
                provider.zone_serial(VIEW, ZONE)
            assert not provider.test_connection().ok

    def test_default_policy_is_deny(self) -> None:
        provider = AxfrProvider(
            {"servers": [{"host": "192.0.2.53"}], "zones": ["example.test."]}, transport=FakeTransport()
        )
        with pytest.raises(TargetNotAllowed):
            list(provider.fetch_zone(VIEW, ZONE))

    def test_disallowed_second_server_stops_the_run(self) -> None:
        transport = FakeTransport(TimeoutError())
        provider = make(transport, servers=[{"host": "192.0.2.1"}, {"host": "203.0.113.1"}])
        with pytest.raises(TargetNotAllowed):
            list(provider.fetch_zone(VIEW, ZONE))
        assert [t[0] for t in transport.transfers] == ["192.0.2.1"]

    def test_limits_reach_the_transport(self) -> None:
        seen: dict[str, float] = {}

        class Spy(FakeTransport):
            def transfer(  # noqa: PLR0917
                self,
                address: str,
                port: int,
                zone: str,
                query: dns.message.Message,
                timeout: float,
                lifetime: float,
                **limits: int,
            ) -> dns.zone.Zone:
                seen.update(timeout=timeout, lifetime=lifetime)
                return super().transfer(address, port, zone, query, timeout, lifetime, **limits)

        provider = AxfrProvider(
            {"servers": [{"host": "192.0.2.53"}], "zones": ["example.test."]},
            target_policy=POLICY,
            transport=Spy(),
            limits=Limits(timeout=3, max_seconds_per_zone=20),
        )
        list(guarded_fetch(provider, VIEW, ZONE))
        assert seen == {"timeout": 3, "lifetime": 20}
