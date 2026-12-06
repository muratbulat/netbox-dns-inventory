"""AXFR against the local BIND 9 and Knot DNS containers (tests/integration/dnsservers).

Skipped cleanly when the servers are not running. Set DNSINV_IT_ENV_FILE to point at the generated env file.
TSIG secrets are read from that file at run time; nothing secret is stored in the repository.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from typing import Any

import pytest

from netbox_dns_inventory.providers import (
    AuthError,
    AxfrProvider,
    LimitExceeded,
    Limits,
    ProviderPermissionError,
    RawRecord,
    TargetNotAllowed,
    TargetPolicy,
    ViewRef,
    ZoneError,
    ZoneRef,
    fetch_snapshot,
    guarded_fetch,
)
from tests.unit.providers.contract import Case, ProviderContract

VIEW = ViewRef("default")
POLICY = TargetPolicy(
    ["127.0.0.1"], allowed_ports=[15353, 15354]
)  # loopback is allowed explicitly, as the test servers listen there
WRONG_SECRET = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()

Factory = Callable[..., AxfrProvider]


@pytest.fixture
def make(lab_env: dict[str, str]) -> Factory:
    def factory(
        server: str, zone: str, key: str | None = None, secret: str | None = None, **extra: Any
    ) -> AxfrProvider:
        config: dict[str, Any] = {
            "servers": [
                {"host": lab_env[f"DNSINV_IT_{server}_HOST"], "port": int(lab_env[f"DNSINV_IT_{server}_PORT"])}
            ],
            "zones": [zone],
        }
        secrets: dict[str, str] = {}
        if key is not None:
            config["tsig_key_name"] = key
            config["tsig_algorithm"] = lab_env["DNSINV_IT_ALGORITHM"]
            secrets["tsig_secret"] = secret or ""
        config.update(extra)
        return AxfrProvider(config, secrets, target_policy=POLICY, limits=Limits(timeout=5, max_seconds_per_zone=30))

    return factory


@pytest.fixture
def internal(make: Factory, lab_env: dict[str, str]) -> Callable[[str], AxfrProvider]:
    return lambda zone: make(
        "BIND", zone, lab_env["DNSINV_IT_BIND_INTERNAL_KEY"], lab_env["DNSINV_IT_BIND_INTERNAL_SECRET"]
    )


@pytest.fixture
def external(make: Factory, lab_env: dict[str, str]) -> Callable[[str], AxfrProvider]:
    return lambda zone: make(
        "BIND", zone, lab_env["DNSINV_IT_BIND_EXTERNAL_KEY"], lab_env["DNSINV_IT_BIND_EXTERNAL_SECRET"]
    )


@pytest.fixture
def knot(make: Factory, lab_env: dict[str, str]) -> Callable[[str], AxfrProvider]:
    return lambda zone: make("KNOT", zone, lab_env["DNSINV_IT_KNOT_KEY"], lab_env["DNSINV_IT_KNOT_SECRET"])


def values(records: list[RawRecord], owner: str, rrtype: str) -> set[str]:
    return {r.rdata_text for r in records if r.owner == owner and r.rrtype == rrtype}


class TestViewsByTsigKey:
    """A5: one BIND server, two views, selected by the TSIG key that signs the transfer."""

    def test_internal_view(self, internal: Callable[[str], AxfrProvider]) -> None:
        provider = internal("example.test.")
        snap = fetch_snapshot(provider, VIEW, ZoneRef("example.test."))
        assert snap.complete.serial == 2026120601
        assert snap.complete.count == len(snap.records)
        assert values(snap.records, "shared.example.test.", "A") == {"192.0.2.40"}
        assert values(snap.records, "www.example.test.", "A") == {"192.0.2.10", "192.0.2.11"}
        assert values(snap.records, "www.example.test.", "AAAA") == {"2001:db8::10"}
        assert values(snap.records, "portal.example.test.", "CNAME") == {"app.example.test."}
        assert values(snap.records, "_ldap._tcp.example.test.", "SRV") == {"0 100 389 dc1.example.test."}

    def test_external_view_differs(self, external: Callable[[str], AxfrProvider]) -> None:
        snap = fetch_snapshot(external("example.test."), VIEW, ZoneRef("example.test."))
        assert values(snap.records, "shared.example.test.", "A") == {"203.0.113.40"}
        assert values(snap.records, "www.example.test.", "A") == {"203.0.113.10"}
        assert not [r for r in snap.records if r.owner == "app.example.test."]

    def test_same_zone_name_has_different_content(
        self, internal: Callable[[str], AxfrProvider], external: Callable[[str], AxfrProvider]
    ) -> None:
        a = fetch_snapshot(internal("example.test."), VIEW, ZoneRef("example.test.")).records
        b = fetch_snapshot(external("example.test."), VIEW, ZoneRef("example.test."))
        assert {(r.owner, r.rrtype, r.rdata_text) for r in a} != {(r.owner, r.rrtype, r.rdata_text) for r in b.records}

    def test_reverse_zones_only_in_internal_view(self, internal: Callable[[str], AxfrProvider]) -> None:
        for zone in ("2.0.192.in-addr.arpa.", "8.b.d.0.1.0.0.2.ip6.arpa."):
            snap = fetch_snapshot(internal(zone), VIEW, ZoneRef(zone))
            assert any(r.rrtype == "PTR" for r in snap.records)

    def test_txt_with_formula_is_data_only(self, internal: Callable[[str], AxfrProvider]) -> None:
        snap = fetch_snapshot(internal("example.test."), VIEW, ZoneRef("example.test."))
        (txt,) = values(snap.records, "note.example.test.", "TXT")
        assert txt.startswith('"=cmd|')


class TestKnot:
    def test_forward_and_reverse_zone(self, knot: Callable[[str], AxfrProvider]) -> None:
        snap = fetch_snapshot(knot("example.net."), VIEW, ZoneRef("example.net."))
        assert snap.complete.serial == 2026120601
        assert snap.records
        reverse = fetch_snapshot(knot("100.51.198.in-addr.arpa."), VIEW, ZoneRef("100.51.198.in-addr.arpa."))
        assert any(r.rrtype == "PTR" for r in reverse.records)


class TestRefusalAndAuth:
    def test_refused_without_key(self, make: Factory) -> None:
        with pytest.raises(ProviderPermissionError):
            list(make("BIND", "example.test.").fetch_zone(VIEW, ZoneRef("example.test.")))
        with pytest.raises(ProviderPermissionError):
            list(make("KNOT", "example.net.").fetch_zone(VIEW, ZoneRef("example.net.")))

    def test_wrong_secret_is_an_auth_error_and_not_leaked(self, make: Factory, lab_env: dict[str, str]) -> None:
        provider = make("BIND", "example.test.", lab_env["DNSINV_IT_BIND_INTERNAL_KEY"], WRONG_SECRET)
        with pytest.raises(AuthError) as info:
            list(provider.fetch_zone(VIEW, ZoneRef("example.test.")))
        assert WRONG_SECRET not in str(info.value)

    def test_unknown_key_name(self, make: Factory) -> None:
        provider = make("BIND", "example.test.", "no-such-key", WRONG_SECRET)
        with pytest.raises(AuthError):
            list(provider.fetch_zone(VIEW, ZoneRef("example.test.")))

    def test_unknown_zone(self, internal: Callable[[str], AxfrProvider]) -> None:
        with pytest.raises(ProviderPermissionError):
            list(internal("nozone.example.test.").fetch_zone(VIEW, ZoneRef("nozone.example.test.")))

    def test_target_not_in_allow_list_is_refused_before_connecting(self, lab_env: dict[str, str]) -> None:
        provider = AxfrProvider(
            {
                "servers": [{"host": "127.0.0.1", "port": int(lab_env["DNSINV_IT_BIND_PORT"])}],
                "zones": ["example.test."],
            },
            target_policy=TargetPolicy(["192.0.2.0/24"]),
        )
        with pytest.raises(TargetNotAllowed):
            list(provider.fetch_zone(VIEW, ZoneRef("example.test.")))

    def test_record_limit_applies_to_real_zone(self, internal: Callable[[str], AxfrProvider]) -> None:
        with pytest.raises(LimitExceeded):
            list(
                guarded_fetch(internal("example.test."), VIEW, ZoneRef("example.test."), Limits(max_records_per_zone=5))
            )


class TestSerial:
    def test_serial_internal_external_and_knot(
        self,
        internal: Callable[[str], AxfrProvider],
        external: Callable[[str], AxfrProvider],
        knot: Callable[[str], AxfrProvider],
    ) -> None:
        assert internal("example.test.").zone_serial(VIEW, ZoneRef("example.test.")) == 2026120601
        assert external("example.test.").zone_serial(VIEW, ZoneRef("example.test.")) == 2026120601
        assert knot("example.net.").zone_serial(VIEW, ZoneRef("example.net.")) == 2026120601

    def test_serial_with_wrong_key_fails_authentication(self, make: Factory, lab_env: dict[str, str]) -> None:
        provider = make("BIND", "example.test.", lab_env["DNSINV_IT_BIND_INTERNAL_KEY"], WRONG_SECRET)
        with pytest.raises(AuthError):
            provider.zone_serial(VIEW, ZoneRef("example.test."))

    def test_serial_of_unknown_zone(self, internal: Callable[[str], AxfrProvider]) -> None:
        with pytest.raises(ZoneError):
            internal("nozone.example.test.").zone_serial(VIEW, ZoneRef("nozone.example.test."))

    def test_connection_probe(
        self, internal: Callable[[str], AxfrProvider], make: Factory, lab_env: dict[str, str]
    ) -> None:
        assert internal("example.test.").test_connection().ok
        bad = make("BIND", "example.test.", lab_env["DNSINV_IT_BIND_INTERNAL_KEY"], WRONG_SECRET)
        result = bad.test_connection()
        assert not result.ok
        assert WRONG_SECRET not in repr(result)


class TestContractOnRealData(ProviderContract):
    @pytest.fixture
    def case(self, internal: Callable[[str], AxfrProvider], make: Factory, lab_env: dict[str, str]) -> Case:
        secret = lab_env["DNSINV_IT_BIND_INTERNAL_SECRET"]
        return Case(
            internal("example.test."),
            VIEW,
            ZoneRef("example.test."),
            secrets=[secret],
            broken=make("BIND", "example.test.", lab_env["DNSINV_IT_BIND_INTERNAL_KEY"], secret, servers=[]),
        )


class TestContractOnKnot(ProviderContract):
    @pytest.fixture
    def case(self, knot: Callable[[str], AxfrProvider], make: Factory, lab_env: dict[str, str]) -> Case:
        secret = lab_env["DNSINV_IT_KNOT_SECRET"]
        return Case(
            knot("example.net."),
            VIEW,
            ZoneRef("example.net."),
            expected_count=6,
            secrets=[secret],
            broken=make("KNOT", "example.net.", lab_env["DNSINV_IT_KNOT_KEY"], secret, servers=[]),
        )
