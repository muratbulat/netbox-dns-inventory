"""Allow-list hardening: default ports, resolve-only-if-allowed, extended special-address deny list."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from netbox_dns_inventory.providers import AxfrProvider, TargetNotAllowed, TargetPolicy


def fixed(*addresses: str) -> Callable[[str, int], list[str]]:
    return lambda host, port: list(addresses)


class TestPorts:
    def test_no_ports_means_deny(self) -> None:
        with pytest.raises(TargetNotAllowed):
            TargetPolicy(["192.0.2.0/24"]).resolve_and_check("192.0.2.1", 53)

    def test_provider_default_ports_apply(self) -> None:
        policy = TargetPolicy(["192.0.2.0/24"])
        assert policy.resolve_and_check("192.0.2.1", 53, default_ports=AxfrProvider.DEFAULT_PORTS) == ["192.0.2.1"]
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("192.0.2.1", 22, default_ports=AxfrProvider.DEFAULT_PORTS)

    def test_explicit_setting_overrides_defaults(self) -> None:
        policy = TargetPolicy(["192.0.2.0/24"], allowed_ports=[5353])
        policy.resolve_and_check("192.0.2.1", 5353, default_ports=[53])
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("192.0.2.1", 53, default_ports=[53])

    def test_axfr_default_ports(self) -> None:
        assert frozenset({53}) == AxfrProvider.DEFAULT_PORTS


class TestResolveOnlyWhenPermitted:
    def test_unlisted_host_is_not_resolved_even_with_cidr_entries(self) -> None:
        calls: list[str] = []

        def resolver(host: str, port: int) -> list[str]:
            calls.append(host)
            return ["192.0.2.9"]

        policy = TargetPolicy(["192.0.2.0/24"], resolver=resolver)
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("user-supplied.example.test", 53, default_ports=[53])
        assert calls == []

    def test_suffix_hosts_are_resolved_and_must_land_in_a_cidr(self) -> None:
        calls: list[str] = []

        def resolver(host: str, port: int) -> list[str]:
            calls.append(host)
            return ["192.0.2.9"]

        policy = TargetPolicy(["192.0.2.0/24"], allowed_suffixes=[".Internal.Example."], resolver=resolver)
        assert policy.resolve_and_check("ns1.internal.example", 53, default_ports=[53]) == ["192.0.2.9"]
        assert calls == ["ns1.internal.example"]
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("evilinternal.example", 53, default_ports=[53])
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("ns1.internal.example.net", 53, default_ports=[53])
        assert calls == ["ns1.internal.example"]

    def test_suffix_without_cidr_never_resolves(self) -> None:
        policy = TargetPolicy(
            ["other.example.test"], allowed_suffixes=["internal.example"], resolver=fixed("192.0.2.9")
        )
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("ns1.internal.example", 53, default_ports=[53])


class TestSpecialAddresses:
    @pytest.mark.parametrize(
        "address",
        [
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "240.0.0.1",
            "255.255.255.255",
            "168.63.129.16",
            "169.254.169.254",
            "fec0::1",
            "64:ff9b::c000:201",
            "64:ff9b:1::1",
            "2002:c000:201::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "fd00:ec2::254",
            "::ffff:100.64.0.1",
        ],
    )
    def test_denied_even_when_hostname_and_cidr_exist(self, address: str) -> None:
        policy = TargetPolicy(["ns1.example.test", "192.0.2.0/24"], resolver=fixed(address))
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("ns1.example.test", 53, default_ports=[53])

    @pytest.mark.parametrize("address", ["100.64.0.1", "168.63.129.16", "64:ff9b::c000:201", "2002:c000:201::1"])
    def test_allowed_by_explicit_entry(self, address: str) -> None:
        assert TargetPolicy([address]).resolve_and_check(address, 53, default_ports=[53]) == [address]

    @pytest.mark.parametrize("address", ["10.1.2.3", "172.16.5.5", "192.0.2.1", "2001:db8::1", "fd12:3456::1"])
    def test_private_and_documentation_ranges_stay_allowed(self, address: str) -> None:
        policy = TargetPolicy(["10.0.0.0/8", "172.16.0.0/12", "192.0.2.0/24", "2001:db8::/32", "fd00::/8"])
        assert policy.resolve_and_check(address, 53, default_ports=[53]) == [address]
