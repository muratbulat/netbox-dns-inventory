"""SSRF allow-list: deny by default, pinning, rebinding and A16 (no network I/O before the check)."""

from __future__ import annotations

import socket
from collections.abc import Callable

import pytest

from netbox_dns_inventory.providers import ConfigError, TargetNotAllowed, TargetPolicy, TransientError
from netbox_dns_inventory.providers.targets import system_resolver


def fixed(*addresses: str) -> Callable[[str, int], list[str]]:
    def resolver(host: str, port: int) -> list[str]:
        return list(addresses)

    return resolver


@pytest.fixture
def no_sockets(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail the test if any socket is created. Resolution is injected, so nothing may touch the network."""
    created: list[str] = []

    def boom(*args: object, **kwargs: object) -> None:
        created.append("socket")
        raise AssertionError("a socket was opened before the target check")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    return created


class TestDenyByDefault:
    def test_empty_policy_denies_everything_without_resolving(self, no_sockets: list[str]) -> None:
        calls: list[str] = []

        def resolver(host: str, port: int) -> list[str]:
            calls.append(host)
            return ["192.0.2.1"]

        policy = TargetPolicy([], resolver=resolver)
        assert policy.is_empty
        for host in ("ns1.example.test", "192.0.2.1", "", "127.0.0.1"):
            with pytest.raises(TargetNotAllowed):
                policy.resolve_and_check(host, 53, default_ports=[53])
        assert calls == []
        assert no_sockets == []

    def test_non_string_host(self) -> None:
        with pytest.raises(TargetNotAllowed):
            TargetPolicy(["192.0.2.0/24"]).resolve_and_check(None, 53, default_ports=[53])  # type: ignore[arg-type]

    def test_invalid_entries(self) -> None:
        for entry in ("", "192.0.2.0/99", "bad host", "a@b"):
            with pytest.raises(ConfigError):
                TargetPolicy([entry])


class TestAllowRules:
    def test_exact_ip_and_cidr(self) -> None:
        policy = TargetPolicy(["192.0.2.53", "198.51.100.0/24", "2001:db8::/32"])
        assert policy.resolve_and_check("192.0.2.53", 53, default_ports=[53]) == ["192.0.2.53"]
        assert policy.resolve_and_check("198.51.100.7", 53, default_ports=[53]) == ["198.51.100.7"]
        assert policy.resolve_and_check("2001:db8::5", 53, default_ports=[53]) == ["2001:db8::5"]
        for host in ("192.0.2.54", "203.0.113.1", "2001:db9::1"):
            with pytest.raises(TargetNotAllowed):
                policy.resolve_and_check(host, 53, default_ports=[53])

    def test_hostname_entry(self) -> None:
        policy = TargetPolicy(["NS1.example.test."], resolver=fixed("192.0.2.53", "2001:db8::53"))
        assert policy.resolve_and_check("ns1.EXAMPLE.test", 53, default_ports=[53]) == ["192.0.2.53", "2001:db8::53"]
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check(
                "ns2.example.test", 53, default_ports=[53]
            )  # other names are not allowed, and not even resolved

    def test_hostname_resolving_into_cidr(self) -> None:
        policy = TargetPolicy(["192.0.2.0/24"], resolver=fixed("192.0.2.9"), allowed_suffixes=["example.test"])
        assert policy.resolve_and_check("anything.example.test", 53, default_ports=[53]) == ["192.0.2.9"]

    def test_every_address_must_be_allowed(self) -> None:
        policy = TargetPolicy(["192.0.2.0/24"], resolver=fixed("192.0.2.9", "203.0.113.9"))
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("mixed.example.test", 53, default_ports=[53])

    def test_ipv4_mapped_ipv6_is_unwrapped(self) -> None:
        policy = TargetPolicy(["192.0.2.0/24"])
        assert policy.resolve_and_check("::ffff:192.0.2.1", 53, default_ports=[53]) == ["192.0.2.1"]
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("::ffff:127.0.0.1", 53, default_ports=[53])

    def test_ports(self) -> None:
        policy = TargetPolicy(["192.0.2.0/24"], allowed_ports=[53])
        policy.resolve_and_check("192.0.2.1", 53, default_ports=[53])
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("192.0.2.1", 8080)

    def test_literal_ip_not_allowed_by_hostname_entry(self) -> None:
        with pytest.raises(TargetNotAllowed):
            TargetPolicy(["ns1.example.test"]).resolve_and_check("192.0.2.1", 53, default_ports=[53])

    def test_ipv6_scope_id_is_stripped(self) -> None:
        policy = TargetPolicy(["fe80::/10"])
        assert policy.resolve_and_check("fe80::1%eth0", 53, default_ports=[53]) == ["fe80::1"]


class TestSpecialAddresses:
    @pytest.mark.parametrize(
        "address", ["127.0.0.1", "::1", "169.254.169.254", "fe80::1", "224.0.0.1", "0.0.0." + "0", "ff02::1"]
    )
    def test_denied_even_when_hostname_allowed(self, address: str) -> None:
        policy = TargetPolicy(["ns1.example.test", "192.0.2.0/24"], resolver=fixed(address))
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("ns1.example.test", 53, default_ports=[53])

    def test_loopback_literal_denied_by_default_policy(self) -> None:
        with pytest.raises(TargetNotAllowed):
            TargetPolicy(["192.0.2.0/24"]).resolve_and_check("127.0.0.1", 53, default_ports=[53])

    def test_loopback_allowed_by_explicit_ip_or_cidr(self) -> None:
        assert TargetPolicy(["127.0.0.1"]).resolve_and_check("127.0.0.1", 15353, default_ports=[15353]) == ["127.0.0.1"]
        assert TargetPolicy(
            ["127.0.0.0/8"], resolver=fixed("127.0.0.1"), allowed_suffixes=["localhost"]
        ).resolve_and_check("localhost", 53, default_ports=[53]) == ["127.0.0.1"]

    def test_hostname_to_loopback_needs_explicit_ip(self) -> None:
        policy = TargetPolicy(["localhost"], resolver=fixed("127.0.0.1"))
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("localhost", 53, default_ports=[53])


class TestPinningAndRebinding:
    def test_resolver_called_exactly_once_and_result_is_the_pin(self) -> None:
        answers = iter([["192.0.2.10"], ["169.254.169.254"]])  # a rebinding resolver: second answer is hostile
        calls: list[str] = []

        def rebinding(host: str, port: int) -> list[str]:
            calls.append(host)
            return next(answers)

        policy = TargetPolicy(["rebind.example.test"], resolver=rebinding)
        pinned = policy.resolve_and_check("rebind.example.test", 53, default_ports=[53])
        assert pinned == ["192.0.2.10"]
        assert calls == ["rebind.example.test"]  # the caller connects to `pinned`, never re-resolving

    def test_second_check_sees_the_new_hostile_answer(self) -> None:
        answers = iter([["192.0.2.10"], ["169.254.169.254"]])
        policy = TargetPolicy(["rebind.example.test"], resolver=lambda h, p: next(answers))
        assert policy.resolve_and_check("rebind.example.test", 53, default_ports=[53]) == ["192.0.2.10"]
        with pytest.raises(TargetNotAllowed):
            policy.resolve_and_check("rebind.example.test", 53, default_ports=[53])

    def test_duplicates_are_collapsed(self) -> None:
        policy = TargetPolicy(
            ["192.0.2.0/24"], resolver=fixed("192.0.2.1", "192.0.2.1"), allowed_suffixes=["example.test"]
        )
        assert policy.resolve_and_check("h.example.test", 53, default_ports=[53]) == ["192.0.2.1"]

    def test_resolution_errors(self) -> None:
        def failing(host: str, port: int) -> list[str]:
            raise socket.gaierror("no such host")

        with pytest.raises(TransientError):
            TargetPolicy(["h.example.test"], resolver=failing).resolve_and_check(
                "h.example.test", 53, default_ports=[53]
            )
        with pytest.raises(TransientError):
            TargetPolicy(["h.example.test"], resolver=fixed()).resolve_and_check(
                "h.example.test", 53, default_ports=[53]
            )
        with pytest.raises(TargetNotAllowed):
            TargetPolicy(["h.example.test"], resolver=fixed("not-an-ip")).resolve_and_check(
                "h.example.test", 53, default_ports=[53]
            )

    def test_system_resolver_uses_getaddrinfo_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[tuple[str, int]] = []

        def fake_getaddrinfo(host: str, port: int, **kwargs: object) -> list[tuple[object, ...]]:
            calls.append((host, port))
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", port)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", port, 0, 0)),
            ]

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
        assert system_resolver("h.example.test", 53) == ["192.0.2.1", "2001:db8::1"]
        assert calls == [("h.example.test", 53)]


class TestA16NoIoBeforeCheck:
    def test_disallowed_target_opens_no_socket(self, no_sockets: list[str]) -> None:
        policy = TargetPolicy(["192.0.2.0/24"], resolver=fixed("203.0.113.1"))
        for host in ("203.0.113.1", "evil.example.test", "127.0.0.1"):
            with pytest.raises(TargetNotAllowed):
                policy.resolve_and_check(host, 53, default_ports=[53])
        assert no_sockets == []
