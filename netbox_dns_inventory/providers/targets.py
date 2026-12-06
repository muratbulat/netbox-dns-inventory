"""SSRF allow-list with address pinning. Deny by default.

``resolve_and_check`` resolves a host exactly once, checks every resolved address, and returns the addresses
the caller must connect to. The caller never resolves the hostname again (DNS-rebinding safe).
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Iterable

from .errors import ConfigError, TargetNotAllowed, TransientError

Resolver = Callable[[str, int], list[str]]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def system_resolver(host: str, port: int) -> list[str]:
    """Resolve with ``getaddrinfo`` (one call) and return unique addresses in order."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    seen: dict[str, None] = {}
    for info in infos:
        seen.setdefault(str(info[4][0]), None)
    return list(seen)


def _parse_ip(text: str) -> IPAddress:
    ip = ipaddress.ip_address(text.split("%", 1)[0])  # drop an IPv6 scope id
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


_SPECIAL_NETS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",  # "this network"
        "100.64.0.0/10",  # carrier-grade NAT shared space
        "168.63.129.16/32",  # Azure platform endpoint
        "169.254.169.254/32",  # cloud metadata (also link-local)
        "64:ff9b::/96",  # NAT64: can embed any IPv4 address
        "64:ff9b:1::/48",  # local-use NAT64
        "2002::/16",  # 6to4: embeds an IPv4 address
        "2001::/32",  # Teredo
        "fd00:ec2::254/128",  # AWS IPv6 metadata endpoint
    )
)


def _is_special(ip: IPAddress) -> bool:
    """Addresses that are denied unless an explicit IP/CIDR entry allows them.

    Private ranges (RFC 1918, ULA) are *not* special: internal DNS servers live there.
    """
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local:
        return True
    return any(ip.version == net.version and ip in net for net in _SPECIAL_NETS)


def _norm_host(host: str) -> str:
    return host.strip().rstrip(".").lower()


class TargetPolicy:
    """Allow-list of hostnames, exact IPs and CIDRs. An empty list denies everything.

    * A CIDR or IP entry allows addresses inside it (and is the only way to allow loopback, link-local,
      multicast or unspecified addresses).
    * A hostname entry allows that exact host name; the addresses it resolves to at check time are pinned.
    * ``allowed_suffixes`` (for example ``internal.example``) lets host names under that domain be resolved so that
      they can match a CIDR entry. A host name that is neither listed nor under a suffix is denied without being
      resolved, so user input cannot trigger arbitrary DNS lookups.
    * Ports are deny-by-default: the caller passes the provider's ``DEFAULT_PORTS``; ``allowed_ports`` replaces them.
    """

    def __init__(
        self,
        allowed: Iterable[str],
        *,
        allowed_ports: Iterable[int] | None = None,
        allowed_suffixes: Iterable[str] = (),
        resolver: Resolver | None = None,
    ) -> None:
        self._hosts: set[str] = set()
        self._nets: list[IPNetwork] = []
        for entry in allowed:
            text = str(entry).strip()
            if not text:
                raise ConfigError("empty entry in the target allow-list")
            try:
                if "/" in text:
                    self._nets.append(ipaddress.ip_network(text, strict=False))
                else:
                    self._nets.append(ipaddress.ip_network(_parse_ip(text)))
            except ValueError:
                if "/" in text or any(c in text for c in " :@"):
                    raise ConfigError(f"invalid allow-list entry {text!r}") from None
                self._hosts.add(_norm_host(text))
        self._suffixes = tuple(sorted({_norm_host(str(x)).lstrip(".") for x in allowed_suffixes if str(x).strip()}))
        self._ports = None if allowed_ports is None else frozenset(int(p) for p in allowed_ports)
        self._resolver: Resolver = resolver or system_resolver

    @property
    def is_empty(self) -> bool:
        return not self._hosts and not self._nets

    def _addr_in_nets(self, ip: IPAddress) -> bool:
        return any(ip.version == net.version and ip in net for net in self._nets)

    def _under_suffix(self, name: str) -> bool:
        return any(name == suffix or name.endswith("." + suffix) for suffix in self._suffixes)

    def resolve_and_check(  # noqa: PLR0912
        self, host: str, port: int, *, default_ports: Iterable[int] = ()
    ) -> list[str]:
        """Return the pinned addresses for ``host``. Raises :class:`TargetNotAllowed` before any connection.

        ``default_ports`` are the ports the calling provider needs; they apply unless ``allowed_ports`` was set.
        With neither, every port is denied.
        """
        denied = TargetNotAllowed("target is not permitted by the allow-list")
        if self.is_empty or not host or not isinstance(host, str):
            raise denied
        ports = self._ports if self._ports is not None else frozenset(default_ports)
        if isinstance(port, bool) or port not in ports:
            raise denied
        name = _norm_host(host)
        try:
            literal: IPAddress | None = _parse_ip(host)
        except ValueError:
            literal = None
        if literal is not None:
            addresses = [literal]
            host_allowed = False
        else:
            host_allowed = name in self._hosts
            if not host_allowed and not (self._nets and self._under_suffix(name)):
                raise denied  # nothing could allow it; do not even resolve
            try:
                resolved = self._resolver(host, port)
            except OSError:
                raise TransientError("name resolution failed") from None
            try:
                addresses = [_parse_ip(a) for a in resolved]
            except ValueError:
                raise denied from None
        if not addresses:
            raise TransientError("name resolution failed")
        for ip in addresses:
            explicit = self._addr_in_nets(ip)
            if _is_special(ip):
                if not explicit:
                    raise denied
            elif not (explicit or host_allowed):
                raise denied
        return list(dict.fromkeys(str(ip) for ip in addresses))
