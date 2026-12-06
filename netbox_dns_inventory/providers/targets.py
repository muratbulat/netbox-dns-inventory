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


def _is_special(ip: IPAddress) -> bool:
    return ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified


def _norm_host(host: str) -> str:
    return host.strip().rstrip(".").lower()


class TargetPolicy:
    """Allow-list of hostnames, exact IPs and CIDRs. An empty list denies everything.

    * A CIDR or IP entry allows addresses inside it (and is the only way to allow loopback, link-local,
      multicast or unspecified addresses).
    * A hostname entry allows that exact host name; the addresses it resolves to at check time are pinned.
    * ``allowed_ports`` optionally restricts the destination ports (``None`` = any).
    """

    def __init__(
        self,
        allowed: Iterable[str],
        *,
        allowed_ports: Iterable[int] | None = None,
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
        self._ports = None if allowed_ports is None else frozenset(int(p) for p in allowed_ports)
        self._resolver: Resolver = resolver or system_resolver

    @property
    def is_empty(self) -> bool:
        return not self._hosts and not self._nets

    def _addr_in_nets(self, ip: IPAddress) -> bool:
        return any(ip.version == net.version and ip in net for net in self._nets)

    def resolve_and_check(self, host: str, port: int) -> list[str]:  # noqa: PLR0912
        """Return the pinned addresses for ``host``. Raises :class:`TargetNotAllowed` before any connection."""
        denied = TargetNotAllowed("target is not permitted by the allow-list")
        if self.is_empty or not host or not isinstance(host, str):
            raise denied
        if self._ports is not None and port not in self._ports:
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
            if not self._nets and name not in self._hosts:
                raise denied  # nothing could allow it; do not even resolve
            host_allowed = name in self._hosts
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
