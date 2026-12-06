"""AXFR provider: read-only zone transfers with optional TSIG.

Strictly read-only: the only DNS operations used are AXFR and SOA queries. There is no UPDATE or NOTIFY code
path. Every connection target passes the allow-list first and the connection uses the pinned address.
"""

from __future__ import annotations

import base64
import binascii
import itertools
import socket
from collections.abc import Iterator, Mapping, Sequence
from typing import Any, ClassVar, Protocol

import dns.exception
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataset
import dns.rdatatype
import dns.transaction
import dns.tsig
import dns.tsigkeyring
import dns.xfr
import dns.zone

from .base import BaseProvider, Capability, ConnectionResult, RawRecord, ViewRef, ZoneComplete, ZoneRef
from .errors import (
    AuthError,
    ConfigError,
    LimitExceeded,
    ProviderError,
    ProviderPermissionError,
    TargetNotAllowed,
    TransientError,
    ZoneError,
)

DEFAULT_ALGORITHM = "hmac-sha256"
MAX_PORT = 65535
_PERMISSION_RCODES = (dns.rcode.Rcode.REFUSED, dns.rcode.Rcode.NOTAUTH)
_TSIG_ERRORS = (
    dns.tsig.BadSignature,
    dns.tsig.BadKey,
    dns.tsig.BadAlgorithm,
    dns.tsig.BadTime,
    dns.tsig.PeerError,
)


_SUPPORTED_ALGORITHMS = frozenset(
    {
        dns.tsig.HMAC_SHA1,
        dns.tsig.HMAC_SHA224,
        dns.tsig.HMAC_SHA256,
        dns.tsig.HMAC_SHA384,
        dns.tsig.HMAC_SHA512,
    }
)


class Transport(Protocol):
    """Network operations used by the provider. Replaceable in tests.

    ``transfer`` must stop (raise :class:`LimitExceeded`) as soon as the transfer holds more than ``max_records``
    records or ``max_bytes`` bytes; it must not collect an unbounded transfer first.
    """

    def transfer(  # noqa: PLR0917
        self,
        address: str,
        port: int,
        zone: str,
        query: dns.message.Message,
        timeout: float,
        lifetime: float,
        *,
        max_records: int,
        max_bytes: int,
    ) -> dns.zone.Zone: ...

    def query_tcp(
        self, address: str, port: int, message: dns.message.Message, timeout: float
    ) -> dns.message.Message: ...


class BoundedZone(dns.zone.Zone):
    """A zone that refuses to grow past a record count or byte budget while a transfer is applied.

    ``dns.query.inbound_xfr`` applies every message through a writer transaction; the check hook installed here runs
    before each rdataset is stored, so an oversized transfer is aborted message by message (the transaction is
    never committed) instead of being collected completely first. Bytes are measured as wire size of owner names
    and rdata, the same order of magnitude as the guard's text based accounting.
    """

    def __init__(self, origin: str, *, max_records: int, max_bytes: int) -> None:
        super().__init__(origin, relativize=False)
        self._max_records = max_records
        self._max_bytes = max_bytes
        self._records = 0
        self._bytes = 0

    def writer(self, replacement: bool = False) -> dns.zone.Transaction:
        txn = super().writer(replacement)
        txn.check_put_rdataset(self._count)
        return txn

    def _count(self, txn: dns.transaction.Transaction, name: dns.name.Name, rdataset: dns.rdataset.Rdataset) -> None:
        existing = txn.get(name, rdataset.rdtype, rdataset.covers)
        added = len(rdataset) - (len(existing) if existing is not None else 0)
        if added <= 0:
            return
        self._records += added
        if self._records > self._max_records:
            raise LimitExceeded("zone transfer exceeded the record limit")
        owner_size = sum(len(label) + 1 for label in name.labels)
        for rdata in itertools.islice(reversed(rdataset.items), added):
            self._bytes += owner_size + len(rdata.to_digestable())
        if self._bytes > self._max_bytes:
            raise LimitExceeded("zone transfer exceeded the size limit")


class DnspythonTransport:
    """Default transport built on dnspython."""

    def transfer(  # noqa: PLR0917
        self,
        address: str,
        port: int,
        zone: str,
        query: dns.message.Message,
        timeout: float,
        lifetime: float,
        *,
        max_records: int,
        max_bytes: int,
    ) -> dns.zone.Zone:
        z = BoundedZone(zone, max_records=max_records, max_bytes=max_bytes)
        dns.query.inbound_xfr(address, z, query=query, port=port, timeout=timeout, lifetime=lifetime)
        return z

    def query_tcp(self, address: str, port: int, message: dns.message.Message, timeout: float) -> dns.message.Message:
        return dns.query.tcp(message, address, timeout=timeout, port=port)


def map_exception(exc: BaseException) -> ProviderError:  # noqa: PLR0911
    """Translate dnspython and socket errors into typed provider errors with generic messages."""
    if isinstance(exc, ProviderError):
        return exc
    if isinstance(exc, dns.xfr.TransferError):
        rcode = getattr(exc, "rcode", None)
        if rcode in _PERMISSION_RCODES:
            return ProviderPermissionError("the server refused the request (REFUSED or NOTAUTH)")
        return ZoneError(
            f"the server rejected the transfer (rcode {dns.rcode.to_text(rcode) if rcode is not None else 'unknown'})"
        )
    if isinstance(exc, _TSIG_ERRORS):
        return AuthError("TSIG authentication failed")
    if isinstance(exc, dns.exception.Timeout | TimeoutError | socket.timeout):
        return TransientError("the server did not answer in time")
    if isinstance(exc, OSError | EOFError):
        return TransientError(f"connection failed ({type(exc).__name__})")
    if isinstance(exc, dns.exception.DNSException):
        return ZoneError(f"the response was invalid ({type(exc).__name__})")
    return ZoneError(f"unexpected failure ({type(exc).__name__})")


class AxfrProvider(BaseProvider):
    key: ClassVar[str] = "axfr"
    capabilities: ClassVar[Capability] = Capability.RECORD_ENUMERATION | Capability.FULL_SNAPSHOT | Capability.SERIAL
    secret_fields: ClassVar[tuple[str, ...]] = ("tsig_secret",)
    DEFAULT_PORTS: ClassVar[frozenset[int]] = frozenset({53})

    def __init__(
        self,
        config: Mapping[str, Any],
        secrets: Mapping[str, Any] | None = None,
        *,
        transport: Transport | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(config, secrets, **kwargs)
        self._transport: Transport = transport or DnspythonTransport()

    # -- configuration -------------------------------------------------------------------------------------
    def validate_config(self) -> list[str]:  # noqa: PLR0912
        cfg = self.config
        problems: list[str] = []
        servers = cfg.get("servers")
        if not isinstance(servers, list) or not servers:
            problems.append("servers must be a non-empty list of {host, port}")
        else:
            for i, server in enumerate(servers):
                if not isinstance(server, Mapping) or not isinstance(server.get("host"), str) or not server["host"]:
                    problems.append(f"servers[{i}].host must be a string")
                port = server.get("port", 53) if isinstance(server, Mapping) else 53
                if isinstance(port, bool) or not isinstance(port, int) or not 0 < port <= MAX_PORT:
                    problems.append(f"servers[{i}].port must be between 1 and 65535")
        zones = cfg.get("zones")
        if not isinstance(zones, list) or not zones or not all(isinstance(z, str) and z for z in zones):
            problems.append("zones must be a non-empty list of zone names (AXFR cannot enumerate zones)")
        else:
            for z in zones:
                try:
                    dns.name.from_text(z)
                except Exception:
                    problems.append(f"zone name {z[:64]!r} is not a valid DNS name")
        key_name = cfg.get("tsig_key_name")
        secret = self._secret("tsig_secret")
        if key_name is not None or secret is not None:
            if not isinstance(key_name, str) or not key_name:
                problems.append("tsig_key_name is required when a TSIG secret is set")
            else:
                try:
                    dns.name.from_text(key_name)
                except Exception:
                    problems.append("tsig_key_name is not a valid DNS name")
            if not secret:
                problems.append("tsig_secret is required when tsig_key_name is set")
            else:
                try:
                    base64.b64decode(secret, validate=True)
                except (binascii.Error, ValueError):
                    problems.append("tsig_secret must be base64 text")
        algorithm = cfg.get("tsig_algorithm", DEFAULT_ALGORITHM)
        if not isinstance(algorithm, str) or not algorithm:
            problems.append("tsig_algorithm must be a string")
        else:
            try:
                dns.name.from_text(algorithm)
            except Exception:
                problems.append("tsig_algorithm is not a valid algorithm name")
            else:
                if dns.name.from_text(algorithm) not in _SUPPORTED_ALGORITHMS:
                    problems.append("tsig_algorithm is not supported")
        return problems

    def _require_valid(self) -> None:
        problems = self.validate_config()
        if problems:
            raise self._error(ConfigError, "; ".join(problems))

    def _tsig(self) -> tuple[Any, dns.name.Name | None, dns.name.Name | str]:
        algorithm = str(self.config.get("tsig_algorithm", DEFAULT_ALGORITHM))
        key_name = self.config.get("tsig_key_name")
        secret = self._secret("tsig_secret")
        if not key_name or not secret:
            return None, None, algorithm
        keyring = dns.tsigkeyring.from_text({key_name: secret})
        return keyring, dns.name.from_text(key_name), dns.name.from_text(algorithm)

    def _servers(self) -> list[tuple[str, int]]:
        return [(str(s["host"]), int(s.get("port", 53))) for s in self.config["servers"]]

    def _identity(self) -> str:
        """Stable identity of this source: the first configured server entry, exactly as configured."""
        first = self.config["servers"][0]
        return f"{first['host']}:{int(first.get('port', 53))}"

    # -- helpers -------------------------------------------------------------------------------------------
    def _try_servers(self, operation: Any) -> Any:
        """Run ``operation(address, port, host)`` against each server, pinned and allow-listed, until one works."""
        failures: list[ProviderError] = []
        for host, port in self._servers():
            # raises TargetNotAllowed first
            addresses = self.target_policy.resolve_and_check(host, port, default_ports=self.DEFAULT_PORTS)
            for address in addresses:
                try:
                    return operation(address, port, host)
                except TargetNotAllowed:  # pragma: no cover - not raised by operations
                    raise
                except Exception as exc:
                    mapped = map_exception(exc)
                    self.log.warning("server %s failed: %s", host, type(mapped).__name__)
                    failures.append(self._error(type(mapped), str(mapped)))
        for failure in failures:
            if not isinstance(failure, TransientError):
                raise failure
        raise failures[0]

    def _soa_serial(self, address: str, port: int, zone: str) -> int:
        keyring, key_name, algorithm = self._tsig()
        message = dns.message.make_query(zone, dns.rdatatype.SOA)
        if keyring is not None:
            message.use_tsig(keyring, key_name, algorithm=algorithm)
        response = self._transport.query_tcp(address, port, message, self.limits.timeout)
        rcode = response.rcode()
        if rcode in _PERMISSION_RCODES:
            raise ProviderPermissionError("the server refused the request (REFUSED or NOTAUTH)")
        if rcode != dns.rcode.Rcode.NOERROR:
            raise ZoneError(f"the server answered with rcode {dns.rcode.to_text(rcode)}")
        origin = dns.name.from_text(zone)
        for rrset in response.answer:
            if rrset.rdtype == dns.rdatatype.SOA and rrset.name == origin and len(rrset) > 0:
                return int(rrset[0].serial)
        raise ZoneError("the response did not contain an SOA record for the zone")

    # -- provider interface --------------------------------------------------------------------------------
    def test_connection(self) -> ConnectionResult:
        try:
            self._require_valid()
            zone = str(self.config["zones"][0])
            self._try_servers(lambda address, port, _host: self._soa_serial(address, port, zone))
        except ProviderError as exc:
            # The caller gets one generic failure: the failure class would turn the test into a port/host scanner.
            self.log.info("connection test failed: %s", type(exc).__name__)
            return ConnectionResult(False, "The connection test failed.")
        return ConnectionResult(True, "The server answered an SOA query.", {})

    def list_views(self) -> Sequence[ViewRef]:
        return [ViewRef(str(self.config.get("view", "default")))]

    def list_zones(self, view: ViewRef) -> Sequence[ZoneRef]:
        """The configured zones. AXFR cannot enumerate zones, so this never touches the network."""
        self._require_valid()
        return [ZoneRef(name=str(z), kind="secondary") for z in self.config["zones"]]

    def zone_serial(self, view: ViewRef, zone: ZoneRef) -> int | None:
        self._require_valid()
        result: int = self._try_servers(lambda address, port, _host: self._soa_serial(address, port, zone.name))
        return result

    def fetch_zone(self, view: ViewRef, zone: ZoneRef) -> Iterator[RawRecord | ZoneComplete]:
        self._require_valid()
        keyring, key_name, algorithm = self._tsig()

        def transfer(address: str, port: int, host: str) -> tuple[dns.zone.Zone, str]:
            origin = dns.zone.Zone(zone.name, relativize=False)
            query, _serial = dns.xfr.make_query(
                origin, serial=None, keyring=keyring, keyname=key_name, keyalgorithm=algorithm
            )
            result = self._transport.transfer(
                address,
                port,
                zone.name,
                query,
                self.limits.timeout,
                self.limits.max_seconds_per_zone,
                max_records=self.limits.max_records_per_zone,
                max_bytes=self.limits.max_bytes_per_zone,
            )
            return result, f"{host}:{port}"

        transferred, answered_by = self._try_servers(transfer)
        # Sightings carry a stable identity (the first configured server entry, as written), never the server that
        # happened to answer: a failover must not look like every record moved. The answering server is logged and
        # reported in the completeness marker meta.
        server = self._identity()
        if answered_by != server:
            self.log.info("zone %s was transferred from %s (failover)", zone.name, answered_by)
        origin_name = transferred.origin
        serial: int | None = None
        soa = transferred.get_rdataset(origin_name, dns.rdatatype.SOA) if origin_name is not None else None
        if soa is not None and len(soa) > 0:
            serial = int(soa[0].serial)
        count = 0
        for owner, rdataset in transferred.iterate_rdatasets():
            rrtype = dns.rdatatype.to_text(rdataset.rdtype)
            for rdata in rdataset:
                count += 1
                yield RawRecord(owner.to_text(), rrtype, int(rdataset.ttl), rdata.to_text(), server=server)
        yield ZoneComplete(serial, count, {"answered_by": answered_by})
