"""Windows DNS provider: read-only collection through a WinRM JEA endpoint (``Get-DnsServer*`` cmdlets only).

Strictly read-only. The provider runs individual cmdlets with named parameters (the JEA endpoint is ``NoLanguage``, so
there are no scripts, pipelines or ``ConvertTo-Json``), reads the deserialized objects that PowerShell remoting
returns, and converts them into the record shape of plugin JSON v1 - the same shape ``Export-DnsInventory.ps1``
writes - before the shared JSON conversion produces :class:`RawRecord` values. Only these cmdlets are ever issued:
``Get-DnsServerZone``, ``Get-DnsServerZoneScope`` and ``Get-DnsServerResourceRecord``; their parameters are checked
against the same patterns as the role capability file before anything is sent.

Not verified against a real Windows server (there is none in the lab): see ``docs/providers/windows-dns.md``.
"""

from __future__ import annotations

import contextlib
import importlib.util
import ipaddress
import os
import re
import time
from collections import Counter
from collections.abc import Callable, Generator, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, ClassVar

from .base import BaseProvider, Capability, ConnectionResult, RawRecord, ViewRef, ZoneComplete, ZoneRef
from .errors import (
    ConfigError,
    LimitExceeded,
    ProviderError,
    TargetNotAllowed,
    TransientError,
    ZoneError,
)
from .guard import record_size
from .json_records import raw_record_from_json, safe_text, zone_key
from .plugin_json import validate_plugin_record, validate_plugin_zone_header
from .secrets import Secret, path_inside_dirs
from .winrm_runner import SUPPORTED_AUTH, PypsrpRunner, WinRMConnection, WinRMRunner

DEFAULT_CONFIGURATION = "DnsInventory"
DEFAULT_VIEW = "default"
DEFAULT_EXCLUDED_ZONES = ("TrustAnchors", "..roothints", "..cache")
MAX_PORT = 65535
ZONE_RE = re.compile(r"^[A-Za-z0-9_.*-]{1,255}$")
SCOPE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,255}$")
NAME_RE = re.compile(r"^[A-Za-z0-9_.*@-]{1,255}$")
CONFIG_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
HOST_RE = re.compile(r"^[A-Za-z0-9_.-]{1,253}$")
RRTYPES = frozenset(
    {
        "A", "AAAA", "CNAME", "DNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT", "CAA", "NAPTR", "DS", "DNSKEY",
        "WINS", "WINSR", "HINFO", "AFSDB", "ISDN", "RP", "RT", "X25", "MB", "MD", "MF", "MG", "MINFO", "MR", "LOC",
        "NXT", "SIG", "KEY", "TLSA", "SSHFP", "SVCB", "HTTPS",
    }
)  # fmt: skip

ALLOWED_CMDLETS: dict[str, dict[str, re.Pattern[str] | frozenset[str]]] = {
    "Get-DnsServerZone": {"Name": ZONE_RE},
    "Get-DnsServerResourceRecord": {
        "ZoneName": ZONE_RE,
        "ZoneScope": SCOPE_RE,
        "VirtualizationInstance": SCOPE_RE,
        "Name": NAME_RE,
        "RRType": RRTYPES,
    },
    "Get-DnsServerZoneScope": {"ZoneName": ZONE_RE, "Name": SCOPE_RE},
    "Get-DnsServerVirtualizationInstance": {"Name": SCOPE_RE},
    "Get-DnsServerSetting": {"All": frozenset()},
}
"""The cmdlets the JEA role exposes and the parameter checks that mirror ``DnsInventoryReader.psrc``."""

SUPPORTED_TYPES = frozenset({"A", "AAAA", "CNAME", "DNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT", "WINS", "WINSR"})
MAX_TXT_STRING = 255
MAX_NAME_TEXT = 1024
DEL = 0x7F
SPACE = 0x20
_DURATION = re.compile(r"^(-)?P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$")
_TIMESTAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?(Z|[+-]\d\d:\d\d)?$")
_ZONE_KINDS = {"primary": "primary", "secondary": "secondary", "stub": "stub", "forwarder": "forwarder"}
_CLOCK_CHECK_EVERY = 256

RunnerFactory = Callable[[WinRMConnection], WinRMRunner]


# -- reading deserialized objects ----------------------------------------------------------------------------
def _bad(what: str) -> ZoneError:
    return ZoneError(f"the server returned an unexpected value for {what}")


def object_properties(obj: object) -> dict[str, Any]:
    """Properties of a deserialized object (or a mapping), keyed by lower-case name.

    pypsrp returns ``GenericComplexObject`` instances with ``adapted_properties`` (the .NET or CIM properties) and
    ``extended_properties``; plain mappings are accepted for hand-written fixtures.
    """
    if isinstance(obj, Mapping):
        return {str(k).lower(): v for k, v in obj.items()}
    adapted = getattr(obj, "adapted_properties", None)
    extended = getattr(obj, "extended_properties", None)
    if not isinstance(adapted, dict) and not isinstance(extended, dict):
        raise _bad("an object")
    merged: dict[str, Any] = {}
    for part in (adapted, extended):
        if isinstance(part, dict):
            merged.update({str(k).lower(): v for k, v in part.items()})
    return merged


def object_types(obj: object) -> list[str]:
    types = obj.get("__types__", []) if isinstance(obj, Mapping) else getattr(obj, "types", [])
    return [str(t) for t in types] if isinstance(types, list | tuple) else []


def as_text(value: object, what: str) -> str:
    """A string property. Objects that PowerShell renders as text (``IPAddress``, enums) use their ToString value."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int | float):
        return str(value)
    rendered = getattr(value, "to_string", None)
    if isinstance(rendered, str):
        return rendered
    if isinstance(value, Mapping):
        for key in ("IPAddressToString", "ToString", "to_string"):
            if isinstance(value.get(key), str):
                return str(value[key])
    raise _bad(what)


def as_list(value: object, what: str) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list | tuple):
        return list(value)
    if isinstance(value, str):
        return [value]
    sets = getattr(value, "property_sets", None)
    if isinstance(sets, list):
        for item in sets:
            if isinstance(item, list | tuple):
                return list(item)
    if isinstance(getattr(value, "to_string", None), str):
        return [value]
    raise _bad(what)


def as_uint(value: object, what: str, maximum: int) -> int:
    if isinstance(value, bool):
        raise _bad(what)
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    if not isinstance(value, int) or not 0 <= value <= maximum:
        raise _bad(what)
    return value


def as_seconds(value: object, what: str) -> int:
    """A TimeSpan as whole seconds. pypsrp returns the ISO 8601 duration text (``PT3600S``)."""
    if isinstance(value, int | float) and not isinstance(value, bool):
        seconds = float(value)
    else:
        text = as_text(value, what).strip()
        match = _DURATION.match(text)
        if match is None or text in ("P", "-P") or text.endswith("T"):
            raise _bad(what)
        sign, days, hours, minutes, secs = match.groups()
        seconds = int(days or 0) * 86400 + int(hours or 0) * 3600 + int(minutes or 0) * 60 + float(secs or 0)
        if sign:
            seconds = -seconds
    if not 0 <= seconds <= 2**32 - 1:
        raise _bad(what)
    return int(seconds)


def as_timestamp(value: object, what: str) -> str | None:
    """A DateTime as the exporter writes it: UTC, seven fractional digits (``2026-12-01T10:00:00.0000000Z``)."""
    if value is None:
        return None
    text = as_text(value, what).strip()
    match = _TIMESTAMP.match(text)
    if match is None:
        raise _bad(what)
    stamp, fraction, zone = match.groups()
    try:
        moment = datetime.fromisoformat(stamp)
        offset = datetime.fromisoformat(f"{stamp}{zone}").utcoffset() if zone and zone != "Z" else None
    except ValueError:
        raise _bad(what) from None
    if offset is not None:
        moment = (moment - offset).replace(tzinfo=UTC)
    return f"{moment.strftime('%Y-%m-%dT%H:%M:%S')}.{(fraction or '').ljust(7, '0')}Z"


def class_name(types: Sequence[str]) -> str | None:
    """``DnsServerResourceRecordA`` from ``Microsoft.Management.Infrastructure.CimInstance#.../DnsServerResourceRecordA``."""
    for t in types:
        tail = re.split(r"[#/]", t)[-1]
        if tail.startswith("DnsServerResourceRecord") and re.fullmatch(r"[A-Za-z0-9_]{1,80}", tail):
            return tail
    return None


# -- conversion to the plugin JSON record shape -------------------------------------------------------------
def absolute_name(name: str, zone: str) -> str:
    """Mirror of ``ConvertTo-AbsoluteName`` in the exporter: complete relative names with the zone, lower case."""
    zone = zone if zone.endswith(".") else f"{zone}."
    if not name or name == "@":
        fq = zone
    elif name.endswith("."):
        return name.lower()
    else:
        fq = f"{name}.{zone}"
    return fq.lower()


def host_text(value: object, what: str) -> str:
    """Mirror of ``ConvertTo-HostText``: a domain name in absolute form (empty becomes the root)."""
    text = as_text(value, what)
    if not text:
        return "."
    if any(not ch.isprintable() or ch.isspace() for ch in text) or len(text) > MAX_NAME_TEXT:
        raise _bad(what)
    return text if text.endswith(".") else f"{text}."


def txt_text(value: object) -> str:
    """Presentation form of TXT data: one quoted string per line, long strings split into 255 byte pieces."""
    text = as_text(value, "TXT data")
    pieces: list[str] = []
    for line in re.split(r"\r?\n", text):
        chunk = ""
        for ch in line:
            if len((chunk + ch).encode("utf-8")) > MAX_TXT_STRING:
                pieces.append(chunk)
                chunk = ""
            chunk += ch
        pieces.append(chunk)
    return " ".join(_quote(p) for p in pieces)


def _quote(text: str) -> str:
    out = []
    for ch in text:
        if ch in '\\"':
            out.append("\\" + ch)
        elif ord(ch) < SPACE or ord(ch) == DEL:
            out.append(f"\\{ord(ch):03d}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _ip(value: object, version: int, what: str) -> str:
    text = as_text(value, what).strip()
    try:
        ip = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        raise _bad(what) from None
    if ip.version != version:
        raise _bad(what)
    return str(ip)


def rdata_text(rtype: str, data: Mapping[str, Any]) -> str:  # noqa: PLR0911
    """RDATA presentation text of a supported record type from the properties of ``RecordData`` (lower-case keys)."""
    get = data.get
    if rtype == "A":
        return _ip(get("ipv4address"), 4, "A data")
    if rtype == "AAAA":
        return _ip(get("ipv6address"), 6, "AAAA data")
    simple = {"CNAME": "hostnamealias", "DNAME": "domainnamealias", "PTR": "ptrdomainname", "NS": "nameserver"}
    if rtype in simple:
        return host_text(get(simple[rtype]), f"{rtype} data")
    if rtype == "MX":
        return f"{as_uint(get('preference'), 'MX preference', 65535)} {host_text(get('mailexchange'), 'MX data')}"
    if rtype == "SRV":
        return " ".join(
            (
                str(as_uint(get("priority"), "SRV priority", 65535)),
                str(as_uint(get("weight"), "SRV weight", 65535)),
                str(as_uint(get("port"), "SRV port", 65535)),
                host_text(get("domainname"), "SRV data"),
            )
        )
    if rtype == "SOA":
        return " ".join(
            (
                host_text(get("primaryserver"), "SOA data"),
                host_text(get("responsibleperson"), "SOA data"),
                str(as_uint(get("serialnumber"), "SOA serial", 2**32 - 1)),
                str(as_seconds(get("refreshinterval"), "SOA refresh")),
                str(as_seconds(get("retrydelay"), "SOA retry")),
                str(as_seconds(get("expirelimit"), "SOA expire")),
                str(as_seconds(get("minimumtimetolive"), "SOA minimum")),
            )
        )
    if rtype == "TXT":
        return txt_text(get("descriptivetext"))
    if rtype == "WINS":
        servers = [_ip(s, 4, "WINS server") for s in as_list(get("winsservers"), "WINS data")]
        if not servers:
            raise _bad("WINS data")
        return " ".join(servers)
    return host_text(get("resultdomain"), "WINS-R data")  # WINSR


def wins_meta(data: Mapping[str, Any]) -> dict[str, Any]:
    """Cache and lookup timeouts and the replicate flag of WINS and WINS-R records (kept out of the data text)."""
    meta: dict[str, Any] = {}
    for key, out in (("cachetimeout", "cache_timeout"), ("lookuptimeout", "lookup_timeout")):
        if data.get(key) is not None:
            meta[out] = as_seconds(data[key], out)
    if isinstance(data.get("replicate"), bool):
        meta["replicate"] = data["replicate"]
    return meta


def record_to_json(obj: object, zone: str) -> dict[str, Any] | None:
    """One ``Get-DnsServerResourceRecord`` object as a plugin JSON record, or ``None`` for an unsupported type."""
    props = object_properties(obj)
    rtype = as_text(props.get("recordtype"), "record type").strip().upper()
    if rtype not in SUPPORTED_TYPES:
        return None
    name = absolute_name(as_text(props.get("hostname"), "record name"), zone)
    if any(not ch.isprintable() or ch.isspace() for ch in name):
        raise _bad("a record name")
    raw_data = props.get("recorddata")
    if raw_data is None:
        raise _bad("record data")
    data = object_properties(raw_data)
    meta: dict[str, Any] = {}
    cls = class_name(object_types(raw_data))
    if cls is not None:
        meta["windows_class"] = cls
    if rtype in ("WINS", "WINSR"):
        meta.update(wins_meta(data))
    return {
        "name": name,
        "type": rtype,
        "ttl": as_seconds(props.get("timetolive"), "TTL"),
        "data": rdata_text(rtype, data),
        "timestamp": as_timestamp(props.get("timestamp"), "record timestamp"),
        "meta": meta,
    }


def zone_kind(value: object) -> str:
    return _ZONE_KINDS.get(as_text(value, "zone type").strip().lower(), "other")


class WindowsDnsProvider(BaseProvider):
    key: ClassVar[str] = "windows_dns"
    capabilities: ClassVar[Capability] = (
        Capability.ZONE_ENUMERATION
        | Capability.RECORD_ENUMERATION
        | Capability.FULL_SNAPSHOT
        | Capability.SERIAL
        | Capability.ZONE_SCOPES
    )
    secret_fields: ClassVar[tuple[str, ...]] = ("username", "password")
    DEFAULT_PORTS: ClassVar[frozenset[int]] = frozenset({5986, 5985})

    def __init__(
        self,
        config: Mapping[str, Any],
        secrets: Mapping[str, Any] | None = None,
        *,
        runner_factory: RunnerFactory | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(config, secrets, **kwargs)
        self._custom_factory = runner_factory is not None
        self._factory: RunnerFactory = runner_factory or PypsrpRunner

    # -- configuration -------------------------------------------------------------------------------------
    @property
    def _ssl(self) -> bool:
        return bool(self.config.get("ssl", True))

    def validate_config(self) -> list[str]:  # noqa: PLR0912
        cfg = self.config
        problems: list[str] = []
        host = cfg.get("host")
        if not isinstance(host, str) or not host or not (HOST_RE.match(host) or _is_ip(host)):
            problems.append("host must be a DNS server host name or IP address")
        port = cfg.get("port", 5986 if self._ssl else 5985)
        if isinstance(port, bool) or not isinstance(port, int) or not 0 < port <= MAX_PORT:
            problems.append("port must be between 1 and 65535")
        for name in ("ssl", "insecure_skip_verify", "zone_scopes"):
            if name in cfg and not isinstance(cfg[name], bool):
                problems.append(f"{name} must be true or false")
        auth = cfg.get("auth", "negotiate")
        if auth not in SUPPORTED_AUTH:
            problems.append(f"auth must be one of {', '.join(SUPPORTED_AUTH)}")
        name = cfg.get("configuration_name", DEFAULT_CONFIGURATION)
        if not isinstance(name, str) or not CONFIG_NAME_RE.match(name):
            problems.append("configuration_name must be a PowerShell endpoint name")
        service = cfg.get("service", "WSMAN")
        if not isinstance(service, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", service):
            problems.append("service must be a Kerberos service class such as WSMAN or HTTP")
        ca = cfg.get("ca_bundle")
        if ca is not None and (not isinstance(ca, str) or not os.path.isabs(ca)):
            problems.append("ca_bundle must be an absolute path")
        elif isinstance(ca, str) and not path_inside_dirs(ca, self.operator.get("ca_dirs") or ()):
            problems.append("ca_bundle must be inside one of the operator's ca_dirs")
        if not self._ssl and self.operator.get("allow_insecure_winrm") is not True:
            problems.append("ssl: false is refused unless the operator sets allow_insecure_winrm")
        if cfg.get("insecure_skip_verify") is True and self.operator.get("allow_insecure_winrm") is not True:
            problems.append("insecure_skip_verify is refused unless the operator sets allow_insecure_winrm")
        if ca is not None and cfg.get("insecure_skip_verify"):
            problems.append("ca_bundle and insecure_skip_verify cannot be combined")
        if "view" in cfg and not isinstance(cfg["view"], str):
            problems.append("view must be a string")
        for name in ("zones", "exclude_zones"):
            value = cfg.get(name)
            if value is not None and (
                not isinstance(value, list) or not all(isinstance(z, str) and ZONE_RE.match(z) for z in value)
            ):
                problems.append(f"{name} must be a list of zone names")
        user, password = self._secret("username"), self._secret("password")
        if bool(user) != bool(password):
            problems.append("username and password must be provided together (or neither, for Kerberos tickets)")
        if auth == "ntlm" and not (user and password):
            problems.append("ntlm authentication needs a username and a password secret")
        if not self._custom_factory and importlib.util.find_spec("pypsrp") is None:
            problems.append(
                "the pypsrp package is missing although netbox-dns-inventory depends on it "
                "(pip install --force-reinstall netbox-dns-inventory)"
            )
        return problems

    def _require_valid(self) -> None:
        problems = self.validate_config()
        if problems:
            raise self._error(ConfigError, "; ".join(problems))

    def _identity(self) -> str:
        return str(self.config["host"]).strip().rstrip(".").lower()

    # -- connection ----------------------------------------------------------------------------------------
    def _connect(self) -> WinRMRunner:
        """Allow-list check, address pinning, then open a session on the first address that answers."""
        self._require_valid()  # also at run time: the operator setting may have changed since the source was saved
        host = str(self.config["host"])
        port = int(self.config.get("port", 5986 if self._ssl else 5985))
        addresses = self.target_policy.resolve_and_check(host, port, default_ports=self.DEFAULT_PORTS)
        insecure = bool(self.config.get("insecure_skip_verify", False))
        ca = self.config.get("ca_bundle")
        verify: bool | str = False if insecure else (str(ca) if ca else True)
        if insecure and self._ssl:
            self.log.warning("TLS certificate verification is disabled for %s (insecure_skip_verify)", host)
        user, password = self._secret("username"), self._secret("password")
        failures: list[ProviderError] = []
        for address in addresses:
            conn = WinRMConnection(
                host=host,
                address=address,
                port=port,
                ssl=self._ssl,
                auth=str(self.config.get("auth", "negotiate")),
                configuration_name=str(self.config.get("configuration_name", DEFAULT_CONFIGURATION)),
                verify=verify,
                username=user,
                password=Secret(password) if password else None,
                service=str(self.config.get("service", "WSMAN")),
                timeout=self.limits.timeout,
            )
            try:
                return self._factory(conn)
            except TargetNotAllowed:  # pragma: no cover - not raised by factories
                raise
            except TransientError as exc:
                self.log.warning("address %s failed: %s", address, type(exc).__name__)
                failures.append(self._error(type(exc), str(exc)))
            except ProviderError as exc:
                raise self._error(type(exc), str(exc)) from None
            except Exception as exc:
                raise self._error(ZoneError, f"unexpected failure ({type(exc).__name__})") from None
        raise failures[0]

    def _invoke(
        self, runner: WinRMRunner, cmdlet: str, parameters: Mapping[str, str], max_items: int, max_seconds: float
    ) -> Generator[Any, None, None]:
        """Run one allow-listed cmdlet. Unknown cmdlets, parameters and out-of-pattern values are refused locally."""
        allowed = ALLOWED_CMDLETS.get(cmdlet)
        if allowed is None:
            raise self._error(ConfigError, "cmdlet is not allowed")
        for name, value in parameters.items():
            if not _value_allowed(allowed.get(name), value):
                raise self._error(ZoneError, f"parameter {safe_text(name, 40)} has a value the JEA role does not allow")
        try:
            yield from runner.invoke(cmdlet, parameters, max_items=max_items, max_seconds=max_seconds)
        except ProviderError as exc:
            raise self._error(type(exc), str(exc)) from None
        except Exception as exc:
            raise self._error(ZoneError, f"unexpected failure ({type(exc).__name__})") from None

    # -- provider interface --------------------------------------------------------------------------------
    def test_connection(self) -> ConnectionResult:
        try:
            self._require_valid()
            with contextlib.closing(self._connect()) as runner:
                stream = self._invoke(
                    runner, "Get-DnsServerZone", {}, self.limits.max_records_per_zone, self.limits.timeout * 3
                )
                with contextlib.closing(stream):
                    next(stream, None)
        except ProviderError as exc:
            # One generic failure for the caller: the class would turn the test into a port and credential probe.
            self.log.info("connection test failed: %s", type(exc).__name__)
            return ConnectionResult(False, "The connection test failed.")
        return ConnectionResult(True, "The server answered a zone query.", {})

    def list_views(self) -> Sequence[ViewRef]:
        return [ViewRef(str(self.config.get("view", DEFAULT_VIEW)))]

    def list_zones(self, view: ViewRef) -> Sequence[ZoneRef]:
        """Zones (and, unless ``zone_scopes`` is false, their named zone scopes) read from the server."""
        self._require_valid()
        excluded = {z.lower() for z in self.config.get("exclude_zones", DEFAULT_EXCLUDED_ZONES)}
        wanted = {z.lower().rstrip(".") for z in self.config.get("zones") or []}
        scopes_on = bool(self.config.get("zone_scopes", True))
        refs: list[ZoneRef] = []
        budget = self.limits.max_seconds_per_zone
        with contextlib.closing(self._connect()) as runner:
            for obj in list(self._invoke(runner, "Get-DnsServerZone", {}, self.limits.max_records_per_zone, budget)):
                props = object_properties(obj)
                raw_name = as_text(props.get("zonename"), "zone name").strip()
                bare = raw_name.rstrip(".") or "."
                if props.get("isautocreated") is True or raw_name.lower() in excluded:
                    continue
                if wanted and bare.lower() not in wanted:
                    continue
                if not ZONE_RE.match(bare):
                    self.log.warning("a zone with an unsupported name was skipped (%d characters)", len(raw_name))
                    continue
                kind = zone_kind(props.get("zonetype"))
                meta: dict[str, Any] = (
                    {}
                    if kind == "forwarder"
                    else {
                        "is_ds_integrated": props.get("isdsintegrated") is True,
                        "replication_scope": as_text(props.get("replicationscope"), "replication scope"),
                        "is_reverse": props.get("isreverselookupzone") is True,
                        "is_auto_created": False,
                    }
                )
                dynamic: bool | None = None
                if kind != "forwarder":
                    dynamic = as_text(props.get("dynamicupdate"), "dynamic update").strip().lower() != "none"
                name = zone_key(raw_name)
                self._check_header({"name": name, "kind": kind, "dynamic_update": dynamic, "meta": meta})
                scopes: list[str | None] = [None]
                if scopes_on and kind != "forwarder":
                    scopes += self._scope_names(runner, bare)
                for scope in scopes:
                    refs.append(
                        ZoneRef(
                            name=name,
                            kind=kind,
                            scope=scope,
                            dynamic_update=dynamic,
                            meta=dict(meta),
                        )
                    )
        return refs

    def _check_header(self, header: Mapping[str, Any]) -> None:
        errors = validate_plugin_zone_header(header)
        if errors:
            raise self._error(ZoneError, "invalid zone data: " + safe_text("; ".join(errors[:3]), 200))

    def _scope_names(self, runner: WinRMRunner, zone: str) -> list[str]:
        names: list[str] = []
        stream = self._invoke(
            runner, "Get-DnsServerZoneScope", {"ZoneName": zone}, 10_000, self.limits.max_seconds_per_zone
        )
        for obj in list(stream):
            scope = as_text(object_properties(obj).get("zonescope"), "zone scope").strip()
            if not scope or scope.lower() == zone.lower():
                continue  # the default scope carries the name of the zone
            if not SCOPE_RE.match(scope):
                self.log.warning("a zone scope with an unsupported name was skipped")
                continue
            names.append(scope)
        return names

    def _zone_parameters(self, zone: ZoneRef) -> dict[str, str]:
        name = zone.name.rstrip(".") or "."
        params = {"ZoneName": name}
        if zone.scope:
            params["ZoneScope"] = zone.scope
        return params

    def zone_serial(self, view: ViewRef, zone: ZoneRef) -> int | None:
        """SOA serial of the default scope (zone scopes have no SOA, so the serial check is not available there)."""
        self._require_valid()
        if zone.scope:
            return None
        params = {**self._zone_parameters(zone), "Name": "@", "RRType": "SOA"}
        with contextlib.closing(self._connect()) as runner:
            for obj in self._invoke(runner, "Get-DnsServerResourceRecord", params, 10, self.limits.timeout * 3):
                record = record_to_json(obj, zone.name)
                if record is not None and record["type"] == "SOA":
                    return int(str(record["data"]).split()[2])
        raise self._error(ZoneError, "the server returned no SOA record for the zone")

    def fetch_zone(self, view: ViewRef, zone: ZoneRef) -> Iterator[RawRecord | ZoneComplete]:
        self._require_valid()
        limits = self.limits
        deadline = time.monotonic() + limits.max_seconds_per_zone
        ref = ZoneRef(name=zone_key(zone.name), kind=zone.kind, scope=zone.scope or None)
        if ref.kind == "forwarder":
            yield ZoneComplete(None, 0)  # a forwarder zone holds no records; the server has nothing to read
            return
        server = self._identity()
        count = 0
        total_bytes = 0
        serial: int | None = None
        skipped: Counter[str] = Counter()
        with contextlib.closing(self._connect()) as runner:
            stream = self._invoke(
                runner,
                "Get-DnsServerResourceRecord",
                self._zone_parameters(zone),
                limits.max_records_per_zone,
                limits.max_seconds_per_zone,
            )
            with contextlib.closing(stream):
                for index, obj in enumerate(stream):
                    if index % _CLOCK_CHECK_EVERY == 0 and time.monotonic() > deadline:
                        raise self._error(LimitExceeded, "zone fetch exceeded the time limit")
                    if index >= limits.max_records_per_zone:
                        raise self._error(LimitExceeded, "zone exceeded the record limit")
                    record = self._convert(obj, ref, index)
                    if record is None:
                        skipped[self._type_of(obj)] += 1
                        continue
                    raw = raw_record_from_json(record, ref, server, f"record {index}")
                    total_bytes += record_size(raw)
                    if total_bytes > limits.max_bytes_per_zone:
                        raise self._error(LimitExceeded, "zone exceeded the size limit")
                    if record["type"] == "SOA" and not ref.scope:
                        serial = int(str(record["data"]).split()[2])
                    count += 1
                    yield raw
        meta: dict[str, Any] = {}
        if skipped:
            self.log.warning("zone %s: %d record(s) of unsupported types were skipped", ref.name, sum(skipped.values()))
            meta["skipped_types"] = dict(sorted(skipped.items()))
        yield ZoneComplete(serial, count, meta)

    def _convert(self, obj: object, ref: ZoneRef, index: int) -> dict[str, Any] | None:
        try:
            record = record_to_json(obj, ref.name)
        except ProviderError as exc:
            raise self._error(type(exc), f"record {index}: {exc}") from None
        if record is None:
            return None
        errors = validate_plugin_record(record, f"record {index}")
        if errors:
            raise self._error(ZoneError, safe_text("; ".join(errors[:3]), 200))
        return record

    @staticmethod
    def _type_of(obj: object) -> str:
        try:
            text = as_text(object_properties(obj).get("recordtype"), "record type").strip().upper()
        except ProviderError:  # pragma: no cover - record_to_json already read the type
            return "?"
        return text if re.fullmatch(r"[A-Z0-9-]{1,16}", text) else "?"


def _value_allowed(rule: re.Pattern[str] | frozenset[str] | None, value: object) -> bool:
    if rule is None or not isinstance(value, str):
        return False
    if isinstance(rule, re.Pattern):
        return rule.match(value) is not None
    return value.upper() in rule


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True
