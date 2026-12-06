"""Provider framework core types. Pure Python: no Django or NetBox imports.

A provider reads DNS data from one kind of source and yields :class:`RawRecord` objects followed by one
:class:`ZoneComplete` marker. Providers never touch the database and never write to a DNS server.
"""

from __future__ import annotations

import abc
import base64
import enum
import functools
import inspect
import logging
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

from .errors import ProviderError, scrub
from .secrets import Secret
from .targets import TargetPolicy


@functools.lru_cache(maxsize=256)
def accepts_keyword(target: Any, name: str) -> bool:
    """Whether the callable ``target`` (a class or a bound method) takes the keyword argument ``name``.

    Keywords added to the provider contract later (such as ``operator``) are passed only to providers that declare
    them (or ``**kwargs``), so providers written against the first documented signature keep working. Cached per
    callable: the signature of a provider class does not change while the process runs.
    """
    try:
        parameters = inspect.signature(target).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        p.kind is inspect.Parameter.VAR_KEYWORD
        or (p.name == name and p.kind in (inspect.Parameter.KEYWORD_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD))
        for p in parameters
    )


class Capability(enum.Flag):
    """What a provider can honestly do. Only declare flags that the implementation backs."""

    ZONE_ENUMERATION = enum.auto()  # can list the zones of the remote system itself
    RECORD_ENUMERATION = enum.auto()  # authoritative full zone content
    POINT_QUERY = enum.auto()  # resolver-style lookups only (observations)
    FULL_SNAPSHOT = enum.auto()
    INCREMENTAL = enum.auto()  # IXFR / API deltas
    SERIAL = enum.auto()  # cheap "has it changed?" check
    VIEWS = enum.auto()
    ZONE_SCOPES = enum.auto()
    OFFLINE_IMPORT = enum.auto()


@dataclass(frozen=True)
class ViewRef:
    name: str
    meta: Mapping[str, Any] = field(default_factory=dict, hash=False)


@dataclass(frozen=True)
class ZoneRef:
    name: str
    kind: str | None = None
    serial: int | None = None
    scope: str | None = None
    dynamic_update: bool | None = None
    meta: Mapping[str, Any] = field(default_factory=dict, hash=False)


@dataclass(frozen=True)
class RawRecord:
    """One resource record as text. Normalization happens in the core, never in a provider."""

    owner: str
    rrtype: str
    ttl: int
    rdata_text: str
    scope: str | None = None
    server: str | None = None
    meta: Mapping[str, Any] = field(default_factory=dict, hash=False)


@dataclass(frozen=True)
class ZoneComplete:
    """Completeness marker: the last item of every successful ``fetch_zone`` stream."""

    serial: int | None
    count: int
    meta: Mapping[str, Any] = field(default_factory=dict, hash=False)


@dataclass(frozen=True)
class ConnectionResult:
    ok: bool
    message: str
    details: Mapping[str, Any] = field(default_factory=dict, hash=False)


@dataclass(frozen=True)
class Limits:
    """Per-zone limits enforced by :func:`netbox_dns_inventory.providers.guard.guarded_fetch`."""

    max_records_per_zone: int = 1_000_000
    max_bytes_per_zone: int = 128 * 1024 * 1024
    max_seconds_per_zone: float = 300.0
    timeout: float = 10.0  # per network request

    def __post_init__(self) -> None:
        for name in ("max_records_per_zone", "max_bytes_per_zone", "max_seconds_per_zone", "timeout"):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")


class _ScrubbingLogger(logging.LoggerAdapter[logging.Logger]):
    """Logger adapter that removes known secret values from every message before it is emitted."""

    def __init__(self, logger: logging.Logger, secrets: Sequence[str]) -> None:
        super().__init__(logger, {})
        self._secrets = tuple(secrets)

    def log(self, level: int, msg: object, *args: object, **kwargs: Any) -> None:
        if not self.isEnabledFor(level):
            return
        text = str(msg)
        if args:
            try:
                text = text % args
            except (TypeError, ValueError):
                text = f"{text} {args!r}"
        kwargs.pop("exc_info", None)  # tracebacks could carry values; never attach them
        self.logger.log(level, "%s", scrub(text, self._secrets), **kwargs)


# Stands for "a secret will be supplied" when a configuration is checked without resolving secrets
# (base64 of "placeholder", so base64 format checks pass).
SECRET_PLACEHOLDER = base64.b64encode(b"placeholder").decode("ascii")


class BaseProvider(abc.ABC):
    """Abstract read-only provider."""

    key: ClassVar[str]
    capabilities: ClassVar[Capability]
    secret_fields: ClassVar[tuple[str, ...]] = ()
    api_version: ClassVar[int] = 1
    DEFAULT_PORTS: ClassVar[frozenset[int]] = frozenset()
    """Destination ports the provider may use unless the operator sets ``allowed_ports`` (deny by default)."""

    def __init__(
        self,
        config: Mapping[str, Any],
        secrets: Mapping[str, Secret | str] | None = None,
        *,
        limits: Limits | None = None,
        logger: logging.Logger | None = None,
        target_policy: TargetPolicy | None = None,
        operator: Mapping[str, Any] | None = None,
    ) -> None:
        self.config: Mapping[str, Any] = dict(config)
        # Operator settings (PLUGINS_CONFIG) a provider may need to judge a source configuration; a source's own
        # ``config`` cannot set them. Missing keys mean the safe (deny) value.
        self.operator: Mapping[str, Any] = dict(operator or {})
        self._secrets: dict[str, Secret] = {
            k: (v if isinstance(v, Secret) else Secret(str(v))) for k, v in (secrets or {}).items()
        }
        self.limits = limits or Limits()
        self.target_policy = target_policy or TargetPolicy([])
        base_logger = logger or logging.getLogger(f"netbox_dns_inventory.providers.{self.key}")
        self.log = _ScrubbingLogger(base_logger, self._secret_values())

    def __repr__(self) -> str:
        return f"<{type(self).__name__} key={self.key!r}>"

    # -- helpers -------------------------------------------------------------------------------------------
    def _secret_values(self) -> list[str]:
        return [s.reveal() for s in self._secrets.values()]

    def _secret(self, name: str) -> str | None:
        secret = self._secrets.get(name)
        return secret.reveal() if secret is not None else None

    def _error(self, cls: type[ProviderError], message: str) -> ProviderError:
        """Build a typed error whose message is scrubbed of this provider's secrets."""
        return cls(message, secrets=self._secret_values())

    # -- interface -----------------------------------------------------------------------------------------
    @classmethod
    def check_source_config(
        cls,
        config: Mapping[str, Any],
        *,
        secret_supplied: bool,
        import_roots: Sequence[str] = (),
        operator: Mapping[str, Any] | None = None,
    ) -> list[str]:
        """Configuration problems of a source, checked when the source is saved (before any run).

        Secrets are not resolved: when the source has a secret reference, a placeholder stands for every declared
        secret field (valid base64, so format checks pass); without one, missing-secret problems are reported.
        Providers whose configuration depends on run-time inputs override this.
        """
        placeholders = dict.fromkeys(cls.secret_fields, SECRET_PLACEHOLDER) if secret_supplied else {}
        return cls(config, placeholders, operator=operator).validate_config()

    @abc.abstractmethod
    def validate_config(self) -> list[str]:
        """Return a list of human-readable configuration problems (empty list = valid)."""

    @abc.abstractmethod
    def test_connection(self) -> ConnectionResult:
        """Read-only probe. Must not raise for ordinary failures and must not leak details."""

    def list_views(self) -> Sequence[ViewRef]:
        return [ViewRef("default")]

    def list_zones(self, view: ViewRef) -> Sequence[ZoneRef]:
        """Zones this provider knows for ``view``: enumerated remotely (ZONE_ENUMERATION) or configured."""
        return []

    def zone_serial(self, view: ViewRef, zone: ZoneRef) -> int | None:
        """Cheap serial check. Providers without the SERIAL capability return ``None``."""
        return None

    @abc.abstractmethod
    def fetch_zone(self, view: ViewRef, zone: ZoneRef) -> Iterator[RawRecord | ZoneComplete]:
        """Yield every record of the zone, then exactly one :class:`ZoneComplete`."""
