"""Offline import provider: BIND-style zone files, plugin JSON (schema v1) and CSV.

All input is untrusted. The byte limit applies before parsing, the record limit and a wall-clock deadline apply
*while* parsing (a counting hook on the dnspython transaction aborts at the limit, so ``$GENERATE`` can never expand
past it); ``$INCLUDE`` is disabled; CSV cells are kept verbatim and never interpreted.
"""

from __future__ import annotations

import csv
import io
import json
import os
import stat
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

import dns.exception
import dns.name
import dns.rdatatype
import dns.transaction
import dns.zone

from ..normalize import NormalizationError, fqdn_ci, parse_rrtype, rrtype_to_text
from .base import BaseProvider, Capability, ConnectionResult, Limits, RawRecord, ViewRef, ZoneComplete, ZoneRef
from .errors import ConfigError, LimitExceeded, ProviderError, ZoneError
from .guard import owner_in_zone
from .plugin_json import validate_plugin_json

FORMATS = ("zone", "json", "csv")
MAX_LINE_BYTES = 64 * 1024
CSV_REQUIRED = ("name", "type", "ttl", "data")
CSV_OPTIONAL = ("view", "zone", "scope", "server")
DEFAULT_VIEW = "default"
DEFAULT_IMPORT_MAX_BYTES = 32 * 1024 * 1024
"""Default size cap of one import (zone file, JSON or CSV). Pass ``Limits`` to change it."""
_ALLOWED_DIRECTIVES = ("$GENERATE", "$ORIGIN", "$TTL")


@dataclass
class _ParsedZone:
    ref: ZoneRef
    records: list[RawRecord] = field(default_factory=list)


@dataclass
class _Parsed:
    views: dict[str, list[_ParsedZone]] = field(default_factory=dict)

    def add(self, view: str, ref: ZoneRef) -> _ParsedZone:
        zones = self.views.setdefault(view, [])
        key = _zone_key(ref.name)
        if any(_zone_key(z.ref.name) == key and z.ref.scope == ref.scope for z in zones):
            raise ZoneError(f"duplicate zone {ref.name!r} in view {view!r}")
        parsed = _ParsedZone(ref)
        zones.append(parsed)
        return parsed


def _safe(text: str, limit: int = 160) -> str:
    """Make untrusted text safe to put into an error message (no control characters, bounded length)."""
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in text)
    return cleaned[:limit]


def _zone_key(name: str) -> str:
    """Grouping key of a zone name: case-insensitive, absolute (``example.test`` equals ``Example.Test.``)."""
    try:
        return fqdn_ci(name)
    except NormalizationError:
        raise ZoneError(f"invalid zone name {_safe(name, 80)!r}") from None


def _rrtype(text: str, where: str) -> str:
    """Resolve a type mnemonic, ``TYPEnnn`` or a provider pseudo-type (``WINS``, ``WINS-R``) to its text form."""
    try:
        return rrtype_to_text(parse_rrtype(text))
    except NormalizationError:
        raise ZoneError(f"{where}: unknown record type {_safe(text, 40)!r}") from None


class FileImportProvider(BaseProvider):
    key: ClassVar[str] = "file_import"
    capabilities: ClassVar[Capability] = (
        Capability.OFFLINE_IMPORT
        | Capability.RECORD_ENUMERATION
        | Capability.FULL_SNAPSHOT
        | Capability.VIEWS
        | Capability.ZONE_SCOPES
    )
    secret_fields: ClassVar[tuple[str, ...]] = ()

    def __init__(
        self,
        config: Mapping[str, Any],
        secrets: Mapping[str, Any] | None = None,
        *,
        payload: bytes | str | None = None,
        import_roots: Sequence[str] = (),
        clock: Callable[[], float] = time.monotonic,
        **kwargs: Any,
    ) -> None:
        if kwargs.get("limits") is None:
            kwargs["limits"] = Limits(max_bytes_per_zone=DEFAULT_IMPORT_MAX_BYTES)
        super().__init__(config, secrets, **kwargs)
        self._clock = clock
        self._payload = payload
        self._roots = tuple(import_roots)
        self._parsed: _Parsed | None = None

    # -- configuration -------------------------------------------------------------------------------------
    def validate_config(self) -> list[str]:
        problems: list[str] = []
        cfg = self.config
        if cfg.get("format") not in FORMATS:
            problems.append(f"format must be one of {', '.join(FORMATS)}")
        path = cfg.get("path")
        if (self._payload is None) == (path is None):
            problems.append("provide exactly one of a payload or a path")
        if path is not None:
            if not isinstance(path, str) or not os.path.isabs(path):
                problems.append("path must be an absolute path")
            elif not self._roots:
                problems.append(
                    "path imports are disabled (no import directory is configured); upload the file instead"
                )
            elif self._resolve_path(path) is None:
                problems.append("path is outside the configured import directories")
        for name in ("origin", "view", "zone", "server"):
            if name in cfg and not isinstance(cfg[name], str):
                problems.append(f"{name} must be a string")
        return problems

    def _resolve_path(self, path: str) -> str | None:
        real = os.path.realpath(path)
        for root in self._roots:
            base = os.path.realpath(root)
            if os.path.commonpath([real, base]) == base:
                return real
        return None

    # -- reading -------------------------------------------------------------------------------------------
    def _read_bytes(self) -> bytes:
        limit = self.limits.max_bytes_per_zone
        if self._payload is not None:
            data = self._payload.encode("utf-8") if isinstance(self._payload, str) else bytes(self._payload)
            if len(data) > limit:
                raise LimitExceeded("import file is larger than the size limit")
            return data
        path = self.config.get("path")
        real = self._resolve_path(path) if isinstance(path, str) and os.path.isabs(path) and self._roots else None
        if real is None:
            raise ConfigError("path is not permitted for import")
        try:
            fd = os.open(real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        except OSError as exc:
            raise ZoneError(f"import file cannot be opened ({type(exc).__name__})") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ZoneError("import path is not a regular file")
            if info.st_size > limit:
                raise LimitExceeded("import file is larger than the size limit")
            data = os.read(fd, limit + 1)
        finally:
            os.close(fd)
        if len(data) > limit:
            raise LimitExceeded("import file is larger than the size limit")
        return data

    def _load(self) -> _Parsed:
        if self._parsed is not None:
            return self._parsed
        problems = self.validate_config()
        if problems:
            raise ConfigError("; ".join(problems))
        deadline = self._clock() + self.limits.max_seconds_per_zone
        data = self._read_bytes()
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ZoneError("import file is not valid UTF-8") from None
        if "\x00" in text:
            raise ZoneError("import file contains NUL characters")
        fmt = self.config["format"]
        parsers = {"zone": self._parse_zone, "json": self._parse_json, "csv": self._parse_csv}
        parsed = parsers[fmt](text, deadline)
        self._check_deadline(deadline)
        self._parsed = parsed
        return parsed

    def _check_deadline(self, deadline: float) -> None:
        if self._clock() > deadline:
            raise LimitExceeded("import exceeded the time limit")

    # -- zone file -----------------------------------------------------------------------------------------
    def _parse_zone(self, text: str, deadline: float) -> _Parsed:
        max_records = self.limits.max_records_per_zone
        lines = text.split("\n")
        if len(lines) > 4 * max_records + 10_000:
            raise LimitExceeded("zone file has too many lines")
        if max(len(line.encode("utf-8")) for line in lines) > MAX_LINE_BYTES:
            raise LimitExceeded("zone file has a line longer than the limit")
        origin = self.config.get("origin")
        puts = 0

        def setup(txn: dns.transaction.Transaction) -> None:
            def check(_txn: dns.transaction.Transaction, _name: dns.name.Name, _rdataset: object) -> None:
                nonlocal puts
                puts += 1
                if puts > max_records:
                    raise LimitExceeded("zone exceeds the record limit")
                if puts % 1024 == 0:
                    self._check_deadline(deadline)

            txn.check_put_rdataset(check)

        try:
            zone = dns.zone.from_text(
                text,
                origin=origin,
                relativize=False,
                allow_include=False,
                allow_directives=_ALLOWED_DIRECTIVES,
                check_origin=False,
                transaction_setup=setup,
            )
        except ProviderError:
            raise
        except Exception as exc:
            raise ZoneError(f"zone file could not be parsed: {type(exc).__name__}: {_safe(str(exc))}") from None
        if zone.origin is None:  # pragma: no cover - from_text always sets one
            raise ZoneError("zone file has no origin")
        name = _zone_key(zone.origin.to_text())
        serial: int | None = None
        soa = zone.get_rdataset(zone.origin, dns.rdatatype.SOA)
        if soa is not None and len(soa) > 0:
            serial = int(soa[0].serial)
        parsed = _Parsed()
        pz = parsed.add(self.config.get("view", DEFAULT_VIEW), ZoneRef(name=name, kind="primary", serial=serial))
        server = self.config.get("server")
        total = 0
        for owner, rdataset in zone.iterate_rdatasets():
            rrtype = dns.rdatatype.to_text(rdataset.rdtype)
            for rdata in rdataset:
                total += 1
                if total > max_records:
                    raise LimitExceeded("zone exceeds the record limit")
                pz.records.append(RawRecord(owner.to_text(), rrtype, int(rdataset.ttl), rdata.to_text(), server=server))
        return parsed

    # -- plugin JSON ---------------------------------------------------------------------------------------
    def _parse_json(self, text: str, deadline: float) -> _Parsed:
        def reject_constant(value: str) -> Any:
            raise ValueError(f"constant {value} is not allowed")

        try:
            doc = json.loads(text, parse_constant=reject_constant)
        except RecursionError:
            raise ZoneError("JSON is nested too deeply") from None
        except ValueError as exc:
            raise ZoneError(f"JSON could not be parsed: {_safe(str(exc), 120)}") from None
        errors = validate_plugin_json(doc, max_records=self.limits.max_records_per_zone)
        if errors:
            if any("exceeds the limit" in e for e in errors):
                raise LimitExceeded("document exceeds the record limit")
            raise ZoneError("invalid plugin JSON: " + "; ".join(_safe(e, 200) for e in errors[:5]))
        server = doc["source"]["server"]
        parsed = _Parsed()
        for vi, view in enumerate(doc["views"]):
            parsed.views.setdefault(view["name"], [])
            for zi, zone in enumerate(view["zones"]):
                ref = ZoneRef(
                    name=_zone_key(zone["name"]),
                    kind=zone.get("kind"),
                    serial=zone.get("serial"),
                    scope=zone.get("scope"),
                    dynamic_update=zone.get("dynamic_update"),
                )
                pz = parsed.add(view["name"], ref)
                for ri, rec in enumerate(zone["records"]):
                    where = f"views[{vi}].zones[{zi}].records[{ri}].type"
                    if ri % 1024 == 0:
                        self._check_deadline(deadline)
                    if not owner_in_zone(rec["name"], ref.name):
                        raise ZoneError(f"views[{vi}].zones[{zi}].records[{ri}].name is not inside the zone")
                    meta: dict[str, Any] = dict(rec.get("meta") or {})
                    if rec.get("timestamp") is not None:
                        meta["timestamp"] = rec["timestamp"]
                    pz.records.append(
                        RawRecord(
                            rec["name"],
                            _rrtype(rec["type"], where),
                            rec["ttl"],
                            rec["data"],
                            scope=ref.scope,
                            server=server,
                            meta=meta,
                        )
                    )
        return parsed

    # -- CSV -----------------------------------------------------------------------------------------------
    def _parse_csv(self, text: str, deadline: float) -> _Parsed:  # noqa: PLR0912, PLR0915
        max_rows = self.limits.max_records_per_zone
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        try:
            header = [h.strip().lower() for h in next(reader)]
        except StopIteration:
            raise ZoneError("CSV is empty; a header row is required") from None
        except csv.Error as exc:
            raise ZoneError(f"CSV could not be parsed: {_safe(str(exc), 120)}") from None
        known = CSV_REQUIRED + CSV_OPTIONAL
        if len(set(header)) != len(header) or any(h not in known for h in header):
            raise ZoneError("CSV header has unknown or duplicate columns; expected " + ",".join(known))
        missing = [c for c in CSV_REQUIRED if c not in header]
        if missing:
            raise ZoneError("CSV header is missing required columns: " + ",".join(missing))
        idx = {h: i for i, h in enumerate(header)}
        default_view = self.config.get("view", DEFAULT_VIEW)
        default_zone = self.config.get("zone")
        default_server = self.config.get("server")
        parsed = _Parsed()
        zones: dict[tuple[str, str, str | None], _ParsedZone] = {}
        rows = 0
        try:
            for lineno, row in enumerate(reader, start=2):
                if not row:
                    continue
                rows += 1
                if rows % 1024 == 0:
                    self._check_deadline(deadline)
                if rows > max_rows:
                    raise LimitExceeded("CSV exceeds the row limit")
                if len(row) != len(header):
                    raise ZoneError(f"CSV line {lineno}: expected {len(header)} columns, found {len(row)}")

                def cell(name: str, row: list[str] = row) -> str:
                    return row[idx[name]] if name in idx else ""

                for req in ("name", "type", "data"):
                    if not cell(req):
                        raise ZoneError(f"CSV line {lineno}: column {req!r} is empty")
                try:
                    ttl = int(cell("ttl"))
                except ValueError:
                    raise ZoneError(f"CSV line {lineno}: ttl must be an integer") from None
                if not 0 <= ttl <= 2**31 - 1:
                    raise ZoneError(f"CSV line {lineno}: ttl is out of range")
                view = cell("view") or default_view
                zone = cell("zone") or default_zone
                if not zone:
                    raise ZoneError(f"CSV line {lineno}: no zone (add a zone column or set the zone option)")
                scope = cell("scope") or None
                zone_name = _zone_key(zone)
                if not owner_in_zone(cell("name"), zone_name):
                    raise ZoneError(f"CSV line {lineno}: name is not inside the zone")
                key = (view, zone_name, scope)
                if key not in zones:
                    zones[key] = parsed.add(view, ZoneRef(name=zone_name, kind=None, scope=scope))
                zones[key].records.append(
                    RawRecord(
                        cell("name"),
                        _rrtype(cell("type"), f"CSV line {lineno}"),
                        ttl,
                        cell("data"),
                        scope=scope,
                        server=cell("server") or default_server,
                    )
                )
        except csv.Error as exc:
            raise ZoneError(f"CSV could not be parsed: {_safe(str(exc), 120)}") from None
        return parsed

    # -- provider interface --------------------------------------------------------------------------------
    def test_connection(self) -> ConnectionResult:
        try:
            parsed = self._load()
        except ProviderError as exc:
            self.log.info("import test failed: %s", type(exc).__name__)
            return ConnectionResult(False, "The import could not be read.")
        zones = sum(len(z) for z in parsed.views.values())
        records = sum(len(z.records) for zs in parsed.views.values() for z in zs)
        return ConnectionResult(
            True, "The import was read.", {"views": len(parsed.views), "zones": zones, "records": records}
        )

    def list_views(self) -> Sequence[ViewRef]:
        return [ViewRef(name) for name in self._load().views]

    def list_zones(self, view: ViewRef) -> Sequence[ZoneRef]:
        return [z.ref for z in self._load().views.get(view.name, [])]

    def fetch_zone(self, view: ViewRef, zone: ZoneRef) -> Iterator[RawRecord | ZoneComplete]:
        parsed = self._load()
        for candidate in parsed.views.get(view.name, []):
            if candidate.ref.name == zone.name and candidate.ref.scope == zone.scope:
                yield from candidate.records
                yield ZoneComplete(candidate.ref.serial, len(candidate.records))
                return
        raise ZoneError("zone is not part of the import")


__all__ = ["FORMATS", "FileImportProvider", "Limits"]
