"""Conversion of plugin JSON (schema v1) zones and records into provider objects.

Shared by the file import provider (which reads a whole document) and the Windows DNS provider (which builds the same
record shape from remote objects), so that both produce identical :class:`RawRecord` values for the same data.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ..normalize import NormalizationError, fqdn_ci, parse_rrtype, rrtype_to_text
from .base import RawRecord, ZoneRef
from .errors import ZoneError
from .guard import owner_in_zone


def safe_text(text: str, limit: int = 160) -> str:
    """Make untrusted text safe to put into an error message (no control characters, bounded length)."""
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in text)
    return cleaned[:limit]


def zone_key(name: str) -> str:
    """Grouping key of a zone name: case-insensitive, absolute (``example.test`` equals ``Example.Test.``)."""
    try:
        return fqdn_ci(name)
    except NormalizationError:
        raise ZoneError(f"invalid zone name {safe_text(name, 80)!r}") from None


def rrtype_text(text: str, where: str) -> str:
    """Resolve a type mnemonic, ``TYPEnnn`` or a provider pseudo-type (``WINS``, ``WINSR``) to its text form."""
    try:
        return rrtype_to_text(parse_rrtype(text))
    except NormalizationError:
        raise ZoneError(f"{where}: unknown record type {safe_text(text, 40)!r}") from None


def zone_ref_from_json(zone: Mapping[str, Any]) -> ZoneRef:
    """The :class:`ZoneRef` of one validated JSON zone object."""
    return ZoneRef(
        name=zone_key(zone["name"]),
        kind=zone.get("kind"),
        serial=zone.get("serial"),
        scope=zone.get("scope"),
        dynamic_update=zone.get("dynamic_update"),
        meta=dict(zone.get("meta") or {}),
    )


def raw_record_from_json(rec: Mapping[str, Any], ref: ZoneRef, server: str | None, where: str) -> RawRecord:
    """The :class:`RawRecord` of one validated JSON record object; the owner must lie inside the zone."""
    if not owner_in_zone(rec["name"], ref.name):
        raise ZoneError(f"{where}.name is not inside the zone")
    meta: dict[str, Any] = dict(rec.get("meta") or {})
    if rec.get("timestamp") is not None:
        meta["timestamp"] = rec["timestamp"]
    return RawRecord(
        rec["name"],
        rrtype_text(rec["type"], f"{where}.type"),
        rec["ttl"],
        rec["data"],
        scope=ref.scope,
        server=server,
        meta=meta,
    )
