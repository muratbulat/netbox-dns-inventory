"""Plugin JSON schema v1 (``netbox-dns-inventory/v1``): hand-written validator, no extra dependencies.

The machine-readable schema lives in ``schemas/plugin-json-v1.schema.json``; this validator is the
authoritative implementation and reports errors with a path such as ``views[0].zones[2].records[5].ttl``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime
from importlib import resources
from typing import Any

SCHEMA_ID = "netbox-dns-inventory/v1"
SCHEMA_PREFIX = "netbox-dns-inventory/"
MAX_ERRORS = 20
MAX_TTL = 2**31 - 1
MAX_SERIAL = 2**32 - 1
MAX_NAME_LEN = 1024
MAX_DATA_LEN = 65535
MAX_META_DEPTH = 8

_TOP = {"schema", "generated", "source", "views"}
_SOURCE = {"server", "provider"}
_VIEW = {"name", "zones"}
_ZONE = {"name", "serial", "kind", "scope", "dynamic_update", "meta", "records"}
_RECORD = {"name", "type", "ttl", "data", "timestamp", "meta"}


def load_schema() -> dict[str, Any]:
    """Return the packaged JSON Schema document (for documentation and external validators)."""
    text = (
        resources.files("netbox_dns_inventory.providers")
        .joinpath("schemas/plugin-json-v1.schema.json")
        .read_text("utf-8")
    )
    loaded: dict[str, Any] = json.loads(text)
    return loaded


class _Collector:
    def __init__(self) -> None:
        self.errors: list[str] = []

    def add(self, path: str, message: str) -> None:
        if len(self.errors) < MAX_ERRORS:
            self.errors.append(f"{path or '$'}: {message}")

    @property
    def full(self) -> bool:
        return len(self.errors) >= MAX_ERRORS


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_str(c: _Collector, path: str, value: object, *, max_len: int, allow_empty: bool = False) -> None:
    if not isinstance(value, str):
        c.add(path, "must be a string")
    elif not value and not allow_empty:
        c.add(path, "must not be empty")
    elif len(value) > max_len:
        c.add(path, f"is longer than {max_len} characters")
    elif "\x00" in value:
        c.add(path, "must not contain NUL characters")


def _check_time(c: _Collector, path: str, value: object, *, nullable: bool) -> None:
    if value is None and nullable:
        return
    if not isinstance(value, str):
        c.add(path, "must be an ISO 8601 string")
        return
    try:
        datetime.fromisoformat(value)
    except ValueError:
        c.add(path, "is not a valid ISO 8601 timestamp")


def _check_meta(c: _Collector, path: str, value: object, depth: int = 0) -> None:
    if depth > MAX_META_DEPTH:
        c.add(path, f"is nested deeper than {MAX_META_DEPTH} levels")
    elif isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):  # pragma: no cover - JSON keys are always strings
                c.add(path, "keys must be strings")
            else:
                _check_meta(c, f"{path}.{k}", v, depth + 1)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _check_meta(c, f"{path}[{i}]", v, depth + 1)
    elif not (value is None or isinstance(value, str | int | float | bool)):  # pragma: no cover - JSON only
        c.add(path, "has an unsupported value type")


def _unknown(c: _Collector, path: str, obj: Mapping[str, Any], allowed: set[str]) -> None:
    for key in sorted(set(obj) - allowed):
        c.add(path, f"unknown property {key!r}")


def _check_record(c: _Collector, path: str, rec: object) -> None:
    if not isinstance(rec, dict):
        c.add(path, "must be an object")
        return
    _unknown(c, path, rec, _RECORD)
    for req in ("name", "type", "ttl", "data"):
        if req not in rec:
            c.add(path, f"missing required property {req!r}")
    if "name" in rec:
        _check_str(c, f"{path}.name", rec["name"], max_len=MAX_NAME_LEN)
    if "type" in rec:
        _check_str(c, f"{path}.type", rec["type"], max_len=64)
    if "ttl" in rec and not (_is_int(rec["ttl"]) and 0 <= rec["ttl"] <= MAX_TTL):
        c.add(f"{path}.ttl", f"must be an integer between 0 and {MAX_TTL}")
    if "data" in rec:
        _check_str(c, f"{path}.data", rec["data"], max_len=MAX_DATA_LEN)
    if "timestamp" in rec:
        _check_time(c, f"{path}.timestamp", rec["timestamp"], nullable=True)
    if "meta" in rec:
        if isinstance(rec["meta"], dict):
            _check_meta(c, f"{path}.meta", rec["meta"])
        else:
            c.add(f"{path}.meta", "must be an object")


def validate_plugin_record(rec: object, path: str = "record") -> list[str]:
    """Validate one record object (``name``, ``type``, ``ttl``, ``data``, optional ``timestamp`` and ``meta``)."""
    c = _Collector()
    _check_record(c, path, rec)
    return c.errors


def validate_plugin_zone_header(zone: Mapping[str, Any], path: str = "zone") -> list[str]:
    """Validate the properties of a zone object except its records (records are validated one by one)."""
    c = _Collector()
    _check_zone(c, path, {**zone, "records": []}, 0, [0])
    return c.errors


def _check_zone(c: _Collector, path: str, zone: object, max_records: int, seen: list[int]) -> None:  # noqa: PLR0912
    if not isinstance(zone, dict):
        c.add(path, "must be an object")
        return
    _unknown(c, path, zone, _ZONE)
    for req in ("name", "records"):
        if req not in zone:
            c.add(path, f"missing required property {req!r}")
    if "name" in zone:
        _check_str(c, f"{path}.name", zone["name"], max_len=MAX_NAME_LEN)
    serial = zone.get("serial")
    if serial is not None and not (_is_int(serial) and 0 <= serial <= MAX_SERIAL):
        c.add(f"{path}.serial", f"must be null or an integer between 0 and {MAX_SERIAL}")
    for field in ("kind", "scope"):
        if zone.get(field) is not None:
            _check_str(c, f"{path}.{field}", zone[field], max_len=255)
    dyn = zone.get("dynamic_update")
    if dyn is not None and not isinstance(dyn, bool):
        c.add(f"{path}.dynamic_update", "must be null or a boolean")
    if "meta" in zone:
        if isinstance(zone["meta"], dict):
            _check_meta(c, f"{path}.meta", zone["meta"])
        else:
            c.add(f"{path}.meta", "must be an object")
    records = zone.get("records")
    if records is None:
        return
    if not isinstance(records, list):
        c.add(f"{path}.records", "must be an array")
        return
    seen[0] += len(records)
    if seen[0] > max_records:
        c.add(f"{path}.records", f"document exceeds the limit of {max_records} records")
        return
    for i, rec in enumerate(records):
        if c.full:
            return
        _check_record(c, f"{path}.records[{i}]", rec)


def validate_plugin_json(doc: object, *, max_records: int = 1_000_000) -> list[str]:  # noqa: PLR0912
    """Validate a decoded document. Returns error strings (empty list = valid); at most 20 are reported."""
    c = _Collector()
    if not isinstance(doc, dict):
        c.add("", "document must be an object")
        return c.errors
    schema = doc.get("schema")
    if schema != SCHEMA_ID:
        if isinstance(schema, str) and schema.startswith(SCHEMA_PREFIX):
            c.add("schema", f"unsupported schema version {schema[:64]!r}; this plugin reads {SCHEMA_ID!r}")
        else:
            c.add("schema", f"must be {SCHEMA_ID!r}")
        return c.errors
    _unknown(c, "", doc, _TOP)
    for req in ("generated", "source", "views"):
        if req not in doc:
            c.add("", f"missing required property {req!r}")
    if "generated" in doc:
        _check_time(c, "generated", doc["generated"], nullable=False)
    source = doc.get("source")
    if "source" in doc:
        if isinstance(source, dict):
            _unknown(c, "source", source, _SOURCE)
            for field in ("server", "provider"):
                if field not in source:
                    c.add("source", f"missing required property {field!r}")
                else:
                    _check_str(c, f"source.{field}", source[field], max_len=255)
        else:
            c.add("source", "must be an object")
    views = doc.get("views")
    if views is not None:
        if not isinstance(views, list):
            c.add("views", "must be an array")
        else:
            seen = [0]
            for vi, view in enumerate(views):
                vpath = f"views[{vi}]"
                if not isinstance(view, dict):
                    c.add(vpath, "must be an object")
                    continue
                _unknown(c, vpath, view, _VIEW)
                if "name" not in view:
                    c.add(vpath, "missing required property 'name'")
                else:
                    _check_str(c, f"{vpath}.name", view["name"], max_len=255)
                zones = view.get("zones")
                if not isinstance(zones, list):
                    c.add(f"{vpath}.zones", "must be an array")
                    continue
                for zi, zone in enumerate(zones):
                    if c.full:
                        return c.errors
                    _check_zone(c, f"{vpath}.zones[{zi}]", zone, max_records, seen)
    return c.errors
