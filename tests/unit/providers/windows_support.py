"""Shared helpers for the Windows DNS provider tests: the synthetic dataset, object builders and a fake runner."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from netbox_dns_inventory.providers import (
    LimitExceeded,
    TargetPolicy,
    ZoneError,
)
from netbox_dns_inventory.providers.winrm_runner import WinRMConnection

FIXTURES = Path(__file__).parent / "fixtures" / "windows"
HOST = "dns01.example.test"
ADDRESS = "192.0.2.53"
PASSWORD = "Pa55-w0rd-example-only"  # noqa: S105 - synthetic test value
USERNAME = "svc-dnsinv-reader"
DEFAULT_KEY = "@default"


def load_dataset() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((FIXTURES / "dataset.json").read_text("utf-8"))
    return loaded


def load_exporter_output() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((FIXTURES / "exporter_output.json").read_text("utf-8"))
    return loaded


def to_mapping(value: Any) -> Any:  # noqa: PLR0911
    """Turn a fixture value into what pypsrp would return, without pypsrp (primitives, lists, mappings)."""
    if isinstance(value, list):
        return [to_mapping(v) for v in value]
    if not isinstance(value, dict):
        return value
    if "@ts" in value:
        return value["@ts"]
    if "@dt" in value:
        return value["@dt"]
    if "@list" in value:
        return [to_mapping(v) for v in value["@list"]]
    if "@tostring" in value:
        return SimpleNamespace(to_string=value["@tostring"], adapted_properties={}, extended_properties={}, types=[])
    out = {k: to_mapping(v) for k, v in value.items() if not k.startswith("@")}
    out["__types__"] = list(value.get("@types", []))
    return out


def to_objects(dataset_value: Any, mode: str) -> Any:
    if mode == "mapping":
        return to_mapping(dataset_value)
    from .clixml import deserialize  # noqa: PLC0415 - needs pypsrp

    return deserialize(dataset_value)


class FakeRunner:
    """Serves a dataset through the cmdlet interface. Offers only read operations and records every call."""

    def __init__(self, dataset: Mapping[str, Any] | None = None, mode: str = "mapping") -> None:
        self.dataset = dataset if dataset is not None else load_dataset()
        self.mode = mode
        self.calls: list[tuple[str, dict[str, str]]] = []
        self.closed = 0
        self.error: BaseException | None = None  # raised on the first call
        self.error_after: tuple[int, BaseException] | None = None  # raised after N yielded objects
        self.override: dict[tuple[str, str], list[Any]] = {}  # (cmdlet, zone) -> raw objects to serve
        self.enforce_limit = True

    def _zone(self, name: str) -> Mapping[str, Any]:
        for entry in self.dataset["zones"]:
            if entry["zone"]["ZoneName"].lower() == name.lower().rstrip(".") or name == ".":
                return entry  # type: ignore[no-any-return]
        raise ZoneError("the zone, scope or record set was not found on the server")

    def _objects(self, cmdlet: str, params: Mapping[str, str]) -> list[Any]:
        if cmdlet == "Get-DnsServerZone":
            return [to_objects(e["zone"], self.mode) for e in self.dataset["zones"]]
        entry = self._zone(params["ZoneName"])
        if (cmdlet, params["ZoneName"]) in self.override:
            return self.override[(cmdlet, params["ZoneName"])]
        if cmdlet == "Get-DnsServerZoneScope":
            return [to_objects({"ZoneScope": s}, self.mode) for s in entry["scopes"]]
        key = params.get("ZoneScope", DEFAULT_KEY)
        raw = entry["records"].get(key)
        if raw is None:
            raise ZoneError("the zone, scope or record set was not found on the server")
        if params.get("RRType"):
            raw = [r for r in raw if r["RecordType"] == params["RRType"] and r["HostName"] == params.get("Name", "@")]
        return [to_objects(r, self.mode) for r in raw]

    def invoke(
        self, cmdlet: str, parameters: Mapping[str, str], *, max_items: int, max_seconds: float
    ) -> Iterator[Any]:
        self.calls.append((cmdlet, dict(parameters)))
        if self.error is not None:
            raise self.error
        for index, item in enumerate(self._objects(cmdlet, parameters)):
            if self.enforce_limit and index >= max_items:
                raise LimitExceeded("the server returned more objects than the record limit allows")
            if self.error_after is not None and index >= self.error_after[0]:
                raise self.error_after[1]
            yield item

    def close(self) -> None:
        self.closed += 1


class Factory:
    """Runner factory that remembers every connection it was asked to open."""

    def __init__(self, runner: Any | None = None, fail: list[BaseException] | None = None) -> None:
        self.runner = runner if runner is not None else FakeRunner()
        self.connections: list[WinRMConnection] = []
        self.fail = list(fail or [])

    def __call__(self, conn: WinRMConnection) -> Any:
        self.connections.append(conn)
        if self.fail:
            raise self.fail.pop(0)
        return self.runner


def policy(addresses: list[str] | None = None, **kwargs: Any) -> TargetPolicy:
    found = addresses or [ADDRESS]
    return TargetPolicy([HOST], resolver=lambda host, port: found, **kwargs)
