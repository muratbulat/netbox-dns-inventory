"""Integration test setup: stubs NetBox like the unit tests do and reads the DNS test servers' env file."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import tests.unit.conftest  # noqa: F401  (installs the netbox.plugins stub when NetBox is not importable)

DEFAULT_ENV_FILE = Path(__file__).parent / "dnsservers" / ".run" / "env"


def load_env() -> dict[str, str] | None:
    path = Path(os.environ.get("DNSINV_IT_ENV_FILE", str(DEFAULT_ENV_FILE)))
    if not path.is_file():
        return None
    values: dict[str, str] = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip().strip("'\"")
    return values


@pytest.fixture(scope="session")
def lab_env() -> dict[str, str]:
    values = load_env()
    if values is None:
        pytest.skip("integration DNS servers are not running (no .run/env; see tests/integration/dnsservers/README.md)")
    return values
