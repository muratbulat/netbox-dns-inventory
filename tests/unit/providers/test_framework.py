"""Tests for the provider framework: guard, secrets, errors, registry and the MockProvider contract."""

from __future__ import annotations

import logging
import os
import pickle
import secrets
import stat
from importlib.metadata import EntryPoint
from pathlib import Path

import pytest

from netbox_dns_inventory.providers import (
    AuthError,
    BaseProvider,
    Capability,
    ConfigError,
    LimitExceeded,
    Limits,
    ProviderError,
    RawRecord,
    Secret,
    TransientError,
    ViewRef,
    ZoneComplete,
    ZoneError,
    ZoneRef,
    available_providers,
    fetch_snapshot,
    get_provider,
    guarded_fetch,
    registry,
    resolve_secret_ref,
    scrub,
)
from netbox_dns_inventory.providers.testing import MockProvider

from .contract import Case, ProviderContract

ZONES = {
    "example.test.": [
        ["example.test.", "SOA", 3600, "ns1.example.test. hostmaster.example.test. 7 3600 900 604800 300"],
        ["www.example.test.", "A", 300, "192.0.2.10"],
        ["www.example.test.", "AAAA", 300, "2001:db8::10"],
    ]
}
VIEW = ViewRef("default")
ZONE = ZoneRef("example.test.")
TOKEN = "tok-" + secrets.token_hex(8)  # generated per run


def mock(mode: str = "ok", limits: Limits | None = None) -> MockProvider:
    return MockProvider({"zones": ZONES, "serial": 7, "mode": mode}, {"token": TOKEN}, limits=limits)


class TestMockContract(ProviderContract):
    @pytest.fixture
    def case(self) -> Case:
        return Case(mock(), VIEW, ZONE, expected_count=3, secrets=[TOKEN], broken=MockProvider({}, {"token": TOKEN}))


class TestGuard:
    def test_valid_stream(self) -> None:
        snap = fetch_snapshot(mock(), VIEW, ZONE)
        assert len(snap.records) == 3
        assert snap.complete == ZoneComplete(7, 3)

    @pytest.mark.parametrize("mode", ["no_complete", "bad_count", "double_complete", "data_after_complete"])
    def test_contract_violations_raise_zone_error(self, mode: str) -> None:
        with pytest.raises(ZoneError):
            list(guarded_fetch(mock(mode), VIEW, ZONE))

    def test_provider_exception_propagates(self) -> None:
        with pytest.raises(TransientError):
            list(guarded_fetch(mock("raise_midway"), VIEW, ZONE))

    def test_record_limit(self) -> None:
        with pytest.raises(LimitExceeded):
            list(guarded_fetch(mock(), VIEW, ZONE, Limits(max_records_per_zone=2)))

    def test_byte_limit(self) -> None:
        with pytest.raises(LimitExceeded):
            list(guarded_fetch(mock(), VIEW, ZONE, Limits(max_bytes_per_zone=50)))

    def test_time_limit(self) -> None:
        ticks = iter(range(0, 1000, 100))
        with pytest.raises(LimitExceeded):
            list(guarded_fetch(mock(), VIEW, ZONE, Limits(max_seconds_per_zone=150), clock=lambda: float(next(ticks))))

    def test_time_limit_after_last_record(self) -> None:
        # first reading is the start; the items are read at 0 s, the end-of-stream check happens at 1000 s
        readings = iter([0.0, 0.0, 0.0, 0.0, 0.0, 1000.0])
        with pytest.raises(LimitExceeded):
            list(guarded_fetch(mock(), VIEW, ZONE, Limits(max_seconds_per_zone=10), clock=lambda: next(readings)))

    def test_unexpected_item_type(self) -> None:
        class Odd(MockProvider):
            def fetch_zone(self, view: ViewRef, zone: ZoneRef):  # type: ignore[no-untyped-def]
                yield "not a record"

        with pytest.raises(ZoneError):
            list(guarded_fetch(Odd({"zones": ZONES}), VIEW, ZONE))

    def test_generator_is_closed_on_error(self) -> None:
        closed = []

        class Closing(MockProvider):
            def fetch_zone(self, view: ViewRef, zone: ZoneRef):  # type: ignore[no-untyped-def]
                try:
                    yield RawRecord("a.example.test.", "A", 1, "192.0.2.1")
                    yield RawRecord("b.example.test.", "A", 1, "192.0.2.2")
                finally:
                    closed.append(True)

        with pytest.raises(LimitExceeded):
            list(guarded_fetch(Closing({"zones": ZONES}), VIEW, ZONE, Limits(max_records_per_zone=1)))
        assert closed

    def test_limits_validated(self) -> None:
        with pytest.raises(ValueError, match="positive"):
            Limits(timeout=0)


class TestErrorsAndSecrets:
    def test_scrub(self) -> None:
        assert scrub("a secret-value-1 b", ["secret-value-1"]) == "a *** b"
        assert scrub("abc", ["abc"]) == "abc"  # too short to scrub safely
        assert scrub("xxsecret-value-12", ["secret-value-1", "secret-value-12"]) == "xx***"

    def test_error_message_scrubbed(self) -> None:
        assert TOKEN not in str(AuthError(f"bad {TOKEN}", secrets=[TOKEN]))

    def test_provider_error_helper_and_leak_mode(self) -> None:
        with pytest.raises(TransientError) as info:
            list(mock("leak_secret").fetch_zone(VIEW, ZONE))
        assert TOKEN not in str(info.value)

    def test_secret_wrapper(self) -> None:
        s = Secret("hunter2-hunter2")
        assert repr(s) == str(s) == f"{s}" == "***"
        assert s.reveal() == "hunter2-hunter2"
        assert bool(s)
        with pytest.raises(TypeError):
            pickle.dumps(s)

    def test_env_reference(self) -> None:
        assert resolve_secret_ref("env:X_SECRET", {"X_SECRET": "abcdef"}).reveal() == "abcdef"
        with pytest.raises(ConfigError):
            resolve_secret_ref("env:MISSING", {})
        with pytest.raises(ConfigError):
            resolve_secret_ref("env:EMPTY", {"EMPTY": ""})
        with pytest.raises(ConfigError):
            resolve_secret_ref("vault:x")
        with pytest.raises(ConfigError):
            resolve_secret_ref("nocolon")

    def test_env_reference_uses_process_environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("DNSINV_TEST_SECRET", "value-from-env")
        assert resolve_secret_ref("env:DNSINV_TEST_SECRET").reveal() == "value-from-env"

    def test_file_reference(self, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
        f = tmp_path / "s"
        f.write_text("file-secret-value\n")
        f.chmod(0o600)
        assert resolve_secret_ref(f"file:{f}").reveal() == "file-secret-value"
        f.chmod(0o644)
        with caplog.at_level(logging.WARNING):
            resolve_secret_ref(f"file:{f}")
        assert "world-readable" in caplog.text
        assert "file-secret-value" not in caplog.text

    def test_file_reference_rejections(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="absolute"):
            resolve_secret_ref("file:relative/path")
        with pytest.raises(ConfigError, match="cannot be opened"):
            resolve_secret_ref(f"file:{tmp_path / 'missing'}")
        with pytest.raises(ConfigError, match="regular"):
            resolve_secret_ref(f"file:{tmp_path}")
        big = tmp_path / "big"
        big.write_bytes(b"x" * (64 * 1024 + 1))
        with pytest.raises(ConfigError, match="64 KiB"):
            resolve_secret_ref(f"file:{big}")
        bad = tmp_path / "bad"
        bad.write_bytes(b"\xff\xfe\xfd")
        with pytest.raises(ConfigError, match="UTF-8"):
            resolve_secret_ref(f"file:{bad}")
        empty = tmp_path / "empty"
        empty.write_text("\n")
        with pytest.raises(ConfigError, match="empty"):
            resolve_secret_ref(f"file:{empty}")
        link = tmp_path / "link"
        real = tmp_path / "real"
        real.write_text("abcdef")
        os.symlink(real, link)
        with pytest.raises(ConfigError):
            resolve_secret_ref(f"file:{link}")  # symlinks are refused (O_NOFOLLOW)
        assert stat.S_ISREG(real.stat().st_mode)

    def test_logger_scrubs(self, caplog: pytest.LogCaptureFixture) -> None:
        provider = mock()
        with caplog.at_level(logging.DEBUG):
            provider.log.warning("using %s and %s", TOKEN, "other")
            provider.log.debug("plain %s", TOKEN)
        assert TOKEN not in caplog.text
        assert "other" in caplog.text
        provider.log.info("odd %d", "x", "y")  # noqa: PLE1205  # malformed format falls back to repr of args


class TestRegistry:
    def test_builtins_available(self) -> None:
        providers = available_providers(refresh=True)
        assert {"axfr", "file_import"} <= set(providers)
        assert get_provider("axfr").key == "axfr"
        with pytest.raises(KeyError):
            get_provider("nope")

    def test_incompatible_and_invalid_providers_are_refused(self, caplog: pytest.LogCaptureFixture) -> None:
        class Future(MockProvider):
            key = "future"
            api_version = 2

        class NoKey(MockProvider):
            key = ""

        class Dup(MockProvider):
            key = "axfr"

        found: dict[str, type[BaseProvider]] = {}
        with caplog.at_level(logging.WARNING):
            registry._accept("t1", Future, found)
            registry._accept("t2", NoKey, found)
            registry._accept("t3", object, found)
            registry._accept("t4", MockProvider, found)
            registry._accept("t5", MockProvider, found)  # same class again is fine
            registry._accept("t6", get_provider("axfr"), found)
            registry._accept("t7", Dup, found)
        assert set(found) == {"mock", "axfr"}
        assert "api_version 2" in caplog.text
        assert "already provided" in caplog.text

    def test_entry_points_are_loaded_and_failures_do_not_crash(self, monkeypatch: pytest.MonkeyPatch) -> None:
        class Plugin(MockProvider):
            key = "thirdparty"

        good = EntryPoint("thirdparty", "tests.unit.providers.test_framework:Plugin", registry.ENTRY_POINT_GROUP)
        bad = EntryPoint("broken", "no.such.module:Thing", registry.ENTRY_POINT_GROUP)
        monkeypatch.setattr(registry, "entry_points", lambda group: [good, bad])
        monkeypatch.setitem(globals(), "Plugin", Plugin)
        try:
            found = available_providers(refresh=True)
            assert "thirdparty" in found
            assert "axfr" in found
        finally:
            monkeypatch.undo()
            available_providers(refresh=True)

    def test_broken_builtin_does_not_crash(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setitem(registry._BUILTIN, "ghost", "no.such.module:Ghost")
        try:
            assert "axfr" in available_providers(refresh=True)
        finally:
            monkeypatch.undo()
            available_providers(refresh=True)


class TestBase:
    def test_defaults(self) -> None:
        provider = mock()
        assert [v.name for v in provider.list_views()] == ["default"]
        assert Capability.SERIAL in provider.capabilities
        assert repr(provider) == "<MockProvider key='mock'>"
        assert isinstance(provider._error(ProviderError, f"x {TOKEN}"), ProviderError)
        assert TOKEN not in str(provider._error(ProviderError, f"x {TOKEN}"))

    def test_mock_unknown_zone(self) -> None:
        with pytest.raises(ZoneError):
            mock().zone_serial(VIEW, ZoneRef("other.example.test."))
        with pytest.raises(ZoneError):
            list(mock().fetch_zone(VIEW, ZoneRef("other.example.test.")))
