"""Providers written against the first documented signature (api_version 1) keep working (Gate 7 N3)."""

from collections.abc import Iterator, Mapping, Sequence
from typing import Any, ClassVar
from unittest import mock

from django.test import TestCase

from netbox_dns_inventory.providers.base import (
    BaseProvider,
    Capability,
    ConnectionResult,
    RawRecord,
    ViewRef,
    ZoneComplete,
    ZoneRef,
    accepts_keyword,
)
from netbox_dns_inventory.sync.engine import build_provider
from netbox_dns_inventory.sync.settings import SyncSettings

from .helpers import make_source


class OldStyleProvider(BaseProvider):
    """Constructor and check_source_config exactly as documented before ``operator`` existed."""

    key: ClassVar[str] = "oldstyle"
    capabilities: ClassVar[Capability] = Capability.RECORD_ENUMERATION

    def __init__(
        self,
        config: Mapping[str, Any],
        secrets: Any = None,
        *,
        limits: Any = None,
        logger: Any = None,
        target_policy: Any = None,
    ) -> None:
        super().__init__(config, secrets, limits=limits, logger=logger, target_policy=target_policy)

    @classmethod
    def check_source_config(  # type: ignore[override]
        cls, config: Mapping[str, Any], *, secret_supplied: bool, import_roots: Sequence[str] = ()
    ) -> list[str]:
        return []

    def validate_config(self) -> list[str]:
        return []

    def test_connection(self) -> ConnectionResult:
        return ConnectionResult(ok=True, message="ok")

    def fetch_zone(self, view: ViewRef, zone: ZoneRef) -> Iterator[RawRecord | ZoneComplete]:
        yield ZoneComplete(serial=None, count=0)


class KwargsProvider(OldStyleProvider):
    key: ClassVar[str] = "kwargsstyle"

    def __init__(self, config: Mapping[str, Any], secrets: Any = None, **kwargs: Any) -> None:
        super().__init__(config, secrets)
        self.received = kwargs


class ProviderCompatibilityTest(TestCase):
    def test_accepts_keyword(self) -> None:
        self.assertFalse(accepts_keyword(OldStyleProvider, "operator"))
        self.assertFalse(accepts_keyword(OldStyleProvider.check_source_config, "operator"))
        self.assertTrue(accepts_keyword(KwargsProvider, "operator"))
        self.assertTrue(accepts_keyword(BaseProvider, "operator"))
        self.assertTrue(accepts_keyword(BaseProvider.check_source_config, "operator"))

    def test_engine_builds_an_old_style_provider(self) -> None:
        source = make_source()
        with mock.patch("netbox_dns_inventory.sync.engine.get_provider", return_value=OldStyleProvider):
            provider = build_provider(source, SyncSettings())
        self.assertIsInstance(provider, OldStyleProvider)

    def test_engine_passes_operator_to_a_provider_that_takes_keywords(self) -> None:
        source = make_source()
        with mock.patch("netbox_dns_inventory.sync.engine.get_provider", return_value=KwargsProvider):
            provider = build_provider(source, SyncSettings())
        self.assertIn("operator", provider.received)

    def test_saving_a_source_checks_an_old_style_provider(self) -> None:
        source = make_source(provider="oldstyle")
        with mock.patch(
            "netbox_dns_inventory.providers.registry.available_providers", return_value={"oldstyle": OldStyleProvider}
        ):
            source.clean()  # no TypeError
