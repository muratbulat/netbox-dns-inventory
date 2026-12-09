"""Smoke tests for plugin registration (Phase 0 skeleton)."""

from django.apps import apps
from django.test import override_settings
from django.urls import reverse
from netbox.registry import registry
from utilities.testing import TestCase

from netbox_dns_inventory import DNSInventoryConfig, __version__


class PluginConfigTest(TestCase):
    def test_app_registered(self) -> None:
        self.assertTrue(apps.is_installed("netbox_dns_inventory"))

    def test_version_window(self) -> None:
        self.assertEqual(DNSInventoryConfig.min_version, "4.7.0")
        self.assertEqual(DNSInventoryConfig.max_version, "4.7.99")
        self.assertEqual(DNSInventoryConfig.version, __version__)

    def test_base_url(self) -> None:
        self.assertEqual(reverse("plugins:netbox_dns_inventory:home"), "/plugins/dns-inventory/")

    def test_menu_registered(self) -> None:
        labels = [str(menu.label) for menu in registry["plugins"]["menus"]]
        self.assertIn("DNS Inventory", labels)

    def test_api_root_registered(self) -> None:
        self.assertEqual(reverse("plugins-api:netbox_dns_inventory-api:api-root"), "/api/plugins/dns-inventory/")


class HomeViewTest(TestCase):
    @override_settings(LOGIN_REQUIRED=True)
    def test_anonymous_redirected(self) -> None:
        self.client.logout()
        response = self.client.get(reverse("plugins:netbox_dns_inventory:home"))
        self.assertEqual(response.status_code, 302)

    def test_authenticated_ok(self) -> None:
        response = self.client.get(reverse("plugins:netbox_dns_inventory:home"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "DNS Inventory")


class BuiltinProvidersTest(TestCase):
    """A standard installation (no extras) provides every built-in DNS provider, including its libraries."""

    def test_builtin_providers_are_registered(self) -> None:
        from netbox_dns_inventory.providers.registry import available_providers  # noqa: PLC0415

        self.assertLessEqual({"axfr", "file_import", "windows_dns"}, set(available_providers(refresh=True)))

    def test_windows_provider_library_is_a_regular_dependency(self) -> None:
        from importlib.metadata import requires  # noqa: PLC0415

        from netbox_dns_inventory.providers.winrm_runner import load_pypsrp  # noqa: PLC0415

        requirements = requires("netbox-dns-inventory") or []
        pypsrp = [r for r in requirements if r.replace(" ", "").startswith("pypsrp")]
        self.assertEqual(len(pypsrp), 1, requirements)
        self.assertNotIn("extra ==", pypsrp[0])
        self.assertTrue(callable(load_pypsrp().WSMan))
