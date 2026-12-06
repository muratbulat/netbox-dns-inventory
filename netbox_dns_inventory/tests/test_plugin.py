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
