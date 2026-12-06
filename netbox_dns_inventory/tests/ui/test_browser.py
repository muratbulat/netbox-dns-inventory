"""Browser tests (Gate 5): DNS tabs and VIP badges in English and Turkish, light and dark mode.

Opt-in. They need Playwright for Python, an installed Chromium and ``DNSINV_UI_TESTS=1``; without any of these the
tests are skipped. They run against Django's live server and the *test* database: the tests create their own
superuser and data and never touch a running NetBox.

    DNSINV_UI_TESTS=1 DJANGO_ALLOW_ASYNC_UNSAFE=true manage.py test netbox_dns_inventory.tests.ui

Screenshots go to ``$DNSINV_UI_SHOTS`` (default: ``dnsinv-ui-shots`` in the system temporary directory), never into
the repository. Only documentation-reserved names and addresses are used.

Accessibility: axe-core is not available offline, so the checks here are a deliberate subset (see
``assert_basic_accessibility``): visible text on every badge, ``alt`` on images, a caption on every table, a name on
every link, and the WCAG 1.4.3 contrast ratio (4.5:1) of the VIP and association badges as computed by the browser.
"""

from __future__ import annotations

import os
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any

from django.conf import settings
from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from django.test import Client
from django.urls import reverse
from users.models import User

from netbox_dns_inventory.correlation.run import correlate_one_zone
from netbox_dns_inventory.models import DNSRRset, LoadBalancer, LoadBalancerMember, LoadBalancerVIP
from netbox_dns_inventory.tests.correlation.base import CorrelationFixtures
from netbox_dns_inventory.tests.helpers import NOW
from netbox_dns_inventory.tests.i18n_support import ensure_turkish_catalog

try:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright

    HAVE_PLAYWRIGHT = True
except ImportError:  # CI does not install Playwright
    HAVE_PLAYWRIGHT = False

ENABLED = os.environ.get("DNSINV_UI_TESTS") == "1"
SHOTS = Path(os.environ.get("DNSINV_UI_SHOTS", str(Path(tempfile.gettempdir()) / "dnsinv-ui-shots")))
PASSWORD = "ui-test-password-1"  # noqa: S105 - synthetic, test database only
MIN_CONTRAST = 4.5
# Every badge the plugin renders on a page.
BADGES = "[data-dnsinv-vip], [data-dnsinv-state], [data-dnsinv-status], [data-dnsinv-panel] .badge, [data-dnsinv-group] .badge"

LANGUAGES = {
    "en": {"vip": "VIP haproxy-1 (HAProxy)", "via": "via VIP haproxy-1 (HAProxy)", "cname": "via CNAME"},
    "tr": {
        "vip": "VIP haproxy-1 (HAProxy)",
        "via": "VIP üzerinden haproxy-1 (HAProxy)",
        "cname": "CNAME üzerinden",
    },
}
MODES = ("light", "dark")


def _channels(css_color: str) -> tuple[float, float, float, float]:
    numbers = [float(n) for n in re.findall(r"[\d.]+", css_color)]
    if len(numbers) < 3:
        raise ValueError(f"unsupported colour {css_color!r}")
    alpha = numbers[3] if len(numbers) > 3 else 1.0
    if css_color.startswith("color(srgb"):  # CSS Color 4 form that browsers use for wide-gamut results: 0..1 channels
        numbers[:3] = [n * 255 for n in numbers[:3]]
    return numbers[0], numbers[1], numbers[2], alpha


def _luminance(rgb: tuple[float, float, float]) -> float:
    def channel(value: float) -> float:
        c = value / 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (channel(v) for v in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(foreground: str, background: str, canvas: str = "rgb(255, 255, 255)") -> float:
    """WCAG contrast ratio of two CSS colours; a translucent background is composited over ``canvas``."""
    fr, fg, fb, _fa = _channels(foreground)
    br, bg, bb, ba = _channels(background)
    cr, cg, cb, _ca = _channels(canvas)
    mixed = (br * ba + cr * (1 - ba), bg * ba + cg * (1 - ba), bb * ba + cb * (1 - ba))
    lighter, darker = sorted((_luminance((fr, fg, fb)), _luminance(mixed)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


@unittest.skipUnless(ENABLED, "set DNSINV_UI_TESTS=1 to run the browser tests")
@unittest.skipUnless(HAVE_PLAYWRIGHT, "Playwright for Python is not installed")
class BrowserTests(CorrelationFixtures, StaticLiveServerTestCase):
    """Tabs and badges as a user sees them. One browser per class, one context per language and colour mode."""

    playwright: Any = None
    browser: Any = None

    @classmethod
    def setUpClass(cls) -> None:
        os.environ["DJANGO_ALLOW_ASYNC_UNSAFE"] = "true"  # Playwright's sync API runs an event loop in this thread
        super().setUpClass()
        try:
            cls.playwright = sync_playwright().start()
            cls.browser = cls.playwright.chromium.launch()
        except PlaywrightError as exc:  # browser not downloaded
            if cls.playwright is not None:
                cls.playwright.stop()
            super().tearDownClass()
            raise unittest.SkipTest(f"Chromium is not available for Playwright: {exc}") from exc
        SHOTS.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.browser is not None:
            cls.browser.close()
        if cls.playwright is not None:
            cls.playwright.stop()
        super().tearDownClass()

    # -- data -----------------------------------------------------------------------------------------------------
    def setUp(self) -> None:
        super().setUp()
        self.admin = User.objects.create_superuser(username="ui-admin", email="ui-admin@example.com", password=PASSWORD)
        self.v = self.view(name="internal.internal.example")
        self.z = self.zone(self.v)
        self.src = self.source(self.v)
        self.vms = [self.vm(f"web-{n}", f"10.1.0.{n}/24")[0] for n in (1, 2, 3)]
        lb = LoadBalancer.objects.create(name="haproxy-1", kind="haproxy")
        self.vip = LoadBalancerVIP.objects.create(
            load_balancer=lb, ip_address=self.ip("192.0.2.10/24"), name="web", protocol="tcp", port=443
        )
        from django.contrib.contenttypes.models import ContentType  # noqa: PLC0415

        for vm in self.vms:
            LoadBalancerMember.objects.create(
                vip=self.vip,
                target_object_type=ContentType.objects.get_for_model(type(vm)),
                target_object_id=vm.pk,
                port=8443,
            )
        self.record(self.z, "app.example.com.", "CNAME", "lb.example.com.", source=self.src)
        self.record(self.z, "lb.example.com.", "A", "192.0.2.10", source=self.src)
        self.record(self.z, "direct.example.com.", "A", "10.1.0.1", source=self.src)
        correlate_one_zone(self.z, now=NOW)
        self.rrset_app = DNSRRset.objects.get(zone=self.z, fqdn_ci="app.example.com.")

    # -- browser helpers ------------------------------------------------------------------------------------------
    def context(self, language: str, mode: str) -> Any:
        """A browser context logged in as the test superuser, with the language cookie NetBox uses and the colour mode
        NetBox keeps in local storage."""
        client = Client()
        client.force_login(self.admin)
        context = self.browser.new_context(locale=language, viewport={"width": 1366, "height": 900})
        context.add_cookies(
            [
                {
                    "name": settings.SESSION_COOKIE_NAME,
                    "value": client.cookies[settings.SESSION_COOKIE_NAME].value,
                    "url": self.live_server_url,
                },
                {"name": settings.LANGUAGE_COOKIE_NAME, "value": language, "url": self.live_server_url},
            ]
        )
        context.add_init_script(f"window.localStorage.setItem('netbox-color-mode', '{mode}');")
        return context

    def open(self, context: Any, path: str) -> Any:
        page = context.new_page()
        response = page.goto(self.live_server_url + path)
        self.assertEqual(response.status, 200, path)
        page.wait_for_load_state("load")
        return page

    def shot(self, page: Any, name: str, language: str, mode: str) -> None:
        page.screenshot(path=str(SHOTS / f"{name}-{language}-{mode}.png"), full_page=True)

    def assert_mode(self, page: Any, mode: str) -> None:
        self.assertEqual(page.evaluate("document.documentElement.getAttribute('data-bs-theme')"), mode)

    def assert_basic_accessibility(self, page: Any) -> None:
        """The checks axe-core would be used for, as far as they can be done without it (see the module docstring)."""
        problems = page.evaluate(
            """() => {
              const out = [];
              const text = (el) => (el.textContent || '').trim();
              document.querySelectorAll('.badge').forEach((el) => {
                if (!text(el) && !el.getAttribute('aria-label')) out.push('badge without text');
              });
              document.querySelectorAll('[data-dnsinv-vip]').forEach((el) => {
                if (!text(el) || !el.getAttribute('title')) out.push('VIP badge without text or title');
              });
              document.querySelectorAll('img').forEach((el) => {
                if (!el.hasAttribute('alt')) out.push('img without alt: ' + el.getAttribute('src'));
              });
              document.querySelectorAll('[data-dnsinv-panel] table').forEach((el) => {
                if (!el.querySelector('caption')) out.push('plugin table without caption');
              });
              document.querySelectorAll('[data-dnsinv-panel] th').forEach((el) => {
                if (!el.getAttribute('scope')) out.push('th without scope');
              });
              document.querySelectorAll('.page-body a[href]').forEach((el) => {
                if (!text(el) && !el.getAttribute('aria-label') && !el.querySelector('img[alt]')
                    && !el.getAttribute('title')) out.push('link without name: ' + el.getAttribute('href'));
              });
              return out;
            }"""
        )
        self.assertEqual(problems, [])

    def assert_badge_contrast(self, page: Any, selector: str) -> None:
        """WCAG 1.4.3: text of the matching elements against their effective background, as computed by the browser."""
        pairs = page.eval_on_selector_all(
            selector,
            """els => els.map((e) => {
              let node = e, bg = 'rgba(0, 0, 0, 0)';
              while (node) {
                const c = getComputedStyle(node).backgroundColor;
                if (!/rgba\\(.*,\\s*0\\)$/.test(c) && c !== 'transparent') { bg = c; break; }
                node = node.parentElement;
              }
              return [e.textContent.trim().slice(0, 40), getComputedStyle(e).color, bg];
            })""",
        )
        self.assertTrue(pairs, f"no element matches {selector}")
        for text, color, background in pairs:
            ratio = contrast_ratio(color, background if _channels(background)[3] else "rgb(255, 255, 255)")
            self.assertGreaterEqual(ratio, MIN_CONTRAST, f"{selector}: {text!r} {color} on {background} = {ratio:.2f}")

    def tab_label_visible(self, page: Any) -> bool:
        return bool(page.locator(".nav-tabs a.nav-link", has_text="DNS").count())

    # -- tests ----------------------------------------------------------------------------------------------------
    def test_ip_dns_tab_with_vip_badge(self) -> None:
        if not ensure_turkish_catalog():
            self.skipTest("msgfmt is not available to compile the Turkish catalog")
        path = reverse("ipam:ipaddress_dns", kwargs={"pk": self.vip.ip_address_id})
        for language, texts in LANGUAGES.items():
            for mode in MODES:
                with self.subTest(language=language, mode=mode):
                    context = self.context(language, mode)
                    page = self.open(context, path)
                    self.assert_mode(page, mode)
                    self.assertTrue(self.tab_label_visible(page))
                    badge = page.locator("[data-dnsinv-vip]").first
                    self.assertIn(texts["vip"], badge.inner_text())
                    self.assertTrue(page.locator("text=lb.example.com.").count() >= 1)
                    for n in (1, 2, 3):
                        self.assertTrue(page.locator(f"text=web-{n}").count() >= 1, f"member web-{n}")
                    self.assert_badge_contrast(page, BADGES)
                    self.assert_basic_accessibility(page)
                    self.shot(page, "ip-tab", language, mode)
                    context.close()

    def test_vm_tab_via_vip(self) -> None:
        if not ensure_turkish_catalog():
            self.skipTest("msgfmt is not available to compile the Turkish catalog")
        path = reverse("virtualization:virtualmachine_dns", kwargs={"pk": self.vms[1].pk})
        for language, texts in LANGUAGES.items():
            for mode in MODES:
                with self.subTest(language=language, mode=mode):
                    context = self.context(language, mode)
                    page = self.open(context, path)
                    self.assert_mode(page, mode)
                    self.assertIn(
                        texts["via"], page.locator("[data-dnsinv-group] [data-dnsinv-vip]").first.inner_text()
                    )
                    self.assertTrue(page.locator("text=app.example.com.").count() >= 1)
                    self.assert_badge_contrast(page, BADGES)
                    self.assert_basic_accessibility(page)
                    self.shot(page, "vm-tab", language, mode)
                    context.close()

    def test_record_set_list_badges_and_resolution_chain(self) -> None:
        if not ensure_turkish_catalog():
            self.skipTest("msgfmt is not available to compile the Turkish catalog")
        list_path = reverse("plugins:netbox_dns_inventory:dnsrrset_list")
        for language, texts in LANGUAGES.items():
            for mode in MODES:
                with self.subTest(language=language, mode=mode):
                    context = self.context(language, mode)
                    page = self.open(context, list_path)
                    self.assert_mode(page, mode)
                    cell_texts = page.locator("[data-dnsinv-vip]").all_inner_texts()
                    self.assertTrue(any(texts["vip"] in t and texts["cname"] in t for t in cell_texts), cell_texts)
                    self.assertTrue(any(texts["vip"] in t and texts["cname"] not in t for t in cell_texts), cell_texts)
                    self.assert_badge_contrast(page, BADGES)
                    self.assert_basic_accessibility(page)
                    self.shot(page, "rrset-list", language, mode)

                    detail = self.open(context, self.rrset_app.get_absolute_url())
                    panel = detail.locator('[data-dnsinv-panel="resolution"]')
                    self.assertEqual(panel.count(), 1)
                    self.assertIn("lb.example.com.", panel.inner_text())
                    self.assertIn("192.0.2.10", panel.inner_text())
                    self.assertTrue(panel.locator("[data-dnsinv-vip]").count() >= 1)
                    for n in (1, 2, 3):
                        self.assertIn(f"web-{n}", panel.inner_text())
                    self.assertEqual(
                        panel.locator("[data-dnsinv-status]").first.get_attribute("data-dnsinv-status"), "resolved"
                    )
                    self.assert_basic_accessibility(detail)
                    self.shot(detail, "rrset-detail", language, mode)
                    context.close()

    def test_page_without_dns_data_has_no_dns_tab_for_ordinary_users(self) -> None:
        """A user who may view IP addresses but not DNS records sees no DNS tab in the browser either (A15)."""
        from core.models import ObjectType  # noqa: PLC0415
        from users.models import ObjectPermission  # noqa: PLC0415

        user = User.objects.create_user(username="ui-reader", password=PASSWORD)
        permission = ObjectPermission.objects.create(name="ui-reader-ip", actions=["view"])
        permission.object_types.add(ObjectType.objects.get(app_label="ipam", model="ipaddress"))
        permission.users.add(user)
        client = Client()
        client.force_login(user)
        context = self.browser.new_context()
        context.add_cookies(
            [
                {
                    "name": settings.SESSION_COOKIE_NAME,
                    "value": client.cookies[settings.SESSION_COOKIE_NAME].value,
                    "url": self.live_server_url,
                }
            ]
        )
        page = self.open(context, self.vip.ip_address.get_absolute_url())
        self.assertFalse(self.tab_label_visible(page))
        self.assertEqual(page.locator("[data-dnsinv-vip]").count(), 0)
        context.close()

    # -- topology (Phase 7) ---------------------------------------------------------------------------------------
    def topology_path(self, depth: int) -> str:
        return reverse("ipam:ipaddress_topology", kwargs={"pk": self.vip.ip_address_id}) + f"?depth={depth}"

    def wait_for_graph(self, page: Any) -> None:
        page.wait_for_selector("#dnsinv-graph[data-dnsinv-ready='1']")
        page.wait_for_function("window.dnsinvTopology && window.dnsinvTopology.cy.nodes().length > 0")

    def test_topology_tab_renders_canvas_and_table(self) -> None:
        if not ensure_turkish_catalog():
            self.skipTest("msgfmt is not available to compile the Turkish catalog")
        headings = {"en": "Topology", "tr": "Topoloji"}
        backgrounds = {}
        for language in LANGUAGES:
            for mode in MODES:
                with self.subTest(language=language, mode=mode):
                    context = self.context(language, mode)
                    page = self.open(context, self.topology_path(2))
                    self.assert_mode(page, mode)
                    self.wait_for_graph(page)
                    self.assertIn(
                        headings[language], page.locator('[data-dnsinv-panel="topology"] h2').first.inner_text()
                    )
                    self.assertTrue(page.locator(".nav-tabs a.nav-link", has_text=headings[language]).count() >= 1)
                    # Canvas is drawn and hidden from assistive technology; the table is always there.
                    self.assertEqual(page.locator("#dnsinv-graph").get_attribute("aria-hidden"), "true")
                    self.assertTrue(page.locator("#dnsinv-graph canvas").count() >= 1)
                    self.assertTrue(page.evaluate("window.dnsinvTopology.cy.nodes().length") >= 4)
                    rows = page.locator("#dnsinv-nodes tbody tr")
                    self.assertEqual(rows.count(), page.evaluate("window.dnsinvTopology.cy.nodes().length"))
                    self.assertEqual(
                        page.locator("#dnsinv-edges tbody tr").count(),
                        page.evaluate("window.dnsinvTopology.cy.edges().length"),
                    )
                    self.assertIn("lb.example.com.", page.locator("#dnsinv-nodes").inner_text())
                    self.assertTrue(page.locator("#dnsinv-nodes caption").count() == 1)
                    self.assertTrue(page.locator("[data-dnsinv-legend] li").count() >= 6)
                    # The canvas follows the theme: colours come from NetBox's variables.
                    backgrounds[(language, mode)] = page.evaluate(
                        "getComputedStyle(document.getElementById('dnsinv-graph')).backgroundColor"
                    )
                    self.assert_badge_contrast(page, "[data-dnsinv-vip]")
                    self.assert_badge_contrast(page, "#dnsinv-nodes tbody th a")
                    self.assert_basic_accessibility(page)
                    self.shot(page, "topology", language, mode)
                    context.close()
        for language in LANGUAGES:
            self.assertNotEqual(backgrounds[(language, "light")], backgrounds[(language, "dark")])

    def test_topology_has_no_inline_script_of_its_own_and_loads_only_local_assets(self) -> None:
        context = self.context("en", "light")
        requests: list[str] = []
        context.on("request", lambda request: requests.append(request.url))
        page = self.open(context, self.topology_path(1))
        self.wait_for_graph(page)
        self.assertTrue(
            all(url.startswith(self.live_server_url) or url.startswith("data:") for url in requests), requests
        )
        scripts = page.evaluate("Array.from(document.querySelectorAll('script:not([src])')).map(s => [s.type, s.id])")
        self.assertIn(["application/json", "dnsinv-topology-data"], scripts)
        context.close()

    def test_topology_expand_on_click_and_keyboard(self) -> None:
        context = self.context("en", "light")
        path = reverse("plugins:netbox_dns_inventory:dnsrrset_topology", kwargs={"pk": self.rrset_app.pk}) + "?depth=1"
        page = self.open(context, path)
        self.wait_for_graph(page)
        self.assertEqual(page.evaluate("window.dnsinvTopology.cy.nodes().length"), 2)  # app, lb
        self.assertEqual(page.locator("#dnsinv-nodes tbody tr").count(), 2)
        lb_id = f"rrset:{DNSRRset.objects.get(zone=self.z, fqdn_ci='lb.example.com.').pk}"

        # Click the node on the canvas: its neighbours (the IP address) are added to canvas and table.
        point = page.evaluate(
            """(id) => { const n = window.dnsinvTopology.cy.getElementById(id);
                         const box = document.getElementById('dnsinv-graph').getBoundingClientRect();
                         const p = n.renderedPosition(); return [box.left + p.x, box.top + p.y]; }""",
            lb_id,
        )
        page.mouse.click(point[0], point[1])
        page.wait_for_function("window.dnsinvTopology.cy.nodes().length > 2")
        self.assertTrue(page.locator("#dnsinv-nodes tbody tr", has_text="192.0.2.10").count() >= 1)
        self.assertIn("added", page.locator("#dnsinv-topology-status").inner_text())

        # Keyboard: focus the Expand button of the VIP row in the table and press Enter.
        vip_row = page.locator(f'#dnsinv-nodes tbody tr[data-node-id="lb_vip:{self.vip.pk}"]')
        if vip_row.count() == 0:
            ip_button = page.locator(f'[data-dnsinv-expand="ipaddress:{self.vip.ip_address_id}"]')
            ip_button.focus()
            page.keyboard.press("Enter")
            page.wait_for_selector(f'#dnsinv-nodes tbody tr[data-node-id="lb_vip:{self.vip.pk}"]')
        vip_button = page.locator(f'[data-dnsinv-expand="lb_vip:{self.vip.pk}"]')
        self.assertTrue(vip_button.get_attribute("aria-label").startswith("Expand "))
        vip_button.focus()
        page.keyboard.press("Enter")
        page.wait_for_selector('#dnsinv-nodes tbody tr[data-node-id^="vm:"]')
        for n in (1, 2, 3):
            self.assertTrue(page.locator("#dnsinv-nodes tbody th", has_text=f"web-{n}").count() >= 1)
        self.assertTrue(page.locator("#dnsinv-nodes [data-dnsinv-vip]").count() >= 1)  # the standard VIP badge
        self.assertEqual(
            page.locator("#dnsinv-nodes tbody tr").count(), page.evaluate("window.dnsinvTopology.cy.nodes().length")
        )
        self.assertEqual(
            page.locator("#dnsinv-edges tbody tr").count(), page.evaluate("window.dnsinvTopology.cy.edges().length")
        )
        self.assert_basic_accessibility(page)
        self.shot(page, "topology-expanded", "en", "light")
        context.close()
