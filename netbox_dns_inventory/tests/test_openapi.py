"""The OpenAPI schema NetBox generates must validate and the plugin must add no schema warnings or errors.

Warnings that originate in NetBox core or in other installed plugins are filtered: a warning counts as the plugin's
when its context (``[ViewSet > Serializer]``) names a class defined in ``netbox_dns_inventory.api`` or the message
mentions the plugin package.
"""

import contextlib
import inspect
import io
import json
import re
from typing import Any

from django.test import SimpleTestCase, TestCase
from django.urls import include, path
from drf_spectacular.generators import SchemaGenerator
from drf_spectacular.validation import validate_schema

from netbox_dns_inventory.api import serializers, views
from netbox_dns_inventory.api import urls as api_urls

PLUGIN_PATH_PREFIX = "/api/plugins/dns-inventory/"
DIAGNOSTIC = re.compile(r"^(?P<where>.*?)(?P<level>Warning|Error) \[(?P<context>[^\]]*)\]: (?P<message>.*)$")


def plugin_class_names() -> set[str]:
    names: set[str] = set()
    for module in (views, serializers):
        for name, obj in inspect.getmembers(module, inspect.isclass):
            if obj.__module__.startswith("netbox_dns_inventory"):
                names.add(name)
    return names


def split_diagnostics(stderr: str) -> tuple[list[str], list[str]]:
    """Return (plugin diagnostics, other diagnostics) of a drf-spectacular run."""
    owned = plugin_class_names()
    ours: list[str] = []
    others: list[str] = []
    for line in stderr.splitlines():
        found = DIAGNOSTIC.match(line)
        if not found:
            continue
        parts = {part.strip() for part in re.split(r">|,", found["context"])}
        mine = "netbox_dns_inventory" in line or bool(parts & owned)
        (ours if mine else others).append(line)
    return ours, others


class OpenAPISchemaTest(TestCase):  # database access: serializers are resolved through the views' querysets
    schema: dict[str, Any]
    ours: list[str]
    others: list[str]

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        stderr = io.StringIO()
        # Only the plugin's routes: NetBox's own schema generation is exercised by the CI step "OpenAPI schema"
        # (``manage.py spectacular --validate``), which covers the complete document.
        patterns = [path("api/plugins/dns-inventory/", include((api_urls.urlpatterns, api_urls.app_name)))]
        with contextlib.redirect_stderr(stderr):
            schema = SchemaGenerator(patterns=patterns).get_schema(request=None, public=True)
        validate_schema(schema)  # raises when the document is not valid OpenAPI 3
        cls.schema = json.loads(json.dumps(schema, default=str))
        cls.ours, cls.others = split_diagnostics(stderr.getvalue())

    def test_plugin_adds_no_warnings_or_errors(self) -> None:
        self.assertEqual(self.ours, [], "\n".join(self.ours))

    def test_plugin_endpoints_are_documented(self) -> None:
        paths = [path for path in self.schema["paths"] if path.startswith(PLUGIN_PATH_PREFIX)]
        self.assertGreater(len(paths), 20)
        for expected in ("sources/", "records/", "findings/", "reports/unused/", "load-balancers/"):
            self.assertIn(PLUGIN_PATH_PREFIX + expected, self.schema["paths"])

    def test_actions_are_documented(self) -> None:
        paths = self.schema["paths"]
        for action in ("sources/{id}/sync/", "sync-runs/{id}/approve/", "findings/{id}/keep/"):
            self.assertIn("post", paths[PLUGIN_PATH_PREFIX + action])


class DiagnosticFilterTest(SimpleTestCase):
    """The filter keeps plugin diagnostics and drops other apps' ones."""

    def test_split(self) -> None:
        sample = "\n".join(
            [
                "/x/users/api/serializers_/owners.py:23: Warning [OwnerViewSet > OwnerSerializer]: collision",
                "/x/netbox_dns_inventory/api/views.py:5: Error [DNSSourceViewSet > DNSSourceSerializer]: boom",
                "/x/other.py:1: Warning [DNSFindingViewSet]: unable to guess serializer",
                "Schema generation summary:",
            ]
        )
        ours, others = split_diagnostics(sample)
        self.assertEqual(len(ours), 2)
        self.assertEqual(len(others), 1)
