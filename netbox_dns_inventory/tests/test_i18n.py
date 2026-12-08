"""The Turkish catalog must be complete, and it must contain every translatable string of the source.

CI fails when

* the source has a translatable string (``gettext``, ``gettext_lazy``, ``{% trans %}``, ...) that the catalog lacks,
* an entry is empty (any plural form), fuzzy or placeholders differ from the source,
* the catalog contains an entry no source string uses (obsolete entries hide mistakes), or
* ``msgfmt --check`` rejects the catalog.

The extraction runs Django's ``makemessages`` on a scratch copy of the package (needs GNU gettext). Without the tools
the extraction tests are skipped locally and fail when the ``CI`` environment variable is set.
"""

import gettext
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest import SkipTest

from django.test import SimpleTestCase

from .i18n_extract import CATALOG, Entry, parse_po, placeholders, source_entries

GETTEXT_TOOLS = ("xgettext", "msguniq", "msgmerge", "msgattrib", "msgfmt")


def require_gettext() -> None:
    missing = [tool for tool in GETTEXT_TOOLS if shutil.which(tool) is None]
    if not missing:
        return
    message = f"GNU gettext tools missing: {', '.join(missing)}"
    if os.environ.get("CI"):
        raise AssertionError(message + " (install the 'gettext' package in the CI job)")
    raise SkipTest(message)


def label(entry: Entry) -> str:
    return f"{entry.msgctxt + ': ' if entry.msgctxt else ''}{entry.msgid[:100]!r}"


class TurkishCatalogTest(SimpleTestCase):
    """Properties of the catalog itself (no gettext tools needed)."""

    def setUp(self) -> None:
        self.text = CATALOG.read_text(encoding="utf-8")
        self.entries = parse_po(self.text)

    def test_catalog_exists(self) -> None:
        self.assertTrue(CATALOG.exists())
        self.assertGreater(len(self.entries), 100)

    def test_no_fuzzy_entries(self) -> None:
        self.assertNotIn("#, fuzzy", self.text)
        self.assertEqual([label(e) for e in self.entries if e.fuzzy], [])

    def test_no_obsolete_entries(self) -> None:
        self.assertEqual([label(e) for e in self.entries if e.obsolete], [])

    def test_every_message_is_translated(self) -> None:
        self.assertEqual([label(e) for e in self.entries if not e.translated], [])

    def test_no_duplicate_entries(self) -> None:
        keys = [e.key for e in self.entries]
        self.assertEqual(len(keys), len(set(keys)))

    def test_placeholders_are_preserved(self) -> None:
        for entry in self.entries:
            forms = entry.msgstr
            for form in forms:
                self.assertEqual(placeholders(entry.msgid), placeholders(form), label(entry))

    def test_msgfmt_check(self) -> None:
        require_gettext()
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(  # noqa: S603 - fixed arguments, no shell
                [
                    shutil.which("msgfmt") or "msgfmt",
                    "--check",
                    "--check-format",
                    "-o",
                    str(Path(tmp) / "out.mo"),
                    str(CATALOG),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_compiled_catalog_is_shipped_and_current(self) -> None:
        """django.mo is committed (NetBox's compilemessages does not reach site-packages) and matches django.po."""
        compiled = CATALOG.with_suffix(".mo")
        self.assertTrue(compiled.exists(), "run: msgfmt -o django.mo django.po")
        require_gettext()
        with tempfile.TemporaryDirectory() as tmp:
            fresh = Path(tmp) / "fresh.mo"
            subprocess.run(  # noqa: S603 - fixed arguments, no shell
                [shutil.which("msgfmt") or "msgfmt", "-o", str(fresh), str(CATALOG)],
                capture_output=True,
                check=True,
            )
            expected = mo_messages(fresh)
        self.assertEqual(mo_messages(compiled), expected, "django.mo is stale: run msgfmt -o django.mo django.po")


def mo_messages(path: Path) -> dict[object, str]:
    """The messages of a compiled catalog (the header entry included)."""
    with path.open("rb") as handle:
        catalog: dict[object, str] = dict(gettext.GNUTranslations(handle)._catalog)
    return catalog


class CatalogMatchesSourceTest(SimpleTestCase):
    """The catalog and the strings extracted from the source are the same set."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        require_gettext()
        cls.source = source_entries()
        cls.catalog = parse_po(CATALOG.read_text(encoding="utf-8"))

    def test_extraction_found_strings(self) -> None:
        self.assertGreater(len(self.source), 100)

    def test_every_source_string_is_in_the_catalog(self) -> None:
        known = {e.key for e in self.catalog}
        missing = sorted(label(e) for e in self.source if e.key not in known)
        self.assertEqual(missing, [], "untranslated source strings (add them to django.po)")

    def test_catalog_has_no_unused_entries(self) -> None:
        used = {e.key for e in self.source}
        unused = sorted(label(e) for e in self.catalog if e.key not in used)
        self.assertEqual(unused, [], "catalog entries that no source string uses (remove them)")

    def test_plural_forms_match(self) -> None:
        by_key = {e.key: e for e in self.catalog}
        for entry in self.source:
            other = by_key.get(entry.key)
            if other is not None and entry.plural:
                self.assertEqual(len(other.msgstr), 2, label(entry))
