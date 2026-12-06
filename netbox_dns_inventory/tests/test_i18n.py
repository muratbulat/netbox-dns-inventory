"""The Turkish catalog must be complete: no empty and no fuzzy entries."""

import re
from pathlib import Path

from django.test import SimpleTestCase

CATALOG = Path(__file__).resolve().parent.parent / "locale" / "tr" / "LC_MESSAGES" / "django.po"


class TurkishCatalogTest(SimpleTestCase):
    def setUp(self) -> None:
        self.text = CATALOG.read_text(encoding="utf-8")

    def test_catalog_exists(self) -> None:
        self.assertTrue(CATALOG.exists())

    def test_no_fuzzy_entries(self) -> None:
        self.assertNotIn("#, fuzzy", self.text)

    def test_every_message_is_translated(self) -> None:
        entries = re.findall(r'^msgid ((?:".*"\n)+)msgstr ((?:".*"\n?)+)', self.text, re.M)
        self.assertGreater(len(entries), 100)
        for msgid, msgstr in entries:
            if msgid.strip() == '""':
                continue  # header
            translated = "".join(re.findall(r'"(.*)"', msgstr))
            self.assertNotEqual(translated, "", f"untranslated: {msgid.strip()}")

    def test_placeholders_are_preserved(self) -> None:
        entries = re.findall(r'^msgid ((?:".*"\n)+)msgstr ((?:".*"\n?)+)', self.text, re.M)
        for msgid, msgstr in entries:
            source = "".join(re.findall(r'"(.*)"', msgid))
            target = "".join(re.findall(r'"(.*)"', msgstr))
            self.assertEqual(
                sorted(re.findall(r"%\(\w+\)s", source)),
                sorted(re.findall(r"%\(\w+\)s", target)),
                source,
            )
