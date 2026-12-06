"""Extract the translatable strings of the plugin and read message catalogs (support for the i18n gate)."""

from __future__ import annotations

import ast
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from django.core.management import call_command

PACKAGE = Path(__file__).resolve().parent.parent
CATALOG = PACKAGE / "locale" / "tr" / "LC_MESSAGES" / "django.po"


@dataclass
class Entry:
    """One catalog entry. ``msgstr`` holds every plural form joined with a NUL character."""

    msgid: str
    msgctxt: str = ""
    plural: str = ""
    msgstr: list[str] = field(default_factory=list)
    fuzzy: bool = False
    obsolete: bool = False

    @property
    def key(self) -> tuple[str, str]:
        return (self.msgctxt, self.msgid)

    @property
    def translated(self) -> bool:
        return bool(self.msgstr) and all(form.strip() for form in self.msgstr)


def _unquote(fragment: str) -> str:
    value = ast.literal_eval(fragment.strip())
    return value if isinstance(value, str) else ""


def parse_po(text: str) -> list[Entry]:  # noqa: PLR0912 - a flat line-oriented parser
    """Parse a PO file into entries (header entry excluded). Handles msgctxt, plurals, fuzzy flags and obsolete entries.

    Entries are separated by blank lines, as ``msgfmt``, ``msgmerge`` and ``makemessages`` write them.
    """
    entries: list[Entry] = []
    for block in re.split(r"\n\s*\n", text):
        entry = Entry(msgid="")
        field_name: tuple[str, int] | None = None
        seen_msgid = False
        for raw in block.splitlines():
            line = raw.strip()
            if line.startswith("#~"):
                entry.obsolete = True
                line = line[2:].strip()
            elif line.startswith("#,"):
                entry.fuzzy = entry.fuzzy or "fuzzy" in line
                continue
            elif line.startswith("#") or not line:
                continue
            keyword, _, rest = line.partition(" ")
            if keyword == "msgctxt":
                entry.msgctxt = _unquote(rest)
                field_name = ("msgctxt", 0)
            elif keyword == "msgid":
                entry.msgid = _unquote(rest)
                seen_msgid = True
                field_name = ("msgid", 0)
            elif keyword == "msgid_plural":
                entry.plural = _unquote(rest)
                field_name = ("plural", 0)
            elif keyword.startswith("msgstr"):
                index = int(keyword[7:-1]) if keyword.startswith("msgstr[") else 0
                while len(entry.msgstr) <= index:
                    entry.msgstr.append("")
                entry.msgstr[index] = _unquote(rest)
                field_name = ("msgstr", index)
            elif line.startswith('"') and field_name is not None:
                piece = _unquote(line)
                kind, index = field_name
                if kind == "msgid":
                    entry.msgid += piece
                elif kind == "msgctxt":
                    entry.msgctxt += piece
                elif kind == "plural":
                    entry.plural += piece
                else:
                    entry.msgstr[index] += piece
        if seen_msgid and entry.msgid != "":
            entries.append(entry)
    return entries


def source_entries() -> list[Entry]:
    """Run Django's ``makemessages`` on a scratch copy of the package and return the extracted entries.

    The scratch copy keeps the real package untouched. Tests and migrations are not extracted: they are not part of
    the user interface. This needs the GNU gettext tools (``xgettext``, ``msguniq``, ``msgmerge``, ``msgattrib``).
    """
    with tempfile.TemporaryDirectory(prefix="dnsinv-i18n-") as tmp:
        work = Path(tmp) / "netbox_dns_inventory"
        shutil.copytree(
            PACKAGE,
            work,
            ignore=shutil.ignore_patterns("__pycache__", "locale", "tests", "migrations", "*.pyc", "static"),
        )
        (work / "locale").mkdir()
        previous = Path.cwd()
        os.chdir(work)
        try:
            call_command("makemessages", locale=["tr"], verbosity=0, no_location=True, no_obsolete=True)
        finally:
            os.chdir(previous)
        return parse_po((work / "locale" / "tr" / "LC_MESSAGES" / "django.po").read_text(encoding="utf-8"))


_PLACEHOLDER = re.compile(r"%\(\w+\)[sdif]|%[sdif]|\{\w*\}")


def placeholders(text: str) -> list[str]:
    return sorted(_PLACEHOLDER.findall(text))
