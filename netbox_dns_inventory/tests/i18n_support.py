"""Test support: make sure the compiled Turkish catalog exists (``*.mo`` files are not committed)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

LOCALE = Path(__file__).resolve().parent.parent / "locale" / "tr" / "LC_MESSAGES"


def ensure_turkish_catalog() -> bool:
    """Compile ``django.po`` to ``django.mo`` if missing and ``msgfmt`` is available. True when a catalog exists."""
    po, mo = LOCALE / "django.po", LOCALE / "django.mo"
    if mo.exists() and mo.stat().st_mtime >= po.stat().st_mtime:
        return True
    msgfmt = shutil.which("msgfmt")
    if msgfmt is None:
        return mo.exists()
    subprocess.run([msgfmt, "-o", str(mo), str(po)], check=True, capture_output=True)  # noqa: S603
    return True
