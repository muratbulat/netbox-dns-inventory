"""Neutralization of spreadsheet formulas in exported data (CSV/formula injection, OWASP).

DNS data is attacker-influenced: a TXT or WINS value can start with ``=``, ``+``, ``-`` or ``@``, and a spreadsheet
that opens the export would evaluate it. Every exported cell that starts with one of these characters, a tab or a
carriage return gets a leading single quote, which spreadsheets show as text. The change is visible in the export;
machine consumers that need the raw value use the REST API.
"""

import functools
from collections.abc import Callable
from typing import Any

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def neutralize(value: Any) -> Any:
    """Prefix a string that a spreadsheet would treat as a formula; other values are returned unchanged."""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return f"'{value}"
    return value


def _wrap(value_func: Callable[..., Any]) -> Callable[..., Any]:
    # functools.wraps keeps the signature visible: django-tables2 passes only the arguments a value method declares.
    @functools.wraps(value_func)
    def safe_value(*args: Any, **kwargs: Any) -> Any:
        return neutralize(value_func(*args, **kwargs))

    return safe_value


class SafeExportTableMixin:
    """
    Table mixin: cell values for exports (``BoundColumn.value``, used by CSV exports) are neutralized.

    The HTML rendering of the table is not affected; it is escaped by the template engine.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        for bound_column in self.columns.iterall():  # type: ignore[attr-defined]
            bound_column.value = _wrap(bound_column.value)
