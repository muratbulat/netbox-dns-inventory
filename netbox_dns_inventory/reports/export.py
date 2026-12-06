"""CSV and XLSX exports of report findings for change requests (A14: formula injection safe).

Every text cell passes :func:`netbox_dns_inventory.exports.neutralize` (a leading ``'`` before ``=``, ``+``, ``-``,
``@``, tab and carriage return). The XLSX writer is dependency-free (``openpyxl`` is not part of NetBox): a minimal
Office Open XML workbook (ECMA-376) with one sheet whose cells are inline strings or numbers. Inline strings are never
evaluated as formulas, and the neutralization is applied as well, so a file opened in any spreadsheet shows the
exported text as text. Characters that XML 1.0 cannot carry are removed.
"""

from __future__ import annotations

import csv
import html
import io
import re
import zipfile
from collections.abc import Iterable, Sequence
from typing import Any

from django.utils.translation import gettext_lazy as _

from netbox_dns_inventory.exports import neutralize

from . import codes

__all__ = ("UNUSED_COLUMNS", "finding_rows", "to_csv", "to_xlsx")

_XML_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
MAX_CELL = 32767  # Excel's cell length limit

UNUSED_COLUMNS: tuple[tuple[str, Any], ...] = (
    ("id", _("ID")),
    ("fqdn", _("FQDN")),
    ("type", _("Type")),
    ("data", _("Data")),
    ("zone", _("Zone")),
    ("view", _("View")),
    ("kind", _("Kind")),
    ("reasons", _("Reasons")),
    ("score", _("Score")),
    ("severity", _("Severity")),
    ("status", _("Status")),
    ("disposition", _("Disposition")),
    ("assigned_to", _("Assigned to")),
    ("first_seen", _("First seen")),
    ("last_seen", _("Last seen")),
    ("suppressed_until", _("Suppressed until")),
    ("comment", _("Comment")),
    ("why", _("Why")),
)


def _type_name(rrtype: Any) -> str:
    if rrtype in (None, ""):
        return ""
    from netbox_dns_inventory.normalize import rrtype_to_text  # noqa: PLC0415

    try:
        return str(rrtype_to_text(int(rrtype)))
    except (TypeError, ValueError):
        return str(rrtype)


def why_lines(finding: Any) -> list[str]:
    """The explanation of every rule that fired for a finding, in the active language."""
    details = finding.details or {}
    reasons = details.get("reasons")
    if isinstance(reasons, dict):
        return [f"{codes.reason_label(code)}: {codes.explain(code, facts)}" for code, facts in reasons.items()]
    return [codes.explain(finding.kind, details)]


def finding_rows(findings: Iterable[Any]) -> Iterable[dict[str, Any]]:
    """One export row per finding (report findings store the record identity in ``details``)."""
    for finding in findings:
        details = finding.details or {}
        reasons = details.get("reasons")
        yield {
            "id": finding.pk,
            "fqdn": details.get("fqdn", ""),
            "type": _type_name(details.get("rrtype")),
            "data": details.get("rdata", ""),
            "zone": details.get("zone", ""),
            "view": str(finding.view) if finding.view_id else "",
            "kind": finding.kind,
            "reasons": " ".join(sorted(reasons)) if isinstance(reasons, dict) else finding.reason_code,
            "score": finding.score,
            "severity": finding.severity,
            "status": finding.status,
            "disposition": finding.disposition,
            "assigned_to": finding.assigned_to.username if finding.assigned_to_id else "",
            "first_seen": finding.first_seen.isoformat() if finding.first_seen else "",
            "last_seen": finding.last_seen.isoformat() if finding.last_seen else "",
            "suppressed_until": finding.suppressed_until.isoformat() if finding.suppressed_until else "",
            "comment": finding.ack_comment,
            "why": " | ".join(why_lines(finding)),
        }


def _cell(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int | float):
        return value
    return neutralize(str(value))


def to_csv(rows: Iterable[dict[str, Any]], columns: Sequence[tuple[str, Any]] = UNUSED_COLUMNS) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([label for _key, label in columns])
    for row in rows:
        writer.writerow([_cell(row.get(key)) for key, _label in columns])
    return buffer.getvalue()


def _column_name(index: int) -> str:
    name = ""
    index += 1
    while index:
        index, remainder = divmod(index - 1, 26)
        name = chr(65 + remainder) + name
    return name


def _xml_cell(ref: str, value: Any) -> str:
    value = _cell(value)
    if isinstance(value, int | float):
        return f'<c r="{ref}"><v>{value}</v></c>'
    text = html.escape(_XML_ILLEGAL.sub("", str(value))[:MAX_CELL], quote=False)
    return f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{text}</t></is></c>'


def _sheet(rows: Iterable[dict[str, Any]], columns: Sequence[tuple[str, Any]]) -> str:
    lines = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>',
    ]
    header = "".join(_xml_cell(f"{_column_name(i)}1", label) for i, (_key, label) in enumerate(columns))
    lines.append(f'<row r="1">{header}</row>')
    for number, row in enumerate(rows, start=2):
        cells = "".join(
            _xml_cell(f"{_column_name(i)}{number}", row.get(key)) for i, (key, _label) in enumerate(columns)
        )
        lines.append(f'<row r="{number}">{cells}</row>')
    lines.append("</sheetData></worksheet>")
    return "".join(lines)


_CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/xl/workbook.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
    '<Override PartName="/xl/worksheets/sheet1.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
    "</Types>"
)
_ROOT_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
    'Target="xl/workbook.xml"/></Relationships>'
)
_WORKBOOK = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
    'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
    '<sheets><sheet name="{name}" sheetId="1" r:id="rId1"/></sheets></workbook>'
)
_WORKBOOK_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
    'Target="worksheets/sheet1.xml"/></Relationships>'
)


def to_xlsx(
    rows: Iterable[dict[str, Any]], columns: Sequence[tuple[str, Any]] = UNUSED_COLUMNS, *, sheet: str = "Report"
) -> bytes:
    """A one-sheet XLSX workbook (bytes)."""
    buffer = io.BytesIO()
    name = html.escape(re.sub(r"[\[\]:*?/\\]", "", sheet)[:31] or "Report", quote=True)
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", _CONTENT_TYPES)
        archive.writestr("_rels/.rels", _ROOT_RELS)
        archive.writestr("xl/workbook.xml", _WORKBOOK.format(name=name))
        archive.writestr("xl/_rels/workbook.xml.rels", _WORKBOOK_RELS)
        archive.writestr("xl/worksheets/sheet1.xml", _sheet(rows, columns))
    return buffer.getvalue()
