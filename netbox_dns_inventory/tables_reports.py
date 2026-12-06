"""Tables of the report pages and the change feed (django-tables2 via NetBox's NetBoxTable).

Exports neutralize spreadsheet formulas (``SafeExportTableMixin``). State columns use outline badges (text in the body
colour, coloured border) so that the contrast stays above 4.5:1 in light and dark mode.
"""

from __future__ import annotations

from typing import Any

import django_tables2 as tables
from django.utils.html import format_html_join
from django.utils.safestring import SafeString
from django.utils.translation import gettext_lazy as _
from netbox.tables import NetBoxTable, columns

from . import ui
from .choices import DNSFindingDispositionChoices, DNSFindingSeverityChoices, DNSFindingStatusChoices
from .correlation import vip_marks_for_records
from .exports import SafeExportTableMixin
from .models import DNSFinding, DNSRecordChange
from .reports import codes
from .reports.export import why_lines
from .tables import DNSRecordChangeTable, VipColumn, VipMarksMixin

__all__ = ("ChangeFeedTable", "ReportFindingTable", "UnusedCandidateTable")

_SEVERITY = {v: (label, color) for v, label, color in DNSFindingSeverityChoices.CHOICES}
_STATUS = {v: (label, color) for v, label, color in DNSFindingStatusChoices.CHOICES}
_DISPOSITION = {v: (label, color) for v, label, color in DNSFindingDispositionChoices.CHOICES}


def _type_text(value: Any) -> str:
    if value in (None, ""):
        return ""
    from .normalize import rrtype_to_text  # noqa: PLC0415

    try:
        return str(rrtype_to_text(int(value)))
    except (TypeError, ValueError):
        return str(value)


class OutlineChoiceColumn(tables.Column):
    """A choice value as an outline badge (label written out; the border colour is only a hint)."""

    def __init__(self, choices: dict[str, tuple[Any, str]], *args: Any, **kwargs: Any) -> None:
        self.choice_map = choices
        super().__init__(*args, **kwargs)

    def render(self, value: Any) -> Any:
        label, color = self.choice_map.get(value, (value, "secondary"))
        return ui.outline_badge(label, color) if value else "—"

    def value(self, value: Any) -> str:
        label, _color = self.choice_map.get(value, (value, ""))
        return str(label) if value else ""


class DetailColumn(tables.Column):
    """A key of the finding's ``details`` (copy of the record identity made when the finding was detected)."""

    def __init__(self, key: str, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("accessor", f"details__{key}")
        kwargs.setdefault("order_by", (f"details__{key}",))
        kwargs.setdefault("default", "")
        super().__init__(*args, **kwargs)


class TypeColumn(DetailColumn):
    def render(self, value: Any) -> str:
        return _type_text(value)

    def value(self, value: Any) -> str:
        return _type_text(value)


class ReasonsColumn(tables.Column):
    """The reason codes that fired, as labelled badges."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("verbose_name", _("Reasons"))
        kwargs.setdefault("accessor", "details")
        kwargs.setdefault("orderable", False)
        super().__init__(*args, **kwargs)

    def _codes(self, value: Any) -> list[str]:
        reasons = value.get("reasons") if isinstance(value, dict) else None
        return sorted(reasons) if isinstance(reasons, dict) else []

    def render(self, value: Any) -> Any:
        found = self._codes(value)
        if not found:
            return "—"
        return format_html_join(
            " ", "{}", ((ui.outline_badge(codes.reason_label(code), "secondary", reason=code),) for code in found)
        )

    def value(self, value: Any) -> str:
        return " ".join(self._codes(value))


class WhyColumn(tables.Column):
    """The explanation of every rule that fired, in the reader's language."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("verbose_name", _("Why"))
        kwargs.setdefault("accessor", "pk")
        kwargs.setdefault("orderable", False)
        kwargs.setdefault("empty_values", ())
        super().__init__(*args, **kwargs)

    def render(self, record: Any) -> Any:
        return format_html_join(SafeString("<br>"), "{}", ((line,) for line in why_lines(record)))

    def value(self, record: Any) -> str:
        return " | ".join(why_lines(record))


class FindingVipMarksMixin(VipMarksMixin):
    """VIP badges of report findings that point at a record (the record ID is kept in ``details``)."""

    vip_subject = "record"

    def vip_marks_for(self, record: Any) -> list[tuple[Any, bool]]:
        if self._vip_marks is None:
            self._vip_marks = self._load_vip_marks()
        key = (record.details or {}).get("record_id")
        return self._vip_marks.get(key, []) if key is not None else []

    def _load_vip_marks(self) -> dict[int, list[tuple[Any, bool]]]:
        user = self.viewing_user
        if not ui.can_view_dns(user):
            return {}
        rows: Any = self.paginated_rows  # type: ignore[attr-defined]
        ids = {(r.record.details or {}).get("record_id") for r in rows}
        return vip_marks_for_records({pk for pk in ids if isinstance(pk, int)}, user)


class _ReportTable(FindingVipMarksMixin, SafeExportTableMixin, NetBoxTable):
    id = tables.Column(verbose_name=_("ID"), linkify=True)
    fqdn = DetailColumn("fqdn", verbose_name=_("Name"), linkify=lambda record: record.get_absolute_url())
    type = TypeColumn("rrtype", verbose_name=_("Type"))
    data = DetailColumn("rdata", verbose_name=_("Data"))
    zone = DetailColumn("zone", verbose_name=_("Zone"))
    view = tables.Column(verbose_name=_("View"), linkify=True)
    vip = VipColumn()
    severity = OutlineChoiceColumn(_SEVERITY, verbose_name=_("Severity"))
    status = OutlineChoiceColumn(_STATUS, verbose_name=_("Status"))
    disposition = OutlineChoiceColumn(_DISPOSITION, verbose_name=_("Disposition"))
    assigned_to = tables.Column(verbose_name=_("Assigned to"))
    first_seen = columns.DateTimeColumn(verbose_name=_("First seen"))
    last_seen = columns.DateTimeColumn(verbose_name=_("Last seen"))
    suppressed_until = columns.DateTimeColumn(verbose_name=_("Suppressed until"))
    ack_comment = tables.Column(verbose_name=_("Comment"))
    why = WhyColumn()
    actions = columns.ActionsColumn(actions=("edit",))


class UnusedCandidateTable(_ReportTable):
    reasons = ReasonsColumn()
    score = tables.Column(verbose_name=_("Score"))

    class Meta(NetBoxTable.Meta):
        model = DNSFinding
        fields = (
            "pk",
            "id",
            "fqdn",
            "type",
            "data",
            "zone",
            "view",
            "vip",
            "reasons",
            "score",
            "severity",
            "status",
            "disposition",
            "assigned_to",
            "first_seen",
            "last_seen",
            "suppressed_until",
            "ack_comment",
            "why",
            "actions",
        )
        default_columns = ("pk", "fqdn", "type", "data", "zone", "vip", "reasons", "score", "status", "disposition")


class ReportFindingTable(_ReportTable):
    kind = tables.Column(verbose_name=_("Report"))

    class Meta(NetBoxTable.Meta):
        model = DNSFinding
        fields = (
            "pk",
            "id",
            "kind",
            "fqdn",
            "type",
            "data",
            "zone",
            "view",
            "vip",
            "severity",
            "status",
            "disposition",
            "assigned_to",
            "first_seen",
            "last_seen",
            "suppressed_until",
            "ack_comment",
            "why",
            "actions",
        )
        default_columns = ("pk", "fqdn", "type", "zone", "why", "severity", "status", "disposition")

    def render_kind(self, value: str) -> str:
        return codes.kind_label(value)


class ChangeFeedTable(DNSRecordChangeTable):
    """The change feed: record changes with the record type and whether the name was a VIP name when it changed."""

    rrtype = tables.Column(verbose_name=_("Type"))
    is_vip = columns.BooleanColumn(verbose_name=_("VIP when changed"))

    class Meta(DNSRecordChangeTable.Meta):
        model = DNSRecordChange
        fields = (*DNSRecordChangeTable.Meta.fields, "rrtype", "is_vip")  # type: ignore[assignment]
        default_columns = (  # type: ignore[assignment]
            "at",
            "fqdn",
            "rrtype",
            "action",
            "vip",
            "is_vip",
            "zone_name",
            "view_name",
            "source",
        )

    def render_rrtype(self, value: Any) -> str:
        return _type_text(value)

    def value_rrtype(self, value: Any) -> str:
        return _type_text(value)
