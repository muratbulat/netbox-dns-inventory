"""Operator actions on findings: Mark as keep, Mark as removal candidate, Assign to user.

Every action snapshots the finding and saves it through the model, so NetBox writes an ``ObjectChange`` (who, when,
before and after) when the action runs inside a request (UI or REST API). The detection fields are never touched,
and a later re-evaluation keeps the workflow state (see :mod:`netbox_dns_inventory.reports.store`).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from netbox_dns_inventory.choices import DNSFindingDispositionChoices as Disposition
from netbox_dns_inventory.choices import DNSFindingStatusChoices as Status
from netbox_dns_inventory.models import DNSFinding

__all__ = ("MAX_COMMENT", "WorkflowError", "assign", "mark_keep", "mark_removal")

MAX_COMMENT = 2000
_WORKFLOW_FIELDS = ("status", "suppressed_until", "ack_comment", "disposition", "assigned_to", "last_updated")


class WorkflowError(ValueError):
    """Invalid input for a workflow action (the message is safe to show to the user)."""


def _clean_comment(comment: Any, *, required: bool) -> str:
    text = str(comment or "").strip()
    if required and not text:
        raise WorkflowError(_("A comment is required."))
    if len(text) > MAX_COMMENT:
        raise WorkflowError(_("The comment is too long."))
    return text


def _save(finding: DNSFinding) -> DNSFinding:
    finding.save(update_fields=_WORKFLOW_FIELDS)
    return finding


def mark_keep(finding: DNSFinding, *, comment: Any, until: datetime | None, now: datetime | None = None) -> DNSFinding:
    """Suppress the finding until ``until`` with a mandatory comment ("keep this record")."""
    now = now or timezone.now()
    text = _clean_comment(comment, required=True)
    if until is None:
        raise WorkflowError(_("An expiry date is required."))
    if timezone.is_naive(until):
        until = timezone.make_aware(until)
    if until <= now:
        raise WorkflowError(_("The expiry date must lie in the future."))
    finding.snapshot()
    finding.status = Status.STATUS_SUPPRESSED
    finding.suppressed_until = until
    finding.ack_comment = text
    finding.disposition = Disposition.DISPOSITION_KEEP
    return _save(finding)


def mark_removal(finding: DNSFinding, *, comment: Any = "") -> DNSFinding:
    """List the finding's object as a removal candidate (acknowledged; any suppression ends)."""
    text = _clean_comment(comment, required=False)
    finding.snapshot()
    if finding.status != Status.STATUS_RESOLVED:
        finding.status = Status.STATUS_ACKNOWLEDGED
    finding.suppressed_until = None
    if text:
        finding.ack_comment = text
    finding.disposition = Disposition.DISPOSITION_REMOVE
    return _save(finding)


def assign(finding: DNSFinding, *, user: Any) -> DNSFinding:
    """Assign the finding to ``user`` (``None`` removes the assignment)."""
    finding.snapshot()
    finding.assigned_to = user
    return _save(finding)
