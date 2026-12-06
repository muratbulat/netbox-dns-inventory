"""Validation of a staged zone snapshot before it may be reconciled. Pure functions, no database access."""

from __future__ import annotations

from dataclasses import dataclass

from netbox_dns_inventory.choices import DNSZoneKindChoices

# Zone kinds whose content is authoritative, so a snapshot without an SOA record cannot be complete.
AUTHORITATIVE_KINDS = frozenset({DNSZoneKindChoices.KIND_PRIMARY, DNSZoneKindChoices.KIND_SECONDARY})


class ValidationFailed(Exception):
    """The snapshot of one zone is not acceptable; nothing of that zone is reconciled."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class GuardDecision:
    """Outcome of the mass-deletion guard for one zone."""

    held: bool
    previous: int
    current: int
    drop: float  # fraction of the previous snapshot that is missing now (0.0 when it grew)

    def as_dict(self) -> dict[str, float | int | bool]:
        return {"held": self.held, "previous": self.previous, "current": self.current, "drop": round(self.drop, 4)}


def mass_deletion_guard(previous: int | None, current: int, threshold: float) -> GuardDecision:
    """Hold a snapshot that is more than *threshold* smaller than the last complete snapshot of the same zone.

    ``previous`` is ``None`` (or 0) when there is no complete snapshot yet; the first snapshot is never held.
    A drop exactly equal to the threshold passes; only a larger drop holds.
    """
    if not previous or previous <= 0:
        return GuardDecision(held=False, previous=previous or 0, current=current, drop=0.0)
    drop = max(0.0, (previous - current) / previous)
    return GuardDecision(held=drop > threshold, previous=previous, current=current, drop=drop)


def validate_snapshot(*, complete: bool, has_soa: bool, zone_kind: str, require_soa: bool, scope: str = "") -> None:
    """Raise :class:`ValidationFailed` when a staged snapshot must not be reconciled.

    Named zone scopes (Windows DNS policies) carry no SOA of their own, so the SOA check applies to the default
    scope only.
    """
    if not complete:
        raise ValidationFailed("incomplete", "the snapshot has no completeness marker")
    if require_soa and not scope and zone_kind in AUTHORITATIVE_KINDS and not has_soa:
        raise ValidationFailed("missing_soa", "the snapshot of an authoritative zone contains no SOA record")
