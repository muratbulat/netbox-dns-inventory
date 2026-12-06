"""Set-based storage of report findings: one upsert and one resolve statement per zone, whatever its size.

Writes are raw SQL (no model signals), so evaluating reports never creates ``ObjectChange`` rows (ADR-0006, A7). The
workflow state that operators set (status acknowledged or suppressed, assignee, comment, disposition, suppression
time) is never overwritten by a re-evaluation:

* a finding that is detected again keeps its status; a resolved one reopens (``open``), or becomes ``suppressed``
  again while its ``suppressed_until`` lies in the future ("Mark as keep" survives a finding that came and went);
* a suppression whose ``suppressed_until`` has passed reactivates (``open``);
* a finding that is no longer detected is resolved; its workflow fields stay as they were.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from django.db import connection

from netbox_dns_inventory.choices import DNSFindingStatusChoices as Status
from netbox_dns_inventory.models import DNSFinding

__all__ = ("Detection", "reactivate_expired", "store_zone_findings", "zone_prefix")

F = DNSFinding._meta.db_table
# An unchanged finding is rewritten (``last_seen``) at most this often, so re-evaluations do not rewrite every row.
LAST_SEEN_REFRESH = timedelta(hours=24)
_CONSTRAINT = "dnsinv_unique_finding"
_OPEN_LIKE = [Status.STATUS_OPEN, Status.STATUS_ACKNOWLEDGED, Status.STATUS_SUPPRESSED]


def zone_prefix(zone_id: int) -> str:
    """Fingerprint prefix of every report finding of one zone (``z<zone>:``)."""
    return f"z{int(zone_id)}:"


@dataclass(frozen=True)
class Detection:
    """One detected finding of a report rule."""

    kind: str
    fingerprint: str
    severity: str
    object_type_id: int | None
    object_id: int | None
    view_id: int | None
    details: dict[str, Any]
    reason_code: str = ""
    score: int = 0

    def row(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "fingerprint": self.fingerprint,
            "reason_code": self.reason_code[:100],
            "severity": self.severity,
            "score": int(self.score),
            "object_type_id": self.object_type_id,
            "object_id": self.object_id,
            "view_id": self.view_id,
            "details": self.details,
        }


SQL_UPSERT = f"""
    WITH ins AS (
        INSERT INTO {F} AS f (kind, fingerprint, reason_code, severity, score, object_type_id, object_id, view_id,
                              details, status, first_seen, last_seen, suppressed_until, ack_comment, disposition,
                              custom_field_data, created, last_updated, assigned_to_id)
        SELECT x.kind, x.fingerprint, x.reason_code, x.severity, x.score, x.object_type_id, x.object_id, x.view_id,
               x.details, %(open)s, %(now)s, %(now)s, NULL, '', '', '{{}}'::jsonb, %(now)s, %(now)s, NULL
        FROM jsonb_to_recordset(%(rows)s::jsonb) AS x(
            kind varchar, fingerprint varchar, reason_code varchar, severity varchar, score integer,
            object_type_id integer, object_id bigint, view_id bigint, details jsonb
        )
        ON CONFLICT ON CONSTRAINT {_CONSTRAINT} DO UPDATE
            SET reason_code = EXCLUDED.reason_code, severity = EXCLUDED.severity, score = EXCLUDED.score,
                object_type_id = EXCLUDED.object_type_id, object_id = EXCLUDED.object_id,
                view_id = EXCLUDED.view_id, details = EXCLUDED.details, last_seen = EXCLUDED.last_seen,
                status = CASE
                    WHEN f.status = %(resolved)s AND f.suppressed_until > %(now)s THEN %(suppressed)s
                    WHEN f.status = %(resolved)s THEN %(open)s
                    WHEN f.status = %(suppressed)s AND f.suppressed_until <= %(now)s THEN %(open)s
                    ELSE f.status
                END
            WHERE f.reason_code IS DISTINCT FROM EXCLUDED.reason_code OR f.severity IS DISTINCT FROM EXCLUDED.severity
               OR f.score IS DISTINCT FROM EXCLUDED.score OR f.object_id IS DISTINCT FROM EXCLUDED.object_id
               OR f.object_type_id IS DISTINCT FROM EXCLUDED.object_type_id
               OR f.view_id IS DISTINCT FROM EXCLUDED.view_id OR f.details IS DISTINCT FROM EXCLUDED.details
               OR f.status = %(resolved)s OR (f.status = %(suppressed)s AND f.suppressed_until <= %(now)s)
               OR f.last_seen < %(refresh_before)s
        RETURNING (xmax = 0) AS inserted
    )
    SELECT count(*) FILTER (WHERE inserted), count(*) FILTER (WHERE NOT inserted) FROM ins
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_RESOLVE = f"""
    UPDATE {F} SET status = %(resolved)s
    WHERE kind = ANY(%(kinds)s) AND fingerprint LIKE %(prefix)s AND status = ANY(%(open_like)s)
      AND NOT (kind || '|' || fingerprint = ANY(%(current)s))
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_REACTIVATE = f"""
    UPDATE {F} SET status = %(open)s
    WHERE status = %(suppressed)s AND suppressed_until IS NOT NULL AND suppressed_until <= %(now)s
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters


def _params(now: datetime) -> dict[str, Any]:
    return {
        "now": now,
        "refresh_before": now - LAST_SEEN_REFRESH,
        "open": Status.STATUS_OPEN,
        "resolved": Status.STATUS_RESOLVED,
        "suppressed": Status.STATUS_SUPPRESSED,
        "open_like": list(_OPEN_LIKE),
    }


def store_zone_findings(
    *, zone_id: int, kinds: Sequence[str], detections: Iterable[Detection], now: datetime
) -> dict[str, int]:
    """Upsert the detections of one zone and resolve the zone's other findings of ``kinds``. Two statements.

    Every detection's fingerprint must start with :func:`zone_prefix`. Returns counters (created, refreshed, resolved).
    """
    unique: dict[tuple[str, str], Detection] = {(d.kind, d.fingerprint): d for d in detections}
    rows = [d.row() for d in unique.values()]
    params = _params(now)
    with connection.cursor() as cursor:
        cursor.execute(SQL_UPSERT, {**params, "rows": json.dumps(rows, default=str)})
        created, refreshed = cursor.fetchone()
        cursor.execute(
            SQL_RESOLVE,
            {
                **params,
                "kinds": list(kinds),
                "prefix": zone_prefix(zone_id) + "%",
                "current": [f"{kind}|{fingerprint}" for kind, fingerprint in unique],
            },
        )
        resolved = cursor.rowcount
    return {"created": int(created), "refreshed": int(refreshed), "resolved": int(resolved)}


def reactivate_expired(now: datetime) -> int:
    """Reopen every suppressed finding whose ``suppressed_until`` has passed. One statement."""
    with connection.cursor() as cursor:
        cursor.execute(SQL_REACTIVATE, _params(now))
        return int(cursor.rowcount)
