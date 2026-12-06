"""Set-based reconciliation of one staged snapshot unit (source, zone, scope) against the inventory.

Every function here issues a fixed number of SQL statements, whatever the zone size: the work happens inside
PostgreSQL (``INSERT ... SELECT ... ON CONFLICT``, ``UPDATE ... FROM``, ``DELETE ... USING``). The caller runs
:func:`reconcile_unit` inside one transaction per unit.

Identity (ADR-0002): RRset = (zone, fqdn_ci, rrtype); record = (RRset, rdata_digest); sighting = (record, source,
server, scope). The RRset content hash is SHA-256 over the sorted member digests of the records that still have at
least one sighting, computed in SQL exactly like :func:`netbox_dns_inventory.normalize.rrset_content_hash`.

Write amplification (ADR-0007): unchanged rows are never written. A sighting is written when it is new or its TTL or
metadata changed; a record when it is new, reappears, goes stale or its representative TTL changes. When a unit was
last confirmed is kept once per (source, zone, scope) in ``SourceZoneState.last_complete_at``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from django.db import connection

from netbox_dns_inventory.choices import DNSRecordChangeActionChoices as Action
from netbox_dns_inventory.choices import DNSRecordStateChoices as State
from netbox_dns_inventory.choices import SyncRunStatusChoices
from netbox_dns_inventory.models import (
    DNSRecord,
    DNSRecordChange,
    DNSRecordSighting,
    DNSRRset,
    DNSSource,
    DNSView,
    DNSZone,
    SourceZoneState,
    SyncRun,
    SyncStagedRecord,
)
from netbox_dns_inventory.normalize import EMPTY_RRSET_HASH, rrtype_to_text
from netbox_dns_inventory.normalize.hashing import _PREFIX as RRSET_HASH_PREFIX

S = SyncStagedRecord._meta.db_table
R = DNSRRset._meta.db_table
D = DNSRecord._meta.db_table
G = DNSRecordSighting._meta.db_table
C = DNSRecordChange._meta.db_table
Z = SourceZoneState._meta.db_table
SRC = DNSSource._meta.db_table
RUN = SyncRun._meta.db_table
ZONE = DNSZone._meta.db_table
VIEW = DNSView._meta.db_table

_STAGED = "s.run_id = %(run)s AND s.zone_id = %(zone)s AND s.scope = %(scope)s"
_STAGED_RRSET = "r.zone_id = s.zone_id AND r.fqdn_ci = s.fqdn_ci AND r.rrtype = s.rrtype"

# Distinct staged sightings with the smallest TTL a server reported for them (duplicates in a stream collapse).
_STAGED_SIGHTINGS = f"""
    SELECT DISTINCT ON (d.id, s.server)
           d.id AS record_id, s.server, s.ttl, s.meta
    FROM {S} s
    JOIN {R} r ON {_STAGED_RRSET}
    JOIN {D} d ON d.rrset_id = r.id AND d.rdata_digest = s.rdata_digest
    WHERE {_STAGED}
    ORDER BY d.id, s.server, s.ttl NULLS LAST, s.id
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_INSERT_RRSETS = f"""
    INSERT INTO {R} (zone_id, fqdn, fqdn_ci, fqdn_rev, rrtype, content_hash, ttl_min, ttl_max, is_wildcard)
    SELECT DISTINCT ON (s.fqdn_ci, s.rrtype)
           s.zone_id, s.fqdn, s.fqdn_ci, s.fqdn_rev, s.rrtype, %(empty)s, NULL, NULL, s.is_wildcard
    FROM {S} s
    WHERE {_STAGED}
    ORDER BY s.fqdn_ci, s.rrtype, s.id
    ON CONFLICT (zone_id, fqdn_ci, rrtype) DO NOTHING
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_INSERT_RECORDS = f"""
    WITH ins AS (
        INSERT INTO {D} (rrset_id, rdata_text, rdata_digest, ttl, address, target_ci, port, priority, state,
                         standard, first_seen, last_seen, stale_since, provider_meta)
        SELECT DISTINCT ON (r.id, s.rdata_digest)
               r.id, s.rdata_text, s.rdata_digest, s.ttl, s.address, s.target_ci, s.port, s.priority, %(present)s,
               s.standard, %(now)s, %(now)s, NULL, '{{}}'::jsonb
        FROM {S} s JOIN {R} r ON {_STAGED_RRSET}
        WHERE {_STAGED}
        ORDER BY r.id, s.rdata_digest, s.ttl NULLS LAST, s.id
        ON CONFLICT (rrset_id, rdata_digest) DO NOTHING
        RETURNING id, rrset_id, rdata_text, ttl
    )
    SELECT ins.id, ins.rrset_id, r.fqdn, r.rrtype, ins.rdata_text, ins.ttl
    FROM ins JOIN {R} r ON r.id = ins.rrset_id
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

# Existing sightings of this source whose own TTL differs in the new snapshot (read before the upsert).
SQL_TTL_CHANGES = f"""
    SELECT g.record_id, d.rrset_id, r.fqdn, r.rrtype, d.rdata_text, g.server, g.ttl, st.ttl
    FROM ({_STAGED_SIGHTINGS}) st
    JOIN {G} g ON g.record_id = st.record_id AND g.source_id = %(source)s AND g.server = st.server
                AND g.scope = %(scope)s
    JOIN {D} d ON d.id = g.record_id
    JOIN {R} r ON r.id = d.rrset_id
    WHERE g.ttl IS DISTINCT FROM st.ttl
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_UPSERT_SIGHTINGS = f"""
    INSERT INTO {G} AS g (record_id, source_id, server, scope, ttl, first_seen, last_seen, last_run_id, meta)
    SELECT st.record_id, %(source)s, st.server, %(scope)s, st.ttl, %(now)s, %(now)s, %(run)s, st.meta
    FROM ({_STAGED_SIGHTINGS}) st
    ON CONFLICT (record_id, source_id, server, scope) DO UPDATE
        SET last_seen = EXCLUDED.last_seen, last_run_id = EXCLUDED.last_run_id, ttl = EXCLUDED.ttl,
            meta = EXCLUDED.meta
        WHERE g.ttl IS DISTINCT FROM EXCLUDED.ttl OR g.meta IS DISTINCT FROM EXCLUDED.meta
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_DELETE_SIGHTINGS = f"""
    WITH del AS (
        DELETE FROM {G} g USING {D} d, {R} r
        WHERE g.record_id = d.id AND d.rrset_id = r.id AND r.zone_id = %(zone)s
          AND g.source_id = %(source)s AND g.scope = %(scope)s
          AND NOT EXISTS (
              SELECT 1 FROM {S} s
              WHERE {_STAGED} AND s.fqdn_ci = r.fqdn_ci AND s.rrtype = r.rrtype
                AND s.rdata_digest = d.rdata_digest AND s.server = g.server
          )
        RETURNING g.record_id
    )
    SELECT count(*), COALESCE(array_agg(DISTINCT record_id), ARRAY[]::bigint[]) FROM del
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_MARK_REMOVED = f"""
    WITH upd AS (
        UPDATE {D} d SET state = %(stale)s, stale_since = %(now)s
        WHERE d.id = ANY(%(ids)s) AND d.state <> %(absent)s
          AND NOT EXISTS (SELECT 1 FROM {G} g WHERE g.record_id = d.id)
        RETURNING d.id, d.rrset_id, d.rdata_text, d.ttl
    )
    SELECT upd.id, upd.rrset_id, r.fqdn, r.rrtype, upd.rdata_text, upd.ttl
    FROM upd JOIN {R} r ON r.id = upd.rrset_id
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

# Records seen in this snapshot (or that lost a sighting but kept others): bring state and representative TTL
# (minimum over all current sightings) up to date. Only rows that differ are written.
SQL_UPDATE_RECORDS = f"""
    WITH touched AS (
        SELECT st.record_id AS id FROM ({_STAGED_SIGHTINGS}) st
        UNION
        SELECT unnest(%(ids)s::bigint[])
    ),
    agg AS (
        SELECT g.record_id, MIN(g.ttl) AS ttl
        FROM {G} g JOIN touched t ON t.id = g.record_id
        GROUP BY g.record_id
    ),
    old AS (
        SELECT d.id, d.state, d.ttl FROM {D} d JOIN agg ON agg.record_id = d.id
        WHERE d.state <> %(present)s OR d.ttl IS DISTINCT FROM agg.ttl
    ),
    upd AS (
        UPDATE {D} d
        SET state = %(present)s, stale_since = NULL, ttl = agg.ttl,
            last_seen = CASE WHEN old.state <> %(present)s THEN %(now)s ELSE d.last_seen END
        FROM agg JOIN old ON old.id = agg.record_id
        WHERE d.id = old.id
        RETURNING d.id, d.rrset_id, d.rdata_text, d.ttl, old.state AS old_state
    )
    SELECT upd.id, upd.rrset_id, r.fqdn, r.rrtype, upd.rdata_text, upd.ttl, upd.old_state
    FROM upd JOIN {R} r ON r.id = upd.rrset_id
    WHERE upd.old_state <> %(present)s
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_MARK_ABSENT = f"""
    UPDATE {D} d SET state = %(absent)s
    FROM {R} r
    WHERE d.rrset_id = r.id AND r.zone_id = %(zone)s AND d.state = %(stale)s AND d.stale_since < %(absent_before)s
      AND NOT EXISTS (SELECT 1 FROM {G} g WHERE g.record_id = d.id)
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_RECOMPUTE_RRSETS = f"""
    WITH calc AS (
        SELECT r.id,
               r.content_hash AS old_hash,
               sha256(%(prefix)s::bytea || COALESCE(
                   string_agg(int4send(length(d.rdata_digest)) || d.rdata_digest, ''::bytea ORDER BY d.rdata_digest)
                       FILTER (WHERE live.n > 0),
                   ''::bytea)) AS new_hash,
               MIN(live.ttl_min) AS new_min,
               MAX(live.ttl_max) AS new_max
        FROM {R} r
        LEFT JOIN {D} d ON d.rrset_id = r.id
        LEFT JOIN LATERAL (
            SELECT count(*) AS n, MIN(g.ttl) AS ttl_min, MAX(g.ttl) AS ttl_max FROM {G} g WHERE g.record_id = d.id
        ) live ON TRUE
        WHERE r.zone_id = %(zone)s
        GROUP BY r.id, r.content_hash
    ),
    upd AS (
        UPDATE {R} r SET content_hash = calc.new_hash, ttl_min = calc.new_min, ttl_max = calc.new_max
        FROM calc
        WHERE r.id = calc.id
          AND (r.content_hash <> calc.new_hash OR r.ttl_min IS DISTINCT FROM calc.new_min
               OR r.ttl_max IS DISTINCT FROM calc.new_max)
        RETURNING r.id, r.fqdn, r.rrtype, calc.old_hash, calc.new_hash
    )
    SELECT id, fqdn, rrtype, old_hash, new_hash FROM upd WHERE old_hash <> new_hash
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_INSERT_CHANGES = f"""
    INSERT INTO {C} (rrset_id, record_id, run_id, source_id, server, action, before, after, at, fqdn, rrtype,
                     zone_name, view_name)
    SELECT x.rrset_id, x.record_id, x.run_id, x.source_id, x.server, x.action, x.before, x.after, x.at, x.fqdn,
           x.rrtype, x.zone_name, x.view_name
    FROM jsonb_to_recordset(%(rows)s::jsonb) AS x(
        rrset_id bigint, record_id bigint, run_id bigint, source_id bigint, server varchar, action varchar,
        before jsonb, after jsonb, at timestamptz, fqdn varchar, rrtype integer, zone_name varchar,
        view_name varchar, seq integer
    )
    ORDER BY x.seq
    RETURNING id
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_UPSERT_STATE = f"""
    INSERT INTO {Z} (source_id, zone_id, scope, last_serial, last_complete_run_id, last_complete_at,
                     last_attempt_status, record_count, skipped_runs)
    VALUES (%(source)s, %(zone)s, %(scope)s, %(serial)s, %(run)s, %(now)s, %(status)s, %(count)s, 0)
    ON CONFLICT (source_id, zone_id, scope) DO UPDATE
        SET last_serial = EXCLUDED.last_serial, last_complete_run_id = EXCLUDED.last_complete_run_id,
            last_complete_at = EXCLUDED.last_complete_at, last_attempt_status = EXCLUDED.last_attempt_status,
            record_count = EXCLUDED.record_count, skipped_runs = 0
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_DELETE_STAGING = f"""
    DELETE FROM {S}
    WHERE zone_id = %(zone)s AND scope = %(scope)s
      AND run_id IN (SELECT id FROM {RUN} WHERE source_id = %(source)s AND id <= %(run)s)
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

# Records whose every sighting belongs to a (source, zone, scope) that was not confirmed within its source's
# stale_after: the data is too old to be trusted. Nothing is deleted; the records turn stale.
SQL_AGE_SOURCE = f"""
    WITH upd AS (
        UPDATE {D} d SET state = %(stale)s, stale_since = %(now)s
        WHERE d.state = %(present)s
          AND EXISTS (SELECT 1 FROM {G} g WHERE g.record_id = d.id AND g.source_id = %(source)s)
          AND NOT EXISTS (
              SELECT 1
              FROM {G} g
              JOIN {SRC} src ON src.id = g.source_id
              JOIN {R} r ON r.id = d.rrset_id
              JOIN {Z} st ON st.source_id = g.source_id AND st.zone_id = r.zone_id AND st.scope = g.scope
              WHERE g.record_id = d.id
                AND st.last_complete_at >= %(now)s - make_interval(hours => src.stale_after)
          )
        RETURNING d.id, d.rrset_id, d.rdata_text, d.ttl
    )
    SELECT upd.id, upd.rrset_id, r.fqdn, r.rrtype, upd.rdata_text, upd.ttl, z.name, v.name
    FROM upd
    JOIN {R} r ON r.id = upd.rrset_id
    JOIN {ZONE} z ON z.id = r.zone_id
    JOIN {VIEW} v ON v.id = z.view_id
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters


@dataclass
class ChangeRow:
    """One ``DNSRecordChange`` to write."""

    rrset_id: int
    record_id: int | None
    action: str
    before: dict[str, Any] | None
    after: dict[str, Any] | None
    fqdn: str = ""
    rrtype: int | None = None
    server: str = ""
    zone_name: str = ""
    view_name: str = ""
    pk: int | None = None

    @property
    def event(self) -> str:
        """Event type emitted for this change."""
        if self.action == Action.ACTION_ADDED:
            return "dns_record_added"
        if self.action == Action.ACTION_REMOVED:
            return "dns_record_removed"
        return "dns_record_changed"

    def payload(self) -> dict[str, Any]:
        return {
            "change_id": self.pk,
            "action": self.action,
            "rrset_id": self.rrset_id,
            "record_id": self.record_id,
            "fqdn": self.fqdn,
            "type": rrtype_to_text(self.rrtype) if self.rrtype else None,
            "zone": self.zone_name,
            "view": self.view_name,
            "server": self.server,
            "before": self.before,
            "after": self.after,
        }


@dataclass
class UnitDiff:
    """Counters and change rows of one reconciled unit."""

    records: int = 0
    added: int = 0
    removed: int = 0
    value_changed: int = 0
    ttl_changed: int = 0
    reappeared: int = 0
    sightings_removed: int = 0
    changes: list[ChangeRow] = field(default_factory=list)
    analyzed: list[str] = field(default_factory=list)

    def counters(self) -> dict[str, int]:
        return {
            "records": self.records,
            "added": self.added,
            "removed": self.removed,
            "value_changed": self.value_changed,
            "ttl_changed": self.ttl_changed,
            "reappeared": self.reappeared,
            "sightings_removed": self.sightings_removed,
            "changes": len(self.changes),
        }


def _record_view(fqdn: str, rrtype: int, rdata: str, ttl: int | None) -> dict[str, Any]:
    return {"fqdn": fqdn, "type": rrtype_to_text(int(rrtype)), "rdata": rdata, "ttl": ttl}


def _fetch(sql: str, params: dict[str, Any]) -> list[tuple[Any, ...]]:
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        return list(cursor.fetchall())


def _execute(sql: str, params: dict[str, Any]) -> int:
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        return int(cursor.rowcount)


# Planner statistics (see refresh_statistics).
ANALYZE_MIN_ROWS = 200
ANALYZE_GROWTH = 0.2

SQL_ESTIMATES = """
    SELECT c.relname, GREATEST(c.reltuples, 0)::bigint FROM pg_class c
    WHERE c.relkind = 'r' AND c.relname = ANY(%(tables)s) AND c.relnamespace = to_regnamespace(current_schema())
"""


def refresh_statistics(written: dict[str, int]) -> list[str]:
    """``ANALYZE`` the tables whose planner estimate is far below the rows just written to them.

    PostgreSQL plans with the row estimates in ``pg_class``. Right after a large first import (or for the staging
    table, whose content comes and goes) these say "almost empty", and the planner then picks nested loops that are
    quadratic in the zone size. ``written`` maps table names to the rows the caller just inserted (in this transaction
    or before it). Tables below :data:`ANALYZE_MIN_ROWS` new rows are ignored without any query, so small zones cost
    nothing; otherwise one estimate query plus one ``ANALYZE`` per stale table runs (ANALYZE also samples rows inserted
    by the current transaction). Returns the analyzed tables.
    """
    candidates = {table: rows for table, rows in written.items() if rows >= ANALYZE_MIN_ROWS}
    if not candidates:
        return []
    estimates = dict(_fetch(SQL_ESTIMATES, {"tables": sorted(candidates)}))
    stale = sorted(t for t, rows in candidates.items() if t in estimates and rows > ANALYZE_GROWTH * estimates[t])
    with connection.cursor() as cursor:
        for table in stale:
            cursor.execute(f"ANALYZE {connection.ops.quote_name(table)}")
    return stale


def write_changes(changes: list[ChangeRow], *, run: SyncRun, source: DNSSource, at: datetime) -> None:
    """Insert all change rows with one statement and store their primary keys on the rows."""
    payload = [
        {
            "rrset_id": c.rrset_id,
            "record_id": c.record_id,
            "run_id": run.pk,
            "source_id": source.pk,
            "server": c.server[:255],
            "action": c.action,
            "before": c.before,
            "after": c.after,
            "at": at.isoformat(),
            "fqdn": c.fqdn,
            "rrtype": c.rrtype,
            "zone_name": c.zone_name[:255],
            "view_name": c.view_name[:100],
            "seq": i,
        }
        for i, c in enumerate(changes)
    ]
    rows = _fetch(SQL_INSERT_CHANGES, {"rows": json.dumps(payload)})
    for change, (pk,) in zip(changes, rows, strict=True):
        change.pk = int(pk)


def reconcile_unit(
    *,
    run: SyncRun,
    source: DNSSource,
    zone: DNSZone,
    scope: str,
    now: datetime,
    server: str,
    serial: int | None,
    record_count: int,
) -> UnitDiff:
    """Apply the staged snapshot of ``(run, zone, scope)`` for ``source``. Call inside ``transaction.atomic()``.

    Issues the same number of statements for any zone size. Sightings of other scopes and other sources are never
    touched.
    """
    params: dict[str, Any] = {
        "run": run.pk,
        "zone": zone.pk,
        "scope": scope,
        "source": source.pk,
        "now": now,
        "empty": EMPTY_RRSET_HASH,
        "prefix": RRSET_HASH_PREFIX,
        "present": State.STATE_PRESENT,
        "stale": State.STATE_STALE,
        "absent": State.STATE_ABSENT,
        "absent_before": now - timedelta(hours=source.stale_after),
    }
    zone_name, view_name = str(zone.name), str(zone.view.name)
    diff = UnitDiff(records=record_count)

    def change(  # noqa: PLR0917
        rrset_id: int,
        record_id: int | None,
        action: str,
        before: dict[str, Any] | None,
        after: dict[str, Any] | None,
        fqdn: str,
        rrtype: int,
        on_server: str = server,
    ) -> None:
        diff.changes.append(
            ChangeRow(rrset_id, record_id, action, before, after, fqdn, int(rrtype), on_server, zone_name, view_name)
        )

    new_rrsets = _execute(SQL_INSERT_RRSETS, params)
    added = _fetch(SQL_INSERT_RECORDS, params)
    diff.analyzed += refresh_statistics({R: new_rrsets, D: len(added)})
    added_by_rrset: dict[int, list[str]] = {}
    for record_id, rrset_id, fqdn, rrtype, rdata, ttl in added:
        change(rrset_id, record_id, Action.ACTION_ADDED, None, _record_view(fqdn, rrtype, rdata, ttl), fqdn, rrtype)
        added_by_rrset.setdefault(rrset_id, []).append(rdata)
    diff.added = len(added)

    for record_id, rrset_id, fqdn, rrtype, rdata, on_server, old_ttl, new_ttl in _fetch(SQL_TTL_CHANGES, params):
        view = {**_record_view(fqdn, rrtype, rdata, new_ttl), "server": on_server, "scope": scope}
        change(rrset_id, record_id, Action.ACTION_TTL_CHANGED, {"ttl": old_ttl}, view, fqdn, rrtype, on_server)
        diff.ttl_changed += 1

    diff.analyzed += refresh_statistics({G: _execute(SQL_UPSERT_SIGHTINGS, params)})
    deleted_count, deleted_ids = _fetch(SQL_DELETE_SIGHTINGS, params)[0]
    diff.sightings_removed = int(deleted_count)
    params["ids"] = [int(i) for i in deleted_ids]

    removed_by_rrset: dict[int, list[str]] = {}
    for record_id, rrset_id, fqdn, rrtype, rdata, ttl in _fetch(SQL_MARK_REMOVED, params):
        change(rrset_id, record_id, Action.ACTION_REMOVED, _record_view(fqdn, rrtype, rdata, ttl), None, fqdn, rrtype)
        removed_by_rrset.setdefault(rrset_id, []).append(rdata)
    diff.removed = sum(len(v) for v in removed_by_rrset.values())

    for record_id, rrset_id, fqdn, rrtype, rdata, ttl, old_state in _fetch(SQL_UPDATE_RECORDS, params):
        after = {**_record_view(fqdn, rrtype, rdata, ttl), "state": State.STATE_PRESENT}
        change(rrset_id, record_id, Action.ACTION_REAPPEARED, {"state": old_state}, after, fqdn, rrtype)
        diff.reappeared += 1

    _execute(SQL_MARK_ABSENT, params)

    for rrset_id, fqdn, rrtype, old_hash, new_hash in _fetch(SQL_RECOMPUTE_RRSETS, params):
        before_hash, after_hash = bytes(old_hash), bytes(new_hash)
        if EMPTY_RRSET_HASH in (before_hash, after_hash):
            continue  # the RRset appeared or vanished: the record rows already describe it
        change(
            rrset_id,
            None,
            Action.ACTION_VALUE_CHANGED,
            {"content_hash": before_hash.hex(), "removed": sorted(removed_by_rrset.get(rrset_id, []))},
            {
                "fqdn": fqdn,
                "type": rrtype_to_text(int(rrtype)),
                "content_hash": after_hash.hex(),
                "added": sorted(added_by_rrset.get(rrset_id, [])),
            },
            fqdn,
            rrtype,
        )
        diff.value_changed += 1

    write_changes(diff.changes, run=run, source=source, at=now)
    _execute(
        SQL_UPSERT_STATE, {**params, "serial": serial, "status": SyncRunStatusChoices.STATUS_OK, "count": record_count}
    )
    _execute(SQL_DELETE_STAGING, params)
    return diff


def age_source(*, run: SyncRun, source: DNSSource, now: datetime) -> list[ChangeRow]:
    """Mark records stale whose every sighting is older than its source's ``stale_after``. Two statements."""
    params = {
        "source": source.pk,
        "now": now,
        "present": State.STATE_PRESENT,
        "stale": State.STATE_STALE,
    }
    changes = [
        ChangeRow(
            rrset_id,
            record_id,
            Action.ACTION_BECAME_STALE,
            {"state": State.STATE_PRESENT},
            {**_record_view(fqdn, rrtype, rdata, ttl), "state": State.STATE_STALE},
            fqdn,
            int(rrtype),
            "",
            zone_name,
            view_name,
        )
        for record_id, rrset_id, fqdn, rrtype, rdata, ttl, zone_name, view_name in _fetch(SQL_AGE_SOURCE, params)
    ]
    write_changes(changes, run=run, source=source, at=now)
    return changes
