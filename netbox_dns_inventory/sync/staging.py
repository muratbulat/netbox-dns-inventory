"""Normalize a provider stream and write it to the persistent staging table in chunks.

Memory stays bounded by the chunk size, whatever the zone size. Staged rows of a failed attempt are deleted before
the error propagates, so a retry or a later run never sees a partial snapshot.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

import dns.name
import dns.rdatatype
from django.db import connection

from netbox_dns_inventory.models import DNSZone, SyncRun, SyncStagedRecord
from netbox_dns_inventory.normalize import (
    NormalizationError,
    absolute_name,
    fqdn_ci,
    fqdn_rev,
    is_rrtype_kept,
    is_wildcard,
    normalize_rdata,
    parse_rrtype,
    to_name,
)
from netbox_dns_inventory.providers import RawRecord, ZoneComplete

logger = logging.getLogger(__name__)

MAX_TTL = 2**31 - 1
MAX_TEXT = 255
SOA = int(dns.rdatatype.SOA)
_DNSSEC_TYPES = frozenset(
    int(t)
    for t in (
        dns.rdatatype.RRSIG,
        dns.rdatatype.NSEC,
        dns.rdatatype.NSEC3,
        dns.rdatatype.NSEC3PARAM,
        dns.rdatatype.DNSKEY,
    )
)


@dataclass
class StageResult:
    """What staging learned about one zone snapshot."""

    complete: bool = False
    received: int = 0
    staged: int = 0
    has_soa: bool = False
    serial: int | None = None
    dnssec_seen: bool = False
    skipped_types: int = 0
    invalid: int = 0
    out_of_zone: int = 0

    def counters(self) -> dict[str, int]:
        return {
            "received": self.received,
            "staged": self.staged,
            "skipped_types": self.skipped_types,
            "invalid": self.invalid,
            "out_of_zone": self.out_of_zone,
        }


def _clean_meta(meta: Mapping[str, Any]) -> dict[str, Any]:
    """Provider metadata as JSON-safe data (unknown objects become text)."""
    if not meta:
        return {}
    result: dict[str, Any] = json.loads(json.dumps(dict(meta), default=str))
    return result


def _clip(text: str) -> str:
    return text[:MAX_TEXT]


class Stager:
    """Writes the normalized records of one unit (zone and scope) of one run to ``SyncStagedRecord``.

    Every staged row carries the unit's scope: a provider cannot mix scopes into one unit.
    """

    def __init__(
        self,
        run: SyncRun,
        zone: DNSZone,
        scope: str,
        *,
        view_name: str,
        default_server: str,
        drop_types: Iterable[str] | None = None,
        chunk_size: int = 5000,
    ) -> None:
        self.run = run
        self.zone = zone
        self.scope = _clip(scope or "")
        self.view_name = _clip(view_name)
        self.default_server = _clip(default_server)
        self.drop_types = None if drop_types is None else tuple(drop_types)
        self.chunk_size = max(1, chunk_size)
        self.origin = to_name(zone.name)

    def clear(self) -> None:
        """Delete everything staged for this run, zone and scope."""
        clear_staging(self.run.pk, self.zone.pk, self.scope)

    def stage(self, items: Iterable[RawRecord | ZoneComplete]) -> StageResult:
        """Consume a guarded provider stream. On any exception the rows staged by this call are deleted."""
        result = StageResult()
        buffer: list[SyncStagedRecord] = []
        try:
            for item in items:
                if isinstance(item, ZoneComplete):
                    result.complete = True
                    if item.serial is not None:
                        result.serial = item.serial
                    continue
                result.received += 1
                staged = self._normalize(item, result)
                if staged is not None:
                    buffer.append(staged)
                if len(buffer) >= self.chunk_size:
                    self._flush(buffer, result)
            self._flush(buffer, result)
        except BaseException:
            self.clear()
            raise
        return result

    def _flush(self, buffer: list[SyncStagedRecord], result: StageResult) -> None:
        if buffer:
            SyncStagedRecord.objects.bulk_create(buffer)
            result.staged += len(buffer)
            buffer.clear()

    def _normalize(self, raw: RawRecord, result: StageResult) -> SyncStagedRecord | None:
        try:
            owner = to_name(raw.owner, self.origin)
            if not owner.is_subdomain(self.origin):
                result.out_of_zone += 1
                return None
            rrtype = parse_rrtype(raw.rrtype)
            if rrtype in _DNSSEC_TYPES:
                result.dnssec_seen = True
            if rrtype == SOA:
                result.has_soa = True
                return None  # the SOA lives on the zone (serial in SourceZoneState), not in the record inventory
            if not is_rrtype_kept(rrtype, self.drop_types):
                result.skipped_types += 1
                return None
            owner_text = owner.to_text()
            norm = normalize_rdata(owner_text, rrtype, raw.rdata_text, origin=self.origin)
            ttl = int(raw.ttl)
            if not 0 <= ttl <= MAX_TTL:  # defensive: the provider guard already clamps (RFC 2181 section 8)
                ttl = 0
        except (NormalizationError, ValueError, TypeError, dns.name.NameTooLong):
            # The message never contains the input; the record is counted, never silently merged.
            result.invalid += 1
            return None
        return SyncStagedRecord(
            run_id=self.run.pk,
            zone_id=self.zone.pk,
            view=self.view_name,
            fqdn=absolute_name(owner_text),
            fqdn_ci=fqdn_ci(owner_text),
            fqdn_rev=fqdn_rev(owner_text),
            is_wildcard=is_wildcard(owner_text),
            rrtype=norm.rrtype,
            ttl=ttl,
            rdata_text=norm.rdata_text,
            rdata_digest=norm.rdata_digest,
            address=norm.address,
            target_ci=norm.target_ci,
            port=norm.port,
            priority=norm.priority,
            standard=norm.standard,
            scope=self.scope,
            server=_clip(raw.server or self.default_server),
            meta=_clean_meta(raw.meta),
        )


def clear_staging(run_id: int, zone_id: int, scope: str) -> None:
    SyncStagedRecord.objects.filter(run_id=run_id, zone_id=zone_id, scope=scope).delete()


def staged_summary(run_id: int, zone_id: int, scope: str) -> tuple[int, str, list[str]]:
    """Distinct sighting count, snapshot digest (hex) and servers of a staged unit. One query."""
    table = SyncStagedRecord._meta.db_table
    sql = f"""
        SELECT count(*),
               encode(sha256(COALESCE(string_agg(k, ''::bytea ORDER BY k), ''::bytea)), 'hex'),
               COALESCE(array_agg(DISTINCT server), ARRAY[]::varchar[])
        FROM (
            SELECT DISTINCT
                   convert_to(fqdn_ci || '|' || rrtype::text || '|' || server || '|', 'UTF8')
                   || rdata_digest AS k,
                   server
            FROM {table}
            WHERE run_id = %s AND zone_id = %s AND scope = %s
        ) AS snapshot
    """  # noqa: S608  (table name from model metadata, values are parameters)  # nosec B608
    with connection.cursor() as cursor:
        cursor.execute(sql, [run_id, zone_id, scope])
        count, digest, servers = cursor.fetchone()
    return int(count), str(digest), sorted(str(s) for s in servers if s)
