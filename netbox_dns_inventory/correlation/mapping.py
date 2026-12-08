"""Read-only NetBox mapping adapter for load balancer data written by other tools (prompt 5.3, source 3).

Another system (for example an external synchronization) may already describe F5 virtual servers and pool members in NetBox
with tags and custom fields. ``PLUGINS_CONFIG['netbox_dns_inventory']['lb_mapping']`` tells the plugin which of them
mean "VIP" and "member". The adapter reads NetBox objects only; it maintains ``LoadBalancer``, ``LoadBalancerVIP``
and ``LoadBalancerMember`` rows with ``origin = netbox_mapping`` and never touches rows of another origin.

The default is ``None`` (disabled): configure it once the fields written by the external sync are confirmed.

Configuration (all keys optional except ``load_balancer`` and ``vip``)::

    "lb_mapping": {
        # Load balancer the VIPs belong to (created with origin netbox_mapping when missing).
        "load_balancer": {"name": "f5-dmz", "kind": "f5"},
        # Custom field on the VIP IP address that holds a load balancer name; overrides the name above.
        "load_balancer_field": "lb_name",
        # Which IP addresses are VIPs: every given condition must hold.
        "vip": {"tag": "f5-vip", "custom_field": "f5_vip", "role": "vip"},
        # How members are found, one of:
        #   custom_field: custom field on the VIP IP with member addresses ("192.0.2.10", "192.0.2.11:8443", ...)
        #   vip_field:    custom field on member IP addresses holding the VIP address they serve
        "members": {"custom_field": "f5_pool_members"},
        "port_field": "f5_vip_port",   # custom field on the VIP IP with the port (empty: all ports)
        "protocol": "tcp",             # tcp, udp or any
    }

A member address that is exactly one IP address in NetBox becomes a member pointing at that IP address; any other
address (none or several matches; the adapter never guesses) is stored as an address-only member, which raises a
``member_ip_not_in_netbox`` finding when no IP address has it.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.db.models import Q
from ipam.choices import IPAddressRoleChoices
from ipam.models import IPAddress

from netbox_dns_inventory.choices import LoadBalancerKindChoices, LoadBalancerOriginChoices, LoadBalancerProtocolChoices
from netbox_dns_inventory.models import LoadBalancer, LoadBalancerMember, LoadBalancerVIP

__all__ = ("LBMapping", "MappingError", "MappingResult", "apply_mapping", "parse_mapping")

logger = logging.getLogger(__name__)

ORIGIN = LoadBalancerOriginChoices.ORIGIN_NETBOX_MAPPING
MAX_MEMBERS_PER_VIP = 1000
MAX_NAME_LENGTH = 100


class MappingError(ValueError):
    """The ``lb_mapping`` setting is invalid."""


@dataclass(frozen=True)
class LBMapping:
    """Validated ``lb_mapping`` configuration."""

    load_balancer_name: str
    load_balancer_kind: str = LoadBalancerKindChoices.KIND_OTHER
    load_balancer_field: str | None = None
    vip_tag: str | None = None
    vip_custom_field: str | None = None
    vip_role: str | None = None
    members_custom_field: str | None = None
    members_vip_field: str | None = None
    port_field: str | None = None
    protocol: str = LoadBalancerProtocolChoices.PROTOCOL_ANY


@dataclass
class MappingResult:
    """What one application of the mapping changed."""

    enabled: bool = False
    vips: int = 0
    vips_created: int = 0
    vips_deleted: int = 0
    members_created: int = 0
    members_deleted: int = 0
    skipped: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "vips": self.vips,
            "vips_created": self.vips_created,
            "vips_deleted": self.vips_deleted,
            "members_created": self.members_created,
            "members_deleted": self.members_deleted,
            "skipped": self.skipped[:50],
        }


def _name(value: Any, key: str) -> str | None:
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_NAME_LENGTH:
        raise MappingError(f"lb_mapping: {key} must be a non-empty string of at most 100 characters")
    return value.strip()


def parse_mapping(raw: Any) -> LBMapping | None:
    """Validate the ``lb_mapping`` setting. ``None`` (or an empty mapping) disables the adapter."""
    if not raw:
        return None
    if not isinstance(raw, Mapping):
        raise MappingError("lb_mapping must be a mapping or None")
    unknown = set(raw) - {"load_balancer", "load_balancer_field", "vip", "members", "port_field", "protocol"}
    if unknown:
        raise MappingError(f"lb_mapping: unknown keys {sorted(unknown)}")
    lb = raw.get("load_balancer")
    if not isinstance(lb, Mapping) or not _name(lb.get("name"), "load_balancer.name"):
        raise MappingError("lb_mapping: load_balancer.name is required")
    kind = str(lb.get("kind") or LoadBalancerKindChoices.KIND_OTHER)
    if kind not in LoadBalancerKindChoices.values():
        raise MappingError("lb_mapping: load_balancer.kind must be f5, haproxy, nginx or other")
    vip = raw.get("vip")
    if not isinstance(vip, Mapping) or not any(vip.get(k) for k in ("tag", "custom_field", "role")):
        raise MappingError("lb_mapping: vip needs at least one of tag, custom_field, role")
    role = vip.get("role")
    if role and role not in IPAddressRoleChoices.values():
        raise MappingError("lb_mapping: vip.role is not an IP address role")
    members = raw.get("members") or {}
    if not isinstance(members, Mapping) or (members.get("custom_field") and members.get("vip_field")):
        raise MappingError("lb_mapping: members takes either custom_field or vip_field")
    protocol = str(raw.get("protocol") or LoadBalancerProtocolChoices.PROTOCOL_ANY)
    if protocol not in LoadBalancerProtocolChoices.values():
        raise MappingError("lb_mapping: protocol must be tcp, udp or any")
    return LBMapping(
        load_balancer_name=str(_name(lb.get("name"), "load_balancer.name")),
        load_balancer_kind=kind,
        load_balancer_field=_name(raw.get("load_balancer_field"), "load_balancer_field"),
        vip_tag=_name(vip.get("tag"), "vip.tag"),
        vip_custom_field=_name(vip.get("custom_field"), "vip.custom_field"),
        vip_role=role or None,
        members_custom_field=_name(members.get("custom_field"), "members.custom_field"),
        members_vip_field=_name(members.get("vip_field"), "members.vip_field"),
        port_field=_name(raw.get("port_field"), "port_field"),
        protocol=protocol,
    )


def _split_member(entry: Any) -> tuple[str, int | None] | None:
    """``"192.0.2.10"``, ``"192.0.2.10:8443"``, ``"[2001:db8::1]:443"`` or ``"2001:db8::1"`` -> (address, port)."""
    text = str(entry).strip()
    if not text:
        return None
    port: int | None = None
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
        text = host
    elif text.count(":") == 1:
        host, _, tail = text.partition(":")
        if not tail.isdigit():
            return None
        text, port = host, int(tail)
    try:
        address = str(ipaddress.ip_address(text.split("/")[0]))
    except ValueError:
        return None
    if port is not None and not 1 <= port <= 65535:  # noqa: PLR2004
        port = None
    return address, port


def _member_entries(value: Any) -> list[tuple[str, int | None]]:
    items: Iterable[Any]
    if isinstance(value, str):
        items = value.replace(",", " ").split()
    elif isinstance(value, list | tuple):
        items = value
    else:
        return []
    result = [parsed for parsed in (_split_member(item) for item in items) if parsed is not None]
    return list(dict.fromkeys(result))[:MAX_MEMBERS_PER_VIP]


def _port(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None  # noqa: PLR2004


def _vip_queryset(mapping: LBMapping) -> Any:
    queryset = IPAddress.objects.all()
    if mapping.vip_tag:
        queryset = queryset.filter(tags__slug=mapping.vip_tag)
    if mapping.vip_role:
        queryset = queryset.filter(role=mapping.vip_role)
    if mapping.vip_custom_field:
        queryset = queryset.filter(custom_field_data__has_key=mapping.vip_custom_field)
    return queryset.distinct().order_by("pk")


def _resolve_addresses(addresses: set[str]) -> dict[str, int]:
    """Map each address to the single IP address that has it; addresses with no or several matches are left out."""
    if not addresses:
        return {}
    query = Q()
    for address in addresses:
        query |= Q(address__net_host=address)
    found: dict[str, list[int]] = {}
    for pk, value in IPAddress.objects.filter(query).values_list("pk", "address"):
        found.setdefault(str(value.ip), []).append(pk)
    return {address: pks[0] for address, pks in found.items() if len(pks) == 1}


@dataclass(frozen=True)
class _WantedVip:
    load_balancer: str
    ip_id: int
    port: int | None
    members: tuple[tuple[str, int | None], ...]  # (address, port)


def _wanted(mapping: LBMapping) -> list[_WantedVip]:
    vips = list(_vip_queryset(mapping))
    by_vip_address: dict[str, list[tuple[str, int | None]]] = {}
    if mapping.members_vip_field:
        rows = IPAddress.objects.filter(custom_field_data__has_key=mapping.members_vip_field).values_list(
            "address", "custom_field_data"
        )
        for address, data in rows:
            parsed = _split_member(data.get(mapping.members_vip_field) or "")
            if parsed is not None:
                by_vip_address.setdefault(parsed[0], []).append((str(address.ip), None))
    wanted = []
    for ip in vips:
        data = ip.custom_field_data or {}
        if mapping.vip_custom_field and not data.get(mapping.vip_custom_field):
            continue
        lb_name = mapping.load_balancer_name
        if mapping.load_balancer_field and isinstance(data.get(mapping.load_balancer_field), str):
            lb_name = data[mapping.load_balancer_field].strip()[:MAX_NAME_LENGTH] or lb_name
        if mapping.members_custom_field:
            members = _member_entries(data.get(mapping.members_custom_field))
        else:
            members = by_vip_address.get(str(ip.address.ip), [])[:MAX_MEMBERS_PER_VIP]
        port = _port(data.get(mapping.port_field)) if mapping.port_field else None
        wanted.append(_WantedVip(lb_name, ip.pk, port, tuple(sorted(set(members), key=lambda m: (m[0], m[1] or 0)))))
    return wanted


def apply_mapping(mapping: LBMapping | None) -> MappingResult:
    """Bring the ``netbox_mapping`` load balancer rows in line with NetBox data. Reads NetBox objects only.

    Rows of other origins are never changed; a VIP that already exists as a manual or imported row is skipped.
    """
    result = MappingResult(enabled=mapping is not None)
    if mapping is None:
        return result
    wanted = _wanted(mapping)
    result.vips = len(wanted)
    addresses = {address for vip in wanted for address, _port in vip.members}
    resolved = _resolve_addresses(addresses)
    ip_ct = ContentType.objects.get_for_model(IPAddress)
    with transaction.atomic():
        balancers = {lb.name: lb for lb in LoadBalancer.objects.filter(name__in={w.load_balancer for w in wanted})}
        for name in {w.load_balancer for w in wanted} - set(balancers):
            balancer = LoadBalancer(name=name, kind=mapping.load_balancer_kind, origin=ORIGIN)
            balancer.save()
            balancers[name] = balancer
        existing = {
            (v.load_balancer_id, v.ip_address_id, v.protocol, v.port): v
            for v in LoadBalancerVIP.objects.filter(ip_address_id__in=[w.ip_id for w in wanted])
        }
        keep: set[int] = set()
        for item in wanted:
            key = (balancers[item.load_balancer].pk, item.ip_id, mapping.protocol, item.port)
            vip = existing.get(key)
            if vip is not None and vip.origin != ORIGIN:
                result.skipped.append(f"vip {vip.pk}: exists with origin {vip.origin}")
                continue
            if vip is None:
                vip = LoadBalancerVIP(
                    load_balancer=balancers[item.load_balancer],
                    ip_address_id=item.ip_id,
                    protocol=mapping.protocol,
                    port=item.port,
                    origin=ORIGIN,
                )
                vip.save()
                result.vips_created += 1
            keep.add(vip.pk)
            _sync_members(vip, item, resolved, ip_ct, result)
        stale = LoadBalancerVIP.objects.filter(origin=ORIGIN).exclude(pk__in=keep)
        for vip in stale:
            vip.delete()
            result.vips_deleted += 1
    logger.info("lb_mapping applied: %s", result.as_dict())
    return result


def _sync_members(
    vip: LoadBalancerVIP, item: _WantedVip, resolved: dict[str, int], ip_ct: ContentType, result: MappingResult
) -> None:
    wanted: dict[tuple[int | None, str | None, int | None], None] = {}
    for address, port in item.members:
        ip_id = resolved.get(address)
        wanted[(ip_id, None if ip_id else address, port)] = None
    current = {
        (m.target_object_id, m.address, m.port): m
        for m in LoadBalancerMember.objects.filter(vip=vip, origin=ORIGIN, match="")
    }
    for key in wanted.keys() - current.keys():
        ip_id, member_address, port = key
        member = LoadBalancerMember(vip=vip, port=port, address=member_address, origin=ORIGIN)
        if ip_id is not None:
            member.target_object_type = ip_ct
            member.target_object_id = ip_id
        member.save()
        result.members_created += 1
    for key in current.keys() - wanted.keys():
        current[key].delete()
        result.members_deleted += 1
