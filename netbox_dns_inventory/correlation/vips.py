"""VIP detection: load balancer VIPs of this plugin and NetBox-native signals.

Sources (prompt 5.3), vendor-independent:

* ``LoadBalancerVIP`` rows (origin ``manual``, ``import`` or ``netbox_mapping``) with their members;
* NetBox-native signals, reported with ``origin = "netbox_native"``: an IP address with role ``vip`` or ``anycast``,
  and an IP address assigned to an FHRP group (its members are the devices and virtual machines whose interfaces are
  assigned to the group).

:func:`vip_marks_for_ips` is the cheap variant for badges in lists (three queries per page at most);
:func:`vip_hops_for_ips` returns VIPs with their members for detail pages.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from dcim.models import Device
from ipam.choices import IPAddressRoleChoices
from ipam.models import FHRPGroup, FHRPGroupAssignment, IPAddress
from virtualization.models import VirtualMachine

from netbox_dns_inventory.models import LoadBalancer, LoadBalancerMember, LoadBalancerVIP

from .refs import HostInfo, ObjectRef, assignment, content_type_id, host_info, restricted

__all__ = (
    "MAX_MEMBERS",
    "ORIGIN_NETBOX_NATIVE",
    "MemberHop",
    "VipHop",
    "VipMark",
    "vip_hops_for_ips",
    "vip_marks_for_ips",
)

ORIGIN_NETBOX_NATIVE = "netbox_native"
KIND_FHRP = "fhrp"
NATIVE_ROLES = (IPAddressRoleChoices.ROLE_VIP, IPAddressRoleChoices.ROLE_ANYCAST)
MAX_MEMBERS = 100


@dataclass(frozen=True)
class VipMark:
    """Badge data: an IP address (or the inside address behind its NAT) is a VIP.

    ``kind`` is the load balancer kind (``f5``, ``haproxy``, ``nginx``, ``other``) or, for native signals, the IP
    role (``vip``, ``anycast``) or ``fhrp``. ``via_nat`` is True when the VIP is the NAT inside address of the IP.
    """

    ip_id: int
    vip_ip_id: int
    kind: str
    origin: str
    load_balancer: str | None = None
    load_balancer_id: int | None = None
    vip_id: int | None = None
    vip_name: str = ""
    via_nat: bool = False

    @property
    def label(self) -> str:
        """Short badge text, for example ``VIP haproxy-1 (haproxy)`` or ``VIP (anycast)``."""
        name = f" {self.load_balancer}" if self.load_balancer else ""
        return f"VIP{name} ({self.kind})"


@dataclass
class MemberHop:
    """A backend behind a VIP: target object (IP address, VM or device) or an address only."""

    member: ObjectRef | None
    target: ObjectRef | None
    address: str | None
    host: ObjectRef | None
    port: int | None = None
    weight: int | None = None
    state: str = ""
    match: str = ""
    host_key: tuple[str, int] | None = None


@dataclass
class VipHop:
    """A VIP an IP address belongs to, with its members (bounded by ``MAX_MEMBERS``)."""

    ip_id: int
    kind: str
    origin: str
    name: str = ""
    vip: ObjectRef | None = None
    load_balancer: ObjectRef | None = None
    protocol: str | None = None
    port: int | None = None
    hostnames: tuple[str, ...] = ()
    members: list[MemberHop] = field(default_factory=list)
    members_truncated: bool = False


def _ip_rows(ip_ids: set[int], user: Any) -> dict[int, Any]:
    if not ip_ids:
        return {}
    return {
        ip.pk: ip
        for ip in restricted(IPAddress, user)
        .filter(pk__in=ip_ids)
        .only("pk", "address", "role", "nat_inside_id", "assigned_object_type_id", "assigned_object_id")
    }


def vip_marks_for_ips(ip_ids: Iterable[int], user: Any = None) -> dict[int, list[VipMark]]:
    """VIP badges for IP addresses: ``{ip_id: [VipMark, ...]}``; IPs without a VIP are absent.

    An IP is marked when it is a ``LoadBalancerVIP`` address, has role ``vip``/``anycast``, is assigned to an FHRP
    group, or is the NAT outside address of such an IP (``via_nat``). Pass the request user: IPs, VIPs and load
    balancers the user may not view yield no mark. Three queries at most, whatever the number of IPs.
    """
    wanted = {int(pk) for pk in ip_ids if pk is not None}
    rows = _ip_rows(wanted, user)
    inside_of: dict[int, list[int]] = {}
    for ip in rows.values():
        if ip.nat_inside_id:
            inside_of.setdefault(int(ip.nat_inside_id), []).append(ip.pk)
    missing = set(inside_of) - set(rows)
    if missing:
        rows.update(_ip_rows(missing, user))
    fhrp_ct = content_type_id(FHRPGroup)
    marks: dict[int, list[VipMark]] = {}

    def add(vip_ip: int, **kwargs: Any) -> None:
        if vip_ip in wanted:
            marks.setdefault(vip_ip, []).append(VipMark(ip_id=vip_ip, vip_ip_id=vip_ip, **kwargs))
        for outside in inside_of.get(vip_ip, ()):
            marks.setdefault(outside, []).append(VipMark(ip_id=outside, vip_ip_id=vip_ip, via_nat=True, **kwargs))

    vips = (
        restricted(LoadBalancerVIP, user)
        .filter(ip_address_id__in=list(rows), load_balancer__in=restricted(LoadBalancer, user))
        .values_list(
            "pk", "name", "ip_address_id", "origin", "load_balancer_id", "load_balancer__name", "load_balancer__kind"
        )
        .order_by("load_balancer__name", "pk")
    )
    for vip_id, name, ip_id, origin, lb_id, lb_name, kind in vips if rows else ():
        add(
            ip_id, kind=kind, origin=origin, load_balancer=lb_name, load_balancer_id=lb_id, vip_id=vip_id, vip_name=name
        )
    for ip in rows.values():
        if ip.role in NATIVE_ROLES:
            add(ip.pk, kind=str(ip.role), origin=ORIGIN_NETBOX_NATIVE)
        elif ip.assigned_object_type_id == fhrp_ct:
            add(ip.pk, kind=KIND_FHRP, origin=ORIGIN_NETBOX_NATIVE)
    return marks


def _member_ref(member: Any, target: Any, address: str | None) -> ObjectRef:
    """Reference to a member row without loading its generic target again (and without naming a hidden target)."""
    label = str(target) if target is not None else str(address or f"#{member.target_object_id}")
    display = f"{label}:{member.port}" if member.port else label
    return ObjectRef(
        model=str(member._meta.label_lower), pk=int(member.pk), display=display, url=member.get_absolute_url()
    )


def _member_hops(vip_ids: list[int], user: Any, limit: int) -> dict[int, tuple[list[MemberHop], bool]]:
    """Members per VIP (at most ``limit`` per VIP) with their target, and the host behind an IP target."""
    if not vip_ids:
        return {}
    ip_ct, vm_ct, dev_ct = (content_type_id(m) for m in (IPAddress, VirtualMachine, Device))
    members = list(
        restricted(LoadBalancerMember, user)
        .filter(vip_id__in=vip_ids)
        .order_by("vip_id", "-weight", "pk")[: limit * len(vip_ids) + 1]
    )
    ids: dict[int, set[int]] = {ip_ct: set(), vm_ct: set(), dev_ct: set()}
    for m in members:
        if m.target_object_type_id in ids and m.target_object_id is not None:
            ids[m.target_object_type_id].add(int(m.target_object_id))
    targets: dict[tuple[int, int], Any] = {}
    for ct_id, model in ((ip_ct, IPAddress), (vm_ct, VirtualMachine), (dev_ct, Device)):
        if ids[ct_id]:
            for obj in restricted(model, user).filter(pk__in=ids[ct_id]):
                targets[(ct_id, obj.pk)] = obj
    hosts: dict[int, HostInfo] = host_info([assignment(o) for (ct, _), o in targets.items() if ct == ip_ct], user)
    result: dict[int, tuple[list[MemberHop], bool]] = {}
    for m in members:
        hops, _truncated = result.setdefault(m.vip_id, ([], False))
        if len(hops) >= limit:
            result[m.vip_id] = (hops, True)
            continue
        key = (m.target_object_type_id, m.target_object_id)
        target = targets.get(key) if key[0] is not None else None
        host, host_key, address = None, None, m.address
        if target is not None and key[0] == ip_ct:
            info = hosts.get(target.pk)
            host, host_key = (info.host, info.host_key) if info else (None, None)
            address = str(target.address.ip)
        elif target is not None:
            host = ObjectRef.of(target)
            host_key = (str(target._meta.label_lower), int(target.pk))
        elif key[0] in (vm_ct, dev_ct) and key[1] is not None:
            host_key = ("virtualization.virtualmachine" if key[0] == vm_ct else "dcim.device", int(key[1]))
        hops.append(
            MemberHop(
                member=_member_ref(m, target, address),
                target=ObjectRef.of(target) if target is not None else None,
                address=address,
                host=host,
                port=m.port,
                weight=m.weight,
                state=m.state,
                match=m.match,
                host_key=host_key,
            )
        )
    return result


def _fhrp_members(group_ids: set[int], user: Any, limit: int) -> dict[int, list[MemberHop]]:
    """Devices and virtual machines whose interfaces are assigned to the FHRP groups."""
    if not group_ids:
        return {}
    assignments = list(
        restricted(FHRPGroupAssignment, user)
        .filter(group_id__in=group_ids)
        .order_by("group_id", "-priority", "pk")[: limit * len(group_ids) + 1]
    )
    infos = host_info([(a.pk, a.interface_type_id, a.interface_id) for a in assignments], user)
    result: dict[int, list[MemberHop]] = {}
    for a in assignments:
        info = infos[a.pk]
        hops = result.setdefault(a.group_id, [])
        if len(hops) < limit:
            hops.append(
                MemberHop(
                    member=None,
                    target=info.interface,
                    address=None,
                    host=info.host,
                    weight=a.priority,
                    host_key=info.host_key,
                )
            )
    return result


def vip_hops_for_ips(
    ip_ids: Iterable[int], user: Any = None, *, member_limit: int = MAX_MEMBERS
) -> dict[int, list[VipHop]]:
    """VIPs (plugin rows and native signals) of the given IP addresses, with members. Bounded query count."""
    wanted = {int(pk) for pk in ip_ids if pk is not None}
    rows = _ip_rows(wanted, user)
    if not rows:
        return {}
    fhrp_ct = content_type_id(FHRPGroup)
    result: dict[int, list[VipHop]] = {}
    vips = list(
        restricted(LoadBalancerVIP, user)
        .filter(ip_address_id__in=list(rows), load_balancer__in=restricted(LoadBalancer, user))
        .select_related("load_balancer", "ip_address")
        .order_by("load_balancer__name", "pk")
    )
    members = _member_hops([v.pk for v in vips], user, member_limit)
    for vip in vips:
        hops, truncated = members.get(vip.pk, ([], False))
        result.setdefault(vip.ip_address_id, []).append(
            VipHop(
                ip_id=vip.ip_address_id,
                kind=vip.load_balancer.kind,
                origin=vip.origin,
                name=vip.name,
                vip=ObjectRef.of(vip),
                load_balancer=ObjectRef.of(vip.load_balancer),
                protocol=vip.protocol,
                port=vip.port,
                hostnames=tuple(vip.hostnames or ()),
                members=hops,
                members_truncated=truncated,
            )
        )
    groups = {int(ip.assigned_object_id): ip.pk for ip in rows.values() if ip.assigned_object_type_id == fhrp_ct}
    fhrp_members = _fhrp_members(set(groups), user, member_limit)
    visible_groups = {g.pk: g for g in restricted(FHRPGroup, user).filter(pk__in=list(groups))} if groups else {}
    for ip in rows.values():
        if ip.role in NATIVE_ROLES:
            result.setdefault(ip.pk, []).append(VipHop(ip_id=ip.pk, kind=str(ip.role), origin=ORIGIN_NETBOX_NATIVE))
        elif ip.assigned_object_type_id == fhrp_ct:
            group = visible_groups.get(int(ip.assigned_object_id))
            result.setdefault(ip.pk, []).append(
                VipHop(
                    ip_id=ip.pk,
                    kind=KIND_FHRP,
                    origin=ORIGIN_NETBOX_NATIVE,
                    name=str(group) if group else "",
                    vip=ObjectRef.of(group) if group else None,
                    protocol=str(group.protocol) if group else None,
                    members=fhrp_members.get(int(ip.assigned_object_id), []) if group else [],
                )
            )
    return result
