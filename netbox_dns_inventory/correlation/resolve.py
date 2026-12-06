"""Read-only resolution service for the UI and API (prompt 5.3, A6, A9, A15).

Forward: :func:`resolve_rrset` follows a record set through its CNAME chain (bounded depth, loop and dangling
detection, same DNS view only) to its addresses, then to NetBox: IP address (through ``IPAssociation``), the
interface and device or virtual machine it is assigned to, the NAT inside address (``nat_inside``) and its host, and
VIPs with their members.

Reverse: :func:`names_for_object` lists the DNS names that reach an IP address, virtual machine, device or service:
directly, through NAT (a public IP whose ``nat_inside`` is one of the object's addresses), through a VIP whose
member the object is ("via VIP", grouped by load balancer, NetBox-native FHRP groups included), and CNAME aliases of
all of these.

Every lookup is restricted to what ``user`` may view (``restrict(user, 'view')``): a user without ``view`` on DNS
records gets no names, a user without ``view`` on IP addresses sees no IP objects. Result sizes are bounded and the
number of queries does not depend on the size of the result (it grows only with the CNAME depth actually present,
capped at :data:`MAX_CNAME_DEPTH`). Results are plain dataclasses.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from dcim.models import Device
from django.db.models import Q
from ipam.models import FHRPGroupAssignment, IPAddress, Service
from virtualization.models import VirtualMachine

from netbox_dns_inventory.choices import DNSRecordStateChoices as RecordState
from netbox_dns_inventory.choices import IPAssociationStateChoices as AssocState
from netbox_dns_inventory.models import DNSRecord, DNSRRset, DNSZone, IPAssociation, LoadBalancer, LoadBalancerMember

from .refs import HostInfo, ObjectRef, assignment, content_type_id, host_info, restricted
from .vips import ORIGIN_NETBOX_NATIVE, VipHop, vip_hops_for_ips

__all__ = (
    "MAX_ADDRESSES",
    "MAX_CNAME_DEPTH",
    "MAX_NAMES",
    "AddressHop",
    "CnameStep",
    "NameRef",
    "ResolutionChain",
    "ReverseResult",
    "VipGroup",
    "names_for_object",
    "resolve_rrset",
)

MAX_CNAME_DEPTH = 8
MAX_ADDRESSES = 100
MAX_NAMES = 500

RRTYPE_A, RRTYPE_CNAME, RRTYPE_PTR, RRTYPE_AAAA = 1, 5, 12, 28
ADDRESS_TYPES = (RRTYPE_A, RRTYPE_AAAA)
LINKED_STATES = (AssocState.STATE_CONFIRMED, AssocState.STATE_INFERRED)

STATUS_RESOLVED = "resolved"
STATUS_NO_ADDRESS = "no_address"
STATUS_DANGLING = "dangling"
STATUS_EXTERNAL = "external"
STATUS_LOOP = "loop"
STATUS_DEPTH_EXCEEDED = "depth_exceeded"
STATUS_NOT_ADDRESS_TYPE = "not_address_type"

VIA_DIRECT = "direct"
VIA_NAT = "nat"
VIA_VIP = "vip"


@dataclass(frozen=True)
class CnameStep:
    """One alias hop: ``fqdn`` is an alias for ``target``."""

    fqdn: str
    target: str
    rrset: ObjectRef


@dataclass
class AddressHop:
    """One address of the resolved name and everything NetBox knows about it (read live, never copied)."""

    address: str
    record: ObjectRef | None = None
    association_state: str | None = None
    association_reason: str = ""
    ip: ObjectRef | None = None
    interface: ObjectRef | None = None
    host: ObjectRef | None = None
    fhrp_group: ObjectRef | None = None
    nat_inside: AddressHop | None = None
    nat_outside: list[ObjectRef] = field(default_factory=list)
    vips: list[VipHop] = field(default_factory=list)

    @property
    def is_vip(self) -> bool:
        """True when the address or its NAT inside address is a VIP."""
        return bool(self.vips) or bool(self.nat_inside and self.nat_inside.vips)


@dataclass
class ResolutionChain:
    """Forward resolution of one record set.

    ``status``: ``resolved`` (addresses found), ``no_address`` (the final name has no visible A/AAAA records),
    ``dangling`` (a CNAME target inside an inventoried zone of the view has no visible record set), ``external`` (the
    target is outside every inventoried zone of the view), ``loop``, ``depth_exceeded`` or ``not_address_type``
    (the record set is neither A, AAAA nor CNAME).
    """

    rrset: ObjectRef
    fqdn: str
    rrtype: int
    view_id: int
    status: str
    cname_chain: list[CnameStep] = field(default_factory=list)
    addresses: list[AddressHop] = field(default_factory=list)
    truncated: bool = False

    @property
    def is_vip(self) -> bool:
        return any(hop.is_vip for hop in self.addresses)


@dataclass
class NameRef:
    """A DNS name that reaches an object, and how."""

    rrset: ObjectRef
    record_id: int
    fqdn: str
    rrtype: int
    view_id: int
    address: str
    via: str
    through: ObjectRef | None = None
    association_state: str | None = None
    alias_of: str | None = None
    load_balancer: ObjectRef | None = None
    vip: ObjectRef | None = None
    vip_origin: str | None = None


@dataclass
class VipGroup:
    """Names reaching an object through VIPs of one load balancer (or one native VIP signal)."""

    key: str
    kind: str
    origin: str
    load_balancer: ObjectRef | None
    vips: list[ObjectRef] = field(default_factory=list)
    names: list[NameRef] = field(default_factory=list)


@dataclass
class ReverseResult:
    """DNS names that reach an IP address, virtual machine, device or service."""

    object: ObjectRef
    ip_addresses: list[ObjectRef] = field(default_factory=list)
    direct: list[NameRef] = field(default_factory=list)
    ptr: list[NameRef] = field(default_factory=list)
    via_nat: list[NameRef] = field(default_factory=list)
    via_vip: list[VipGroup] = field(default_factory=list)
    vips: list[VipHop] = field(default_factory=list)
    truncated: bool = False

    @property
    def is_empty(self) -> bool:
        return not (self.direct or self.ptr or self.via_nat or self.via_vip or self.vips)


#
# Forward
#


def _under_zone(name: str, zones: Iterable[str]) -> bool:
    return any(name == zone or name.endswith("." + zone) for zone in zones)


def _follow_cnames(rrset: Any, user: Any, max_depth: int) -> tuple[list[CnameStep], list[Any], str]:
    """Follow the alias chain of ``rrset``. Returns the steps, the final A/AAAA record sets and a status."""
    steps: list[CnameStep] = []
    current = [rrset]
    seen = {rrset.fqdn_ci}
    view_id = rrset.zone.view_id
    for _depth in range(max_depth + 1):
        cnames = [r for r in current if r.rrtype == RRTYPE_CNAME]
        final = [r for r in current if r.rrtype in ADDRESS_TYPES]
        if not cnames or final:
            return steps, final, STATUS_RESOLVED if final else STATUS_NO_ADDRESS
        alias = cnames[0]
        target = (
            restricted(DNSRecord, user)
            .filter(rrset=alias)
            .exclude(state=RecordState.STATE_ABSENT)
            .order_by("target_ci")
            .values_list("target_ci", flat=True)
            .first()
        )
        if not target:
            return steps, [], STATUS_NO_ADDRESS
        steps.append(CnameStep(fqdn=alias.fqdn, target=target, rrset=ObjectRef.of(alias)))
        if target in seen:
            return steps, [], STATUS_LOOP
        if len(steps) > max_depth:
            return steps, [], STATUS_DEPTH_EXCEEDED
        seen.add(target)
        current = list(
            restricted(DNSRRset, user)
            .filter(zone__view_id=view_id, fqdn_ci=target, rrtype__in=(RRTYPE_A, RRTYPE_AAAA, RRTYPE_CNAME))
            .select_related("zone")
            .order_by("rrtype", "pk")
        )
        if not current:
            zones = restricted(DNSZone, user).filter(view_id=view_id).values_list("name_ci", flat=True)
            return steps, [], STATUS_DANGLING if _under_zone(target, zones) else STATUS_EXTERNAL
    return steps, [], STATUS_DEPTH_EXCEEDED  # pragma: no cover - the loop returns before


def _address_hops(records: list[Any], user: Any) -> list[AddressHop]:
    """NetBox context of address records. A bounded number of queries for any number of records."""
    assocs: dict[int, Any] = {}
    for a in (
        restricted(IPAssociation, user)
        .filter(record_id__in=[r.pk for r in records])
        .order_by("record_id", "-ip_address_id")
    ):
        assocs.setdefault(a.record_id, a)
    ip_ids = {a.ip_address_id for a in assocs.values() if a.ip_address_id}
    ips = {ip.pk: ip for ip in restricted(IPAddress, user).filter(pk__in=ip_ids)} if ip_ids else {}
    inside_ids = {ip.nat_inside_id for ip in ips.values() if ip.nat_inside_id}
    inside = {ip.pk: ip for ip in restricted(IPAddress, user).filter(pk__in=inside_ids)} if inside_ids else {}
    outside: dict[int, list[ObjectRef]] = {}
    if ips:
        for ip in restricted(IPAddress, user).filter(nat_inside_id__in=list(ips)).order_by("pk"):
            outside.setdefault(int(ip.nat_inside_id), []).append(ObjectRef.of(ip))
    every = {**ips, **inside}
    hosts = host_info([assignment(ip) for ip in every.values()], user)
    vips = vip_hops_for_ips(list(every), user)

    def hop_for(ip: Any, address: str) -> AddressHop:
        info = hosts.get(ip.pk) or HostInfo()
        return AddressHop(
            address=address,
            ip=ObjectRef.of(ip),
            interface=info.interface,
            host=info.host,
            fhrp_group=info.fhrp_group,
            nat_outside=outside.get(ip.pk, []),
            vips=vips.get(ip.pk, []),
        )

    hops = []
    for record in records:
        address = str(record.address)
        assoc = assocs.get(record.pk)
        ip = ips.get(assoc.ip_address_id) if assoc and assoc.ip_address_id else None
        hop = hop_for(ip, address) if ip is not None else AddressHop(address=address)
        hop.record = ObjectRef.of(record)
        hop.association_state = assoc.state if assoc else None
        hop.association_reason = assoc.reason if assoc else ""
        if ip is not None and ip.nat_inside_id in inside:
            inner = inside[ip.nat_inside_id]
            hop.nat_inside = hop_for(inner, str(inner.address.ip))
        hops.append(hop)
    return hops


def resolve_rrset(
    rrset: DNSRRset | int,
    user: Any,
    *,
    max_depth: int = MAX_CNAME_DEPTH,
    max_addresses: int = MAX_ADDRESSES,
) -> ResolutionChain | None:
    """Resolve a record set (instance or ID) for ``user``. ``None`` when the user may not view it.

    Example (A9): ``app.example.com CNAME lb.example.com``, ``lb.example.com A 192.0.2.10``, 192.0.2.10 is the
    address of a manual HAProxy VIP with three members. The chain has one ``CnameStep``, one ``AddressHop`` whose
    ``vips[0]`` names the load balancer and lists the members with their virtual machines.
    """
    pk = rrset.pk if isinstance(rrset, DNSRRset) else int(rrset)
    start = restricted(DNSRRset, user).filter(pk=pk).select_related("zone").first()
    if start is None:
        return None
    chain = ResolutionChain(
        rrset=ObjectRef.of(start),
        fqdn=start.fqdn,
        rrtype=start.rrtype,
        view_id=start.zone.view_id,
        status=STATUS_NOT_ADDRESS_TYPE,
    )
    if start.rrtype not in (*ADDRESS_TYPES, RRTYPE_CNAME):
        return chain
    chain.cname_chain, final, chain.status = _follow_cnames(start, user, max_depth)
    if not final:
        return chain
    records = list(
        restricted(DNSRecord, user)
        .filter(rrset__in=final, address__isnull=False)
        .exclude(state=RecordState.STATE_ABSENT)
        .select_related("rrset")
        .order_by("rrset__rrtype", "address", "pk")[: max_addresses + 1]
    )
    chain.truncated = len(records) > max_addresses
    chain.addresses = _address_hops(records[:max_addresses], user)
    if not chain.addresses:
        chain.status = STATUS_NO_ADDRESS
    return chain


#
# Reverse
#


def _object_ips(obj: Any, user: Any) -> list[Any]:
    """The IP addresses of an IP address, virtual machine, device or service (restricted)."""
    queryset = restricted(IPAddress, user)
    if isinstance(obj, IPAddress):
        return list(queryset.filter(pk=obj.pk))
    if isinstance(obj, VirtualMachine):
        return list(queryset.filter(vminterface__virtual_machine=obj).distinct().order_by("pk"))
    if isinstance(obj, Device):
        return list(queryset.filter(interface__device=obj).distinct().order_by("pk"))
    if isinstance(obj, Service):
        own = list(queryset.filter(pk__in=obj.ipaddresses.values("pk")).order_by("pk"))
        if own or obj.parent is None:
            return own
        parent = obj.parent
        if isinstance(parent, VirtualMachine | Device):
            return _object_ips(parent, user)
        return list(queryset.filter(fhrpgroup=parent).order_by("pk"))
    raise TypeError("names_for_object supports IPAddress, VirtualMachine, Device and Service objects")


def _host_keys(obj: Any) -> list[tuple[int, int]]:
    """(content type ID, pk) of the object itself when members can point at it (VM or device)."""
    if isinstance(obj, VirtualMachine | Device):
        return [(content_type_id(type(obj)), int(obj.pk))]
    if isinstance(obj, Service) and isinstance(obj.parent, VirtualMachine | Device):
        return [(content_type_id(type(obj.parent)), int(obj.parent.pk))]
    return []


def _names_by_ip(ip_ids: Iterable[int], user: Any, limit: int) -> tuple[dict[int, list[NameRef]], bool]:
    """Names whose records are linked to the IPs (confirmed or inferred associations), visible to ``user``."""
    ids = {int(pk) for pk in ip_ids}
    if not ids:
        return {}, False
    rows = list(
        restricted(IPAssociation, user)
        .filter(ip_address_id__in=ids, state__in=LINKED_STATES)
        .select_related("record__rrset__zone")
        .order_by("record__rrset__fqdn_ci", "record__rrset__rrtype", "pk")[: limit + 1]
    )
    result: dict[int, list[NameRef]] = {}
    for a in rows[:limit]:
        rrset = a.record.rrset
        result.setdefault(a.ip_address_id, []).append(
            NameRef(
                rrset=ObjectRef.of(rrset),
                record_id=a.record_id,
                fqdn=rrset.fqdn,
                rrtype=rrset.rrtype,
                view_id=rrset.zone.view_id,
                address=str(a.address),
                via=VIA_DIRECT,
                association_state=a.state,
            )
        )
    return result, len(rows) > limit


def _aliases(names: list[NameRef], user: Any, limit: int, max_depth: int) -> list[NameRef]:
    """CNAMEs (in the same view) that point, possibly through other CNAMEs, at the given names."""
    result: list[NameRef] = []
    frontier = {(n.view_id, _fqdn_ci(n.fqdn)): n for n in names if n.rrtype != RRTYPE_PTR}
    seen = set(frontier)
    for _depth in range(max_depth):
        if not frontier or len(result) >= limit:
            break
        rows = (
            restricted(DNSRecord, user)
            .filter(rrset__rrtype=RRTYPE_CNAME, target_ci__in={name for _view, name in frontier})
            .exclude(state=RecordState.STATE_ABSENT)
            .select_related("rrset__zone")
            .order_by("rrset__fqdn_ci", "pk")[: limit + 1]
        )
        following: dict[tuple[int, str], NameRef] = {}
        for record in rows:
            rrset = record.rrset
            origin = frontier.get((rrset.zone.view_id, record.target_ci))
            key = (rrset.zone.view_id, rrset.fqdn_ci)
            if origin is None or key in seen:
                continue
            seen.add(key)
            alias = NameRef(
                rrset=ObjectRef.of(rrset),
                record_id=record.pk,
                fqdn=rrset.fqdn,
                rrtype=rrset.rrtype,
                view_id=rrset.zone.view_id,
                address=origin.address,
                via=origin.via,
                through=origin.through,
                association_state=origin.association_state,
                alias_of=origin.fqdn,
                load_balancer=origin.load_balancer,
                vip=origin.vip,
                vip_origin=origin.vip_origin,
            )
            result.append(alias)
            following[key] = alias
        frontier = following
    return result[:limit]


def _fqdn_ci(name: str) -> str:
    lowered = name.lower()
    return lowered if lowered.endswith(".") else lowered + "."


def _member_vips(obj: Any, ips: list[Any], user: Any) -> list[Any]:
    """Member rows (restricted) whose target is one of the IPs or the object itself, or whose address is an IP."""
    ip_ct = content_type_id(IPAddress)
    query = Q(target_object_type_id=ip_ct, target_object_id__in=[ip.pk for ip in ips])
    hosts = [str(ip.address.ip) for ip in ips]
    if hosts:
        query |= Q(target_object_type__isnull=True, address__in=hosts)
    for ct_id, pk in _host_keys(obj):
        query |= Q(target_object_type_id=ct_id, target_object_id=pk)
    return list(
        restricted(LoadBalancerMember, user)
        .filter(query)
        .filter(vip__load_balancer__in=restricted(LoadBalancer, user))
        .select_related("vip__load_balancer", "vip__ip_address")
        .order_by("vip__load_balancer__name", "vip_id", "pk")[:MAX_ADDRESSES]
    )


def _fhrp_vip_ips(obj: Any, ips: list[Any], user: Any) -> dict[int, Any]:
    """Native VIPs: IP addresses of FHRP groups that the object's interfaces belong to."""
    interfaces: list[tuple[int, int]] = []
    for _pk, ct_id, obj_id in (assignment(ip) for ip in ips):
        if ct_id is not None and obj_id is not None:
            interfaces.append((int(ct_id), int(obj_id)))
    if not interfaces:
        return {}
    query = Q()
    for ct_id, obj_id in interfaces:
        query |= Q(interface_type_id=ct_id, interface_id=obj_id)
    groups = restricted(FHRPGroupAssignment, user).filter(query).values("group_id")
    return {ip.pk: ip for ip in restricted(IPAddress, user).filter(fhrpgroup__in=groups)}


def _vip_groups(obj: Any, ips: list[Any], user: Any, limit: int) -> tuple[list[VipGroup], bool]:
    """Names of the VIPs the object is a member of (plugin VIPs per load balancer, FHRP groups), with NAT outside."""
    members = _member_vips(obj, ips, user)
    fhrp_ips = _fhrp_vip_ips(obj, ips, user)
    vip_ip_ids = {m.vip.ip_address_id for m in members} | set(fhrp_ips)
    vip_outside = (
        list(restricted(IPAddress, user).filter(nat_inside_id__in=vip_ip_ids).order_by("pk")) if vip_ip_ids else []
    )
    vip_names, vip_truncated = _names_by_ip(vip_ip_ids | {ip.pk for ip in vip_outside}, user, limit)
    inside_of = {ip.pk: int(ip.nat_inside_id) for ip in vip_outside}
    groups: dict[str, VipGroup] = {}
    vip_refs = {ip.pk: ObjectRef.of(ip) for ip in restricted(IPAddress, user).filter(pk__in=vip_ip_ids)}
    vips_by_ip: dict[int, dict[int, Any]] = {}
    for member in members:
        vips_by_ip.setdefault(member.vip.ip_address_id, {})[member.vip_id] = member.vip
    for ip_id in sorted(vip_ip_ids | set(inside_of)):
        vip_ip = inside_of.get(ip_id, ip_id)
        for name in vip_names.get(ip_id, []):
            if name.rrtype == RRTYPE_PTR:
                continue
            name.through = vip_refs.get(vip_ip)
            for vip in vips_by_ip.get(vip_ip, {}).values():
                lb = vip.load_balancer
                group = groups.setdefault(
                    f"lb:{lb.pk}",
                    VipGroup(key=f"lb:{lb.pk}", kind=lb.kind, origin=vip.origin, load_balancer=ObjectRef.of(lb)),
                )
                ref = ObjectRef.of(vip)
                if ref not in group.vips:
                    group.vips.append(ref)
                group.names.append(
                    _copy(name, via=VIA_VIP, load_balancer=group.load_balancer, vip=ref, vip_origin=vip.origin)
                )
            if vip_ip in fhrp_ips:
                fhrp_ip = fhrp_ips[vip_ip]
                key = f"fhrp:{fhrp_ip.assigned_object_id}"
                group = groups.setdefault(
                    key, VipGroup(key=key, kind="fhrp", origin=ORIGIN_NETBOX_NATIVE, load_balancer=None)
                )
                group.names.append(_copy(name, via=VIA_VIP, vip_origin=ORIGIN_NETBOX_NATIVE))
    ordered = sorted(groups.values(), key=lambda g: (g.load_balancer.display if g.load_balancer else "", g.key))
    return ordered, vip_truncated


def _add_aliases(result: ReverseResult, user: Any, limit: int, max_depth: int) -> None:
    """Add CNAME aliases of the found names to the bucket of the name they point at."""
    alias_limit = max(limit - len(result.direct) - len(result.via_nat), 0)
    sources = result.direct + result.via_nat + [n for g in result.via_vip for n in g.names]
    for alias in _aliases(sources, user, alias_limit, max_depth):
        if alias.via == VIA_DIRECT:
            result.direct.append(alias)
        elif alias.via == VIA_NAT:
            result.via_nat.append(alias)
        else:
            for group in result.via_vip:
                if any(n.fqdn == alias.alias_of and n.vip == alias.vip for n in group.names):
                    group.names.append(alias)
                    break


def names_for_object(obj: Any, user: Any, *, limit: int = MAX_NAMES, max_depth: int = MAX_CNAME_DEPTH) -> ReverseResult:
    """DNS names reaching an ``IPAddress``, ``VirtualMachine``, ``Device`` or ``Service``, for ``user``.

    ``direct``: A/AAAA records linked to the object's IP addresses; ``ptr``: PTR records of them; ``via_nat``: names of
    NAT outside addresses; ``via_vip``: names of VIPs the object is a member of (plugin VIPs grouped by load balancer,
    plus FHRP groups the object's interfaces belong to); CNAME aliases are added to the group of the name they point
    at (``alias_of``). ``vips`` lists the VIPs the object's own addresses are (with their members), for VIP pages.
    """
    result = ReverseResult(object=ObjectRef.of(obj))
    ips = _object_ips(obj, user)
    result.ip_addresses = [ObjectRef.of(ip) for ip in ips]
    ip_ids = [ip.pk for ip in ips]
    by_ip, truncated = _names_by_ip(ip_ids, user, limit)
    for names in by_ip.values():
        for name in names:
            (result.ptr if name.rrtype == RRTYPE_PTR else result.direct).append(name)

    outside = list(restricted(IPAddress, user).filter(nat_inside_id__in=ip_ids).order_by("pk")) if ip_ids else []
    nat_names, nat_truncated = _names_by_ip([ip.pk for ip in outside], user, limit)
    outside_refs = {ip.pk: ObjectRef.of(ip) for ip in outside}
    for ip_id, names in nat_names.items():
        for name in names:
            if name.rrtype != RRTYPE_PTR:
                name.via, name.through = VIA_NAT, outside_refs[ip_id]
                result.via_nat.append(name)

    result.via_vip, vip_truncated = _vip_groups(obj, ips, user, limit)

    _add_aliases(result, user, limit, max_depth)
    result.vips = [hop for hops in vip_hops_for_ips(ip_ids, user).values() for hop in hops]
    result.truncated = truncated or nat_truncated or vip_truncated
    return result


def _copy(name: NameRef, **changes: Any) -> NameRef:
    values = {**name.__dict__, **changes}
    return NameRef(**values)
