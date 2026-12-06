"""Topology graph: a bounded, lazily expanded sub-graph around one object (prompt 5.5, A15; docs/topology.md).

The graph follows the path ``name -> CNAME chain -> IP address -> NAT -> VIP -> members -> VM / device``. It is built
breadth-first from an anchor object, one hop per level, with a fixed number of set-based queries per level (the number
of queries depends on the depth and on which kinds of objects occur, never on how many objects there are).

Visibility (A15): every lookup uses ``restrict(user, "view")``. An object the user may not view is not a node and none
of its edges exists; there is no placeholder, so a hidden name cannot be read from the graph. Hard limits: depth
:data:`MAX_DEPTH`, nodes ``topology_max_nodes`` (at most :data:`HARD_MAX_NODES`); when a limit cuts the graph, the
``truncated`` flag is set.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from dcim.models import Device
from django.utils.translation import gettext as _
from ipam.models import IPAddress
from virtualization.models import VirtualMachine

from netbox_dns_inventory import ui
from netbox_dns_inventory.choices import DNSRecordStateChoices as RecordState
from netbox_dns_inventory.choices import IPAssociationStateChoices as AssocState
from netbox_dns_inventory.conf import plugin_setting
from netbox_dns_inventory.correlation.refs import assignment, content_type_id, host_info, restricted
from netbox_dns_inventory.correlation.vips import vip_marks_for_ips
from netbox_dns_inventory.models import (
    DNSRecord,
    DNSRRset,
    IPAssociation,
    LoadBalancer,
    LoadBalancerMember,
    LoadBalancerVIP,
)

__all__ = (
    "ANCHOR_TYPES",
    "HARD_MAX_NODES",
    "MAX_DEPTH",
    "Edge",
    "Node",
    "Topology",
    "build_topology",
    "edge_label",
    "max_nodes",
    "type_label",
)

MAX_DEPTH = 3
HARD_MAX_NODES = 500
RRTYPE_CNAME = 5
ADDRESS_TYPES = (1, 28)
LINKED_STATES = (AssocState.STATE_CONFIRMED, AssocState.STATE_INFERRED)

# Node types. The first five can be the anchor of a graph and are expandable; ``address`` and ``name`` are leaves.
T_RRSET, T_IP, T_VM, T_DEVICE, T_VIP = "rrset", "ipaddress", "vm", "device", "lb_vip"
T_ADDRESS, T_NAME = "address", "name"
ANCHOR_TYPES = (T_RRSET, T_IP, T_VM, T_DEVICE, T_VIP)
_MODELS: dict[str, Any] = {
    T_RRSET: DNSRRset,
    T_IP: IPAddress,
    T_VM: VirtualMachine,
    T_DEVICE: Device,
    T_VIP: LoadBalancerVIP,
}

# Edge kinds.
E_CNAME, E_RESOLVES, E_NAT, E_ASSIGNED, E_VIP, E_MEMBER = (
    "cname",
    "resolves",
    "nat",
    "assigned",
    "vip",
    "member",
)


def max_nodes() -> int:
    """The configured node limit, clamped to ``1..HARD_MAX_NODES``."""
    try:
        value = int(plugin_setting("topology_max_nodes"))
    except (TypeError, ValueError):
        value = 200
    return max(1, min(value, HARD_MAX_NODES))


def type_label(node_type: str) -> str:
    """Translated name of a node type (legend, table, tooltips)."""
    return str(
        {
            T_RRSET: _("DNS record set"),
            T_IP: _("IP address"),
            T_VM: _("Virtual machine"),
            T_DEVICE: _("Device"),
            T_VIP: _("Load balancer VIP"),
            T_ADDRESS: _("Address"),
            T_NAME: _("Name outside the inventory"),
        }.get(node_type, node_type)
    )


def edge_label(kind: str) -> str:
    """Translated relation of an edge (read from source to target)."""
    return str(
        {
            E_CNAME: _("is an alias (CNAME) for"),
            E_RESOLVES: _("resolves to"),
            E_NAT: _("is translated (NAT) to"),
            E_ASSIGNED: _("is assigned to"),
            E_VIP: _("has the VIP"),
            E_MEMBER: _("has the member"),
        }.get(kind, kind)
    )


@dataclass
class Node:
    id: str
    type: str
    pk: int | None
    label: str
    detail: str = ""
    url: str | None = None
    distance: int = 0
    vip: dict[str, str | None] | None = None

    @property
    def expandable(self) -> bool:
        return self.type in ANCHOR_TYPES and self.pk is not None


@dataclass(frozen=True)
class Edge:
    id: str
    source: str
    target: str
    kind: str


@dataclass
class Topology:
    anchor: str
    depth: int
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    truncated: bool = False
    limit: int = 0

    def node(self, node_id: str) -> Node | None:
        return next((n for n in self.nodes if n.id == node_id), None)


def _nid(node_type: str, pk: Any) -> str:
    return f"{node_type}:{pk}"


class _Builder:
    def __init__(self, user: Any, limit: int) -> None:
        self.user = user
        self.limit = limit
        self.cap = limit + 1  # slice size of every bounded query
        self.nodes: dict[str, Node] = {}
        self.edges: dict[str, Edge] = {}
        self.truncated = False
        self.level = 0
        self.fresh: dict[str, set[int]] = {}  # expandable nodes added in the current level, by type
        self.vip_ip: dict[int, int] = {}  # VIP pk -> IP address pk
        self.ip_text: dict[int, str] = {}  # IP address pk -> address, only for addresses the user may view

    # -- helpers --------------------------------------------------------------------------------------------------
    def add(
        self, node_type: str, pk: int | None, label: str, *, detail: str = "", url: str | None = None
    ) -> str | None:
        """Add a node unless the limit is reached. Returns its ID, or ``None`` when it was not added."""
        node_id = _nid(node_type, pk) if pk is not None else f"{node_type}:{label}"
        if node_id in self.nodes:
            return node_id
        if len(self.nodes) >= self.limit:
            self.truncated = True
            return None
        self.nodes[node_id] = Node(node_id, node_type, pk, label, detail, url, self.level)
        if pk is not None and node_type in ANCHOR_TYPES:
            self.fresh.setdefault(node_type, set()).add(pk)
        return node_id

    def link(self, source: str | None, target: str | None, kind: str) -> None:
        if source and target and source != target:
            edge_id = f"{source}>{kind}>{target}"
            self.edges.setdefault(edge_id, Edge(edge_id, source, target, kind))

    def bounded(self, queryset: Any) -> list[Any]:
        rows = list(queryset[: self.cap])
        if len(rows) > self.limit:
            self.truncated = True
            rows = rows[: self.limit]
        return rows

    @staticmethod
    def url(obj: Any) -> str | None:
        try:
            return str(obj.get_absolute_url())
        except Exception:
            return None

    # -- node factories -------------------------------------------------------------------------------------------
    def add_rrset(self, rrset: Any) -> str | None:
        detail = f"{rrset.rrtype_name} · {rrset.zone.name}"
        return self.add(T_RRSET, rrset.pk, rrset.fqdn, detail=detail, url=self.url(rrset))

    def add_ip(self, ip: Any) -> str | None:
        self.ip_text[ip.pk] = str(ip.address.ip)
        return self.add(T_IP, ip.pk, str(ip.address.ip), detail=str(ip.address), url=self.url(ip))

    def add_host(self, ref: Any) -> str | None:
        node_type = T_VM if ref.model == "virtualization.virtualmachine" else T_DEVICE
        return self.add(node_type, ref.pk, ref.display, url=ref.url)

    def learn_ips(self, pks: Any) -> None:
        """Remember the addresses of these IPs the user may view (one restricted query for all unknown ones)."""
        wanted = {pk for pk in pks if pk is not None and pk not in self.ip_text}
        if wanted:
            for ip in restricted(IPAddress, self.user).filter(pk__in=wanted).only("pk", "address"):
                self.ip_text[ip.pk] = str(ip.address.ip)

    def vip_text(self, vip: Any) -> str:
        """Label from data the user may view: the VIP name, else address, port and protocol, else a neutral text.

        ``str(vip)`` is not used: it reads the IP address through an unrestricted relation (one query per VIP).
        """
        if vip.name:
            return str(vip.name)
        address = self.ip_text.get(vip.ip_address_id)
        if address is None:
            return str(_("VIP #%(pk)s") % {"pk": vip.pk})
        port = f":{vip.port}" if vip.port else ""
        return f"{address}{port}/{vip.protocol}"

    def add_vip(self, vip: Any) -> str | None:
        self.vip_ip[vip.pk] = vip.ip_address_id
        port = f"{vip.protocol}/{vip.port}" if vip.protocol and vip.port else ""
        detail = " · ".join(part for part in (vip.load_balancer.name, port) if part)
        return self.add(T_VIP, vip.pk, self.vip_text(vip), detail=detail, url=self.url(vip))

    # -- anchor ---------------------------------------------------------------------------------------------------
    def seed(self, node_type: str, pk: int) -> bool:
        queryset = restricted(_MODELS[node_type], self.user).filter(pk=pk)
        if node_type == T_RRSET:
            queryset = queryset.select_related("zone")
        elif node_type == T_VIP:
            queryset = queryset.select_related("load_balancer").filter(
                load_balancer__in=restricted(LoadBalancer, self.user)
            )
        obj = queryset.first()
        if obj is None:
            return False
        if node_type == T_VIP:
            self.learn_ips([obj.ip_address_id])
        if node_type == T_RRSET:
            self.add_rrset(obj)
        elif node_type == T_IP:
            self.add_ip(obj)
        elif node_type == T_VIP:
            self.add_vip(obj)
        else:
            self.add(node_type, obj.pk, str(obj), url=self.url(obj))
        return True

    # -- one hop --------------------------------------------------------------------------------------------------
    def expand(self, frontier: dict[str, set[int]]) -> None:
        if frontier.get(T_RRSET):
            self._rrsets(frontier[T_RRSET])
        if frontier.get(T_IP):
            self._ips(frontier[T_IP])
        for node_type in (T_VM, T_DEVICE):
            if frontier.get(node_type):
                self._hosts(node_type, frontier[node_type])
        if frontier.get(T_VIP):
            self._vips(frontier[T_VIP])

    def _visible_ips(self, **lookup: Any) -> list[Any]:
        rows = self.bounded(restricted(IPAddress, self.user).filter(**lookup).order_by("pk"))
        for ip in rows:
            self.ip_text[ip.pk] = str(ip.address.ip)
        return rows

    def _rrsets(self, ids: set[int]) -> None:  # noqa: PLR0912 - four independent lookups, one hop
        rrsets = {r.pk: r for r in restricted(DNSRRset, self.user).filter(pk__in=ids).select_related("zone")}
        records = self.bounded(
            restricted(DNSRecord, self.user)
            .filter(rrset_id__in=list(rrsets))
            .exclude(state=RecordState.STATE_ABSENT)
            .order_by("rrset_id", "pk")
        )
        # Forward: CNAME targets inside the same view, otherwise the bare name.
        cnames = [(r, rrsets[r.rrset_id]) for r in records if rrsets[r.rrset_id].rrtype == RRTYPE_CNAME and r.target_ci]
        targets: dict[tuple[int, str], list[Any]] = {}
        if cnames:
            found = restricted(DNSRRset, self.user).filter(
                fqdn_ci__in={r.target_ci for r, _s in cnames},
                rrtype__in=(*ADDRESS_TYPES, RRTYPE_CNAME),
                zone__view_id__in={s.zone.view_id for _r, s in cnames},
            )
            for target in self.bounded(found.select_related("zone").order_by("fqdn_ci", "rrtype", "pk")):
                targets.setdefault((target.zone.view_id, target.fqdn_ci), []).append(target)
        for record, source in cnames:
            source_id = self.add_rrset(source)
            matches = targets.get((source.zone.view_id, record.target_ci))
            if matches:
                for target in matches:
                    self.link(source_id, self.add_rrset(target), E_CNAME)
            else:
                self.link(source_id, self.add(T_NAME, None, record.target_ci), E_CNAME)
        # Reverse: aliases that point at these names.
        by_name = {(r.zone.view_id, r.fqdn_ci): r for r in rrsets.values()}
        if by_name:
            alias_records = self.bounded(
                restricted(DNSRecord, self.user)
                .filter(
                    target_ci__in={name for _view, name in by_name},
                    rrset__rrtype=RRTYPE_CNAME,
                    rrset__zone__view_id__in={view for view, _name in by_name},
                )
                .exclude(state=RecordState.STATE_ABSENT)
                .select_related("rrset", "rrset__zone")
                .order_by("pk")
            )
            for record in alias_records:
                target_rrset = by_name.get((record.rrset.zone.view_id, record.target_ci))
                if target_rrset is not None:
                    self.link(self.add_rrset(record.rrset), self.add_rrset(target_rrset), E_CNAME)
        # Addresses: the NetBox IP address behind each address record.
        addresses = [r for r in records if rrsets[r.rrset_id].rrtype in ADDRESS_TYPES and r.address]
        links: dict[int, int] = {}
        if addresses:
            for record_id, ip_id in (
                restricted(IPAssociation, self.user)
                .filter(record_id__in=[r.pk for r in addresses], state__in=LINKED_STATES, ip_address__isnull=False)
                .values_list("record_id", "ip_address_id")
            ):
                links.setdefault(record_id, ip_id)
        ips = {ip.pk: ip for ip in self._visible_ips(pk__in=set(links.values()))} if links else {}
        for record in addresses:
            source_id = self.add_rrset(rrsets[record.rrset_id])
            ip = ips.get(links.get(record.pk, 0))
            if ip is not None:
                self.link(source_id, self.add_ip(ip), E_RESOLVES)
            else:
                self.link(source_id, self.add(T_ADDRESS, None, str(record.address)), E_RESOLVES)

    def _ips(self, ids: set[int]) -> None:
        ips = {ip.pk: ip for ip in self._visible_ips(pk__in=ids)}
        # NAT: inside address (forward) and outside addresses (reverse).
        inside = {ip.nat_inside_id for ip in ips.values() if ip.nat_inside_id}
        for other in self._visible_ips(pk__in=inside) if inside else ():
            for ip in (i for i in ips.values() if i.nat_inside_id == other.pk):
                self.link(self.add_ip(ip), self.add_ip(other), E_NAT)
        for other in self._visible_ips(nat_inside_id__in=list(ips)):
            self.link(self.add_ip(other), self.add_ip(ips[other.nat_inside_id]), E_NAT)
        # Host.
        hosts = host_info([assignment(ip) for ip in ips.values()], self.user)
        for pk, info in hosts.items():
            if info.host is not None:
                self.link(self.add_ip(ips[pk]), self.add_host(info.host), E_ASSIGNED)
        # VIPs on these addresses and VIPs these addresses are members of.
        vips = self.bounded(
            restricted(LoadBalancerVIP, self.user)
            .filter(ip_address_id__in=list(ips), load_balancer__in=restricted(LoadBalancer, self.user))
            .select_related("load_balancer")
            .order_by("pk")
        )
        for vip in vips:
            self.link(self.add_ip(ips[vip.ip_address_id]), self.add_vip(vip), E_VIP)
        self._member_of(IPAddress, {pk: _nid(T_IP, pk) for pk in ips})
        # Names that resolve to these addresses.
        pairs = self.bounded(
            restricted(IPAssociation, self.user)
            .filter(ip_address_id__in=list(ips), state__in=LINKED_STATES)
            .values_list("ip_address_id", "record__rrset_id")
            .order_by("ip_address_id", "record__rrset_id")
        )
        rrsets = {
            r.pk: r
            for r in restricted(DNSRRset, self.user)
            .filter(pk__in={rrset_id for _ip, rrset_id in pairs})
            .select_related("zone")
        }
        for ip_id, rrset_id in pairs:
            if rrset_id in rrsets:
                self.link(self.add_rrset(rrsets[rrset_id]), self.add_ip(ips[ip_id]), E_RESOLVES)

    def _hosts(self, node_type: str, ids: set[int]) -> None:
        model = VirtualMachine if node_type == T_VM else Device
        lookup = "vminterface__virtual_machine_id" if node_type == T_VM else "interface__device_id"
        rows = self.bounded(
            restricted(IPAddress, self.user).filter(**{f"{lookup}__in": list(ids)}).order_by("pk").distinct()
        )
        owners = dict(IPAddress.objects.filter(pk__in=[ip.pk for ip in rows]).values_list("pk", lookup))
        for ip in rows:
            owner = owners.get(ip.pk)
            if owner in ids:
                self.link(self.add_ip(ip), _nid(node_type, owner), E_ASSIGNED)
        self._member_of(model, {pk: _nid(node_type, pk) for pk in ids})

    def _member_of(self, model: Any, node_ids: dict[int, str]) -> None:
        """VIPs the given IP addresses, VMs or devices are members of."""
        if not node_ids:
            return
        members = self.bounded(
            restricted(LoadBalancerMember, self.user)
            .filter(
                target_object_type_id=content_type_id(model),
                target_object_id__in=list(node_ids),
                vip__load_balancer__in=restricted(LoadBalancer, self.user),
                vip__in=restricted(LoadBalancerVIP, self.user),
            )
            .select_related("vip", "vip__load_balancer")
            .order_by("pk")
        )
        self.learn_ips({m.vip.ip_address_id for m in members})
        for member in members:
            self.link(self.add_vip(member.vip), node_ids.get(int(member.target_object_id)), E_MEMBER)

    def _vips(self, ids: set[int]) -> None:
        vips = {
            v.pk: v
            for v in restricted(LoadBalancerVIP, self.user)
            .filter(pk__in=ids, load_balancer__in=restricted(LoadBalancer, self.user))
            .select_related("load_balancer")
        }
        addresses = {ip.pk: ip for ip in self._visible_ips(pk__in={v.ip_address_id for v in vips.values()})}
        for vip in vips.values():
            ip = addresses.get(vip.ip_address_id)
            if ip is not None:
                self.link(self.add_ip(ip), self.add_vip(vip), E_VIP)
        members = self.bounded(
            restricted(LoadBalancerMember, self.user).filter(vip_id__in=list(vips)).order_by("vip_id", "-weight", "pk")
        )
        wanted: dict[Any, set[int]] = {IPAddress: set(), VirtualMachine: set(), Device: set()}
        types = {content_type_id(m): m for m in wanted}
        for member in members:
            model = types.get(member.target_object_type_id) if member.target_object_type_id else None
            if model is not None and member.target_object_id is not None:
                wanted[model].add(int(member.target_object_id))
        found: dict[tuple[Any, int], Any] = {}
        for model, pks in wanted.items():
            if pks:
                for obj in self.bounded(restricted(model, self.user).filter(pk__in=pks)):
                    found[(model, obj.pk)] = obj
        for member in members:
            model = types.get(member.target_object_type_id) if member.target_object_type_id else None
            source = self.add_vip(vips[member.vip_id])
            target = found.get((model, int(member.target_object_id))) if model and member.target_object_id else None
            if target is None:
                # A target the user may not view is omitted; a member that was entered as an address only is shown.
                if member.target_object_id is None and member.address:
                    self.link(source, self.add(T_ADDRESS, None, str(member.address)), E_MEMBER)
                continue
            if model is IPAddress:
                self.link(source, self.add_ip(target), E_MEMBER)
            else:
                node_type = T_VM if model is VirtualMachine else T_DEVICE
                self.link(source, self.add(node_type, target.pk, str(target), url=self.url(target)), E_MEMBER)

    # -- result ---------------------------------------------------------------------------------------------------
    def finish(self, anchor: str, depth: int) -> Topology:
        ip_pks = {n.pk for n in self.nodes.values() if n.type == T_IP and n.pk is not None}
        ip_pks |= {self.vip_ip[n.pk] for n in self.nodes.values() if n.type == T_VIP and n.pk in self.vip_ip}
        marks = vip_marks_for_ips(ip_pks, self.user) if ip_pks else {}
        for node in self.nodes.values():
            mark = None
            if node.type == T_IP:
                mark = next(iter(marks.get(node.pk or 0, ())), None)
            elif node.type == T_VIP:
                candidates = marks.get(self.vip_ip.get(node.pk or 0, 0), ())
                mark = next((m for m in candidates if m.vip_id == node.pk), None)
            if mark is not None:
                label = ui.vip_label(mark)
                node.vip = {
                    "label": label,
                    "title": _("Reaches a virtual IP address: %(label)s") % {"label": label},
                    "url": ui.vip_url(mark),
                }
        edges = [e for e in self.edges.values() if e.source in self.nodes and e.target in self.nodes]
        return Topology(
            anchor=anchor,
            depth=depth,
            nodes=sorted(self.nodes.values(), key=lambda n: (n.distance, n.type, n.label.lower(), n.id)),
            edges=sorted(edges, key=lambda e: e.id),
            truncated=self.truncated,
            limit=self.limit,
        )


def build_topology(object_type: str, object_id: int, depth: int, user: Any) -> Topology | None:
    """The sub-graph within ``depth`` hops of an object, or ``None`` when the user may not view the anchor object.

    ``object_type`` is one of :data:`ANCHOR_TYPES`. Hidden objects are omitted; limits set ``truncated``.
    """
    depth = max(1, min(int(depth), MAX_DEPTH))
    builder = _Builder(user, max_nodes())
    if not builder.seed(object_type, object_id):
        return None
    anchor = _nid(object_type, object_id)
    frontier, builder.fresh = builder.fresh, {}
    for level in range(1, depth + 1):
        builder.level = level
        builder.expand(frontier)
        frontier, builder.fresh = builder.fresh, {}
        if not frontier:
            break
    return builder.finish(anchor, depth)
