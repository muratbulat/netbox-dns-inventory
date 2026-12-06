"""Plain result types and permission-aware bulk lookups shared by the resolution, marking and comparison services.

Every lookup takes the requesting ``user`` and applies ``restrict(user, 'view')`` (A15). ``user=None`` means an
internal caller (jobs, findings) that sees everything; UI and API code must always pass the request user.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from dcim.models import Device, Interface
from django.contrib.contenttypes.models import ContentType
from ipam.models import FHRPGroup, IPAddress
from virtualization.models import VirtualMachine, VMInterface

__all__ = (
    "HostInfo",
    "ObjectRef",
    "assignment",
    "content_type_id",
    "host_info",
    "ip_refs",
    "restricted",
    "visible_pks",
)


@dataclass(frozen=True)
class ObjectRef:
    """A NetBox or plugin object the requesting user may view: model label, primary key, display text, URL."""

    model: str
    pk: int
    display: str
    url: str | None = None

    @classmethod
    def of(cls, obj: Any) -> ObjectRef:
        try:
            url: str | None = str(obj.get_absolute_url())
        except Exception:
            url = None
        return cls(model=str(obj._meta.label_lower), pk=int(obj.pk), display=str(obj), url=url)


def restricted(model: Any, user: Any) -> Any:
    """``model.objects.all()``, restricted to what ``user`` may view (unrestricted for ``user=None``)."""
    queryset = model.objects.all()
    if user is None:
        return queryset
    return queryset.restrict(user, "view")


def visible_pks(model: Any, pks: Iterable[int], user: Any) -> set[int]:
    """The subset of ``pks`` that ``user`` may view. One query (none when ``pks`` is empty)."""
    wanted = {int(pk) for pk in pks if pk is not None}
    if not wanted:
        return set()
    return set(restricted(model, user).filter(pk__in=wanted).values_list("pk", flat=True))


def content_type_id(model: Any) -> int:
    """Content type ID of a model (cached by Django after the first lookup)."""
    return int(ContentType.objects.get_for_model(model).pk)


@dataclass
class HostInfo:
    """What an IP address is assigned to: interface and its device or virtual machine, or an FHRP group."""

    interface: ObjectRef | None = None
    host: ObjectRef | None = None
    fhrp_group: ObjectRef | None = None
    host_key: tuple[str, int] | None = None  # (model label, pk) even when the host is not visible
    extra: dict[str, Any] = field(default_factory=dict)


def assignment(ip: Any) -> tuple[int, int | None, int | None]:
    """``(pk, assigned_object_type_id, assigned_object_id)`` of an ``IPAddress``, the input of :func:`host_info`."""
    return int(ip.pk), ip.assigned_object_type_id, ip.assigned_object_id


def host_info(assignments: Iterable[tuple[int, int | None, int | None]], user: Any) -> dict[int, HostInfo]:
    """What each key is assigned to, from ``(key, content type ID, object ID)`` tuples (see :func:`assignment`).

    Interfaces and VM interfaces resolve to their device or virtual machine; FHRP groups are reported as such. At
    most seven queries, whatever the number of keys; objects the user may not view are left empty.
    """
    iface_ct, vmiface_ct, fhrp_ct = (content_type_id(m) for m in (Interface, VMInterface, FHRPGroup))
    by_type: dict[int, dict[int, list[int]]] = {iface_ct: {}, vmiface_ct: {}, fhrp_ct: {}}
    result: dict[int, HostInfo] = {}
    for key, ct_id, obj_id in assignments:
        result[key] = HostInfo()
        if ct_id in by_type and obj_id is not None:
            by_type[ct_id].setdefault(int(obj_id), []).append(key)
    hosts: dict[tuple[str, int], list[int]] = {}
    for ct_id, model, parent in ((iface_ct, Interface, "device"), (vmiface_ct, VMInterface, "virtual_machine")):
        if by_type[ct_id]:
            _interfaces(model, parent, by_type[ct_id], user, result=result, hosts=hosts)
    for label, model in (("dcim.device", Device), ("virtualization.virtualmachine", VirtualMachine)):
        ids = [pk for (m, pk) in hosts if m == label]
        if not ids:
            continue
        for obj in restricted(model, user).filter(pk__in=ids):
            for ip_id in hosts[(label, obj.pk)]:
                result[ip_id].host = ObjectRef.of(obj)
    if by_type[fhrp_ct]:
        for group in restricted(FHRPGroup, user).filter(pk__in=list(by_type[fhrp_ct])):
            for ip_id in by_type[fhrp_ct][group.pk]:
                result[ip_id].fhrp_group = ObjectRef.of(group)
    return result


def _interfaces(
    model: Any,
    parent: str,
    wanted: dict[int, list[int]],
    user: Any,
    *,
    result: dict[int, HostInfo],
    hosts: dict[tuple[str, int], list[int]],
) -> None:
    """Fill in the interfaces of ``wanted`` ({interface pk: keys}) and collect their hosts. Two queries."""
    rows = model.objects.filter(pk__in=list(wanted)).values_list("pk", f"{parent}_id")
    visible = {i.pk: i for i in restricted(model, user).filter(pk__in=list(wanted))}
    host_model = "dcim.device" if parent == "device" else "virtualization.virtualmachine"
    for pk, host_id in rows:
        for key in wanted[pk]:
            info = result[key]
            if pk in visible:
                info.interface = ObjectRef.of(visible[pk])
            if host_id is not None:
                info.host_key = (host_model, int(host_id))
                hosts.setdefault(info.host_key, []).append(key)


def ip_refs(ip_ids: Iterable[int], user: Any) -> dict[int, ObjectRef]:
    """Object references of the IP addresses the user may view. One query."""
    ids = {int(pk) for pk in ip_ids if pk is not None}
    if not ids:
        return {}
    return {ip.pk: ObjectRef.of(ip) for ip in restricted(IPAddress, user).filter(pk__in=ids)}
