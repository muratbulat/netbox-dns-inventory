"""Findings visible together with their target, and the redaction of ``details`` per user (A15, ADR-0009).

A finding copies data into ``details``. Two rules keep that data inside what the reader may view:

1. **Target gate** (``visible_findings``): a finding is listed only when the user may view its *target* (a record
   and its record set, a record set, a zone, a source, a run, a VIP, a member, or a NetBox object). A target of any
   other type is listed for superusers only (fail closed).
2. **Redaction** (``details_for_user``): ``details`` also name *other* objects than the target: the names of other
   record sets on the same address, the PTR names of reverse zones, the device or virtual machine that holds an IP
   address, the source names of a divergence, the members of a CNAME chain. Every such entry is kept only when the
   user may view that object (its own restricted queryset); the others are removed and counted in ``hidden_count``
   (a number only). The checks are batched: one query per object type for a whole page of findings, none for a
   superuser or for a user who is unconstrained on the model in question.

``details_for_user`` is the single source of truth. ``DNSFindingQuerySet.restrict()`` applies it to every finding it
loads, so the REST API, GraphQL, the UI (list, detail, exports), the report tables, the report exports and the "why"
text all see the redacted data. A reader without a request user (event rule payloads, which are rendered once for
every receiver) gets the target-only data: every entry about another object is removed.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from typing import Any

from dcim.models import Device
from django.contrib.contenttypes.models import ContentType
from django.db.models import Q
from ipam.models import IPAddress
from virtualization.models import VirtualMachine

from netbox_dns_inventory.models import (
    DNSRecord,
    DNSRRset,
    DNSSource,
    DNSView,
    DNSZone,
    LoadBalancer,
    LoadBalancerMember,
    LoadBalancerVIP,
    SyncRun,
)

__all__ = ("HIDDEN_COUNT", "REPORT_TARGET_MODELS", "details_for_user", "redact_findings", "visible_findings")

# Target types a non-superuser may see findings of, each through its own ``restrict(user, "view")``.
REPORT_TARGET_MODELS = (
    DNSRecord,
    DNSRRset,
    DNSZone,
    DNSView,
    DNSSource,
    SyncRun,
    LoadBalancerVIP,
    LoadBalancerMember,
)
HIDDEN_COUNT = "hidden_count"
PTR = 12
_STRICT = "strict"  # marker value: redacted without a user (target-only data)


def visible_findings(queryset: Any, user: Any) -> Any:
    """Narrow a finding queryset (already restricted to ``user``) to findings whose target the user may view."""
    if user is None:
        return queryset
    allowed = Q()
    for model in REPORT_TARGET_MODELS:
        object_type = ContentType.objects.get_for_model(model)
        base = model.objects.all()
        visible = base.restrict(user, "view")
        if visible is base:  # unconstrained: every target of this type is visible
            allowed |= Q(object_type=object_type)
        else:
            allowed |= Q(object_type=object_type, object_id__in=visible.values("pk"))
    if getattr(user, "is_superuser", False):
        allowed |= ~Q(object_type__in=[ContentType.objects.get_for_model(m) for m in REPORT_TARGET_MODELS])
        allowed |= Q(object_type__isnull=True)
    return queryset.filter(allowed)


def _norm_ip(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return str(value)


class _Visible:
    """
    Collects the objects named by a page of findings, resolves them in one query per type against the user's
    restricted querysets, and answers "may the user view this object?". Without a user nothing is visible.
    """

    def __init__(self, user: Any) -> None:
        self.user = user
        self.superuser = bool(user is not None and getattr(user, "is_superuser", False) and user.is_active)
        self.wanted: dict[str, set[Any]] = {}
        self.found: dict[str, set[Any]] = {}
        self._open: dict[type, bool] = {}

    def unconstrained(self, model: type) -> bool:
        """True when the user may view every object of ``model`` (a superuser, or an unconstrained permission)."""
        if self.user is None:
            return False
        if self.superuser:
            return True
        if model not in self._open:
            base = model.objects.all()  # type: ignore[attr-defined]
            self._open[model] = bool(base.restrict(self.user, "view") is base)
        return self._open[model]

    def want(self, key: str, value: Any) -> Any:
        self.wanted.setdefault(key, set()).add(value)
        return value

    def has(self, key: str, value: Any) -> bool:
        if self.user is None:
            return False
        return value in self.found.get(key, ())

    def resolve(self) -> None:
        if self.user is None:
            return
        for key, values in self.wanted.items():
            resolver = _RESOLVERS[key]
            self.found[key] = resolver(self, values)

    def restricted(self, model: type) -> Any:
        return model.objects.restrict(self.user, "view")  # type: ignore[attr-defined]


def _resolve_rrset(v: _Visible, values: set[Any]) -> set[Any]:
    """(view id, fqdn_ci) of the record sets the user may view."""
    if v.unconstrained(DNSRRset):
        return set(values)
    rows = v.restricted(DNSRRset).filter(
        zone__view_id__in={view for view, _n in values}, fqdn_ci__in={n for _v, n in values}
    )
    return set(rows.values_list("zone__view_id", "fqdn_ci")) & set(values)


def _resolve_ptr(v: _Visible, values: set[Any]) -> set[Any]:
    """(view id, address, target) of PTR records the user may view."""
    if v.unconstrained(DNSRecord):
        return set(values)
    rows = v.restricted(DNSRecord).filter(
        rrset__rrtype=PTR,
        rrset__zone__view_id__in={x[0] for x in values},
        address__in={x[1] for x in values},
        target_ci__in={x[2] for x in values},
    )
    found = {
        (view, _norm_ip(address), target)
        for view, address, target in rows.values_list("rrset__zone__view_id", "address", "target_ci")
    }
    return found & set(values)


def _by_pk(model: type) -> Any:
    def resolve(v: _Visible, values: set[Any]) -> set[Any]:
        if v.unconstrained(model):
            return set(values)
        return set(v.restricted(model).filter(pk__in=values).values_list("pk", flat=True))

    return resolve


def _by_name(model: type) -> Any:
    def resolve(v: _Visible, values: set[Any]) -> set[Any]:
        if v.unconstrained(model):
            return set(values)
        return set(v.restricted(model).filter(name__in=values).values_list("name", flat=True))

    return resolve


def _resolve_zone(v: _Visible, values: set[Any]) -> set[Any]:
    """(view id, zone name case-folded) of the zones the user may view."""
    if v.unconstrained(DNSZone):
        return set(values)
    rows = v.restricted(DNSZone).filter(view_id__in={x[0] for x in values}, name_ci__in={x[1] for x in values})
    return set(rows.values_list("view_id", "name_ci")) & set(values)


_RESOLVERS: dict[str, Any] = {
    "rrset": _resolve_rrset,
    "ptr": _resolve_ptr,
    "device": _by_pk(Device),
    "vm": _by_pk(VirtualMachine),
    "device_name": _by_name(Device),
    "vm_name": _by_name(VirtualMachine),
    "ip": _by_pk(IPAddress),
    "zone": _resolve_zone,
    "source": _by_name(DNSSource),
    "lb": _by_name(LoadBalancer),
    "vip": _by_name(LoadBalancerVIP),
}


class _Redactor:
    """Two passes over a page of findings: ``collect`` names what is needed, ``apply`` builds the redacted copy."""

    def __init__(self, user: Any) -> None:
        self.v = _Visible(user)

    # -- helpers -------------------------------------------------------------------------------------------
    @staticmethod
    def _bump(details: dict[str, Any], count: int) -> None:
        if count > 0:
            details[HIDDEN_COUNT] = int(details.get(HIDDEN_COUNT) or 0) + count

    @staticmethod
    def _names(details: dict[str, Any], key: str) -> list[str]:
        value = details.get(key)
        return [str(item) for item in value] if isinstance(value, list) else []

    def _host(self, facts: dict[str, Any]) -> tuple[str, Any] | None:
        """Lookup of the device or virtual machine named by an unused-reason fact, by key when the row has one."""
        host_id, model = facts.get("host_id"), facts.get("host_model")
        if host_id is not None and model in ("device", "virtualmachine"):
            return ("device" if model == "device" else "vm", int(host_id))
        return None

    # -- pass 1 --------------------------------------------------------------------------------------------
    def collect(self, kind: str, view_id: int | None, d: dict[str, Any]) -> None:  # noqa: PLR0912
        v = self.v
        if kind == "ip_multi_name":
            for name in self._names(d, "other_names"):
                v.want("rrset", (view_id, name))
        elif kind == "fwd_rev_mismatch":
            for name in self._names(d, "ptr_names"):
                v.want("ptr", (view_id, _norm_ip(d.get("address")), name))
        elif kind == "unused_candidate":
            for facts in (d.get("reasons") or {}).values():
                if isinstance(facts, dict):
                    self._collect_reason(view_id, facts)
        elif kind == "replica_divergence":
            for name in self._names(d, "present_on") + self._names(d, "missing_on"):
                v.want("source", name)
        elif kind == "mass_deletion_held":
            if d.get("source"):
                v.want("source", str(d["source"]))
            if d.get("zone"):
                v.want("zone", (view_id, str(d["zone"]).lower()))
        elif kind in ("vip_without_dns", "dns_to_vip_without_members", "member_ip_not_in_netbox"):
            if d.get("load_balancer"):
                v.want("lb", str(d["load_balancer"]))
            if kind == "member_ip_not_in_netbox" and d.get("vip"):
                v.want("vip", str(d["vip"]))

    def _collect_reason(self, view_id: int | None, facts: dict[str, Any]) -> None:
        v = self.v
        if facts.get("ip_id") is not None:
            v.want("ip", int(facts["ip_id"]))
        host = self._host(facts)
        if host is not None:
            v.want(*host)
        elif facts.get("host"):
            v.want("device_name", str(facts["host"]))
            v.want("vm_name", str(facts["host"]))
        if facts.get("target_zone"):
            v.want("zone", (view_id, str(facts["target_zone"]).lower()))
        for name in self._chain(facts):
            v.want("rrset", (view_id, name))

    @staticmethod
    def _chain(facts: dict[str, Any]) -> list[str]:
        chain = facts.get("chain")
        return [part for part in str(chain).split(" -> ") if part] if chain else []

    # -- pass 2 --------------------------------------------------------------------------------------------
    def apply(self, kind: str, view_id: int | None, d: dict[str, Any]) -> dict[str, Any]:
        out = {**d}
        v = self.v
        if kind == "ip_multi_name":
            self._filter_list(out, "other_names", lambda n: v.has("rrset", (view_id, n)))
        elif kind == "fwd_rev_mismatch":
            address = _norm_ip(d.get("address"))
            self._filter_list(out, "ptr_names", lambda n: v.has("ptr", (view_id, address, n)))
        elif kind == "unused_candidate":
            reasons = d.get("reasons")
            if isinstance(reasons, dict):
                out["reasons"] = {
                    code: self._reason(view_id, facts, out) if isinstance(facts, dict) else facts
                    for code, facts in reasons.items()
                }
        elif kind == "replica_divergence":
            for key in ("present_on", "missing_on"):
                self._filter_list(out, key, lambda n: v.has("source", n))
        elif kind == "mass_deletion_held":
            self._drop(out, "source", d.get("source") is not None and not v.has("source", str(d["source"])))
            self._drop(out, "zone", d.get("zone") is not None and not v.has("zone", (view_id, str(d["zone"]).lower())))
        elif kind in ("vip_without_dns", "dns_to_vip_without_members", "member_ip_not_in_netbox"):
            self._drop(out, "load_balancer", bool(d.get("load_balancer")) and not v.has("lb", str(d["load_balancer"])))
            if kind == "member_ip_not_in_netbox":
                self._drop(out, "vip", bool(d.get("vip")) and not v.has("vip", str(d["vip"])))
        return out

    def _drop(self, details: dict[str, Any], key: str, hide: bool) -> None:
        if hide:
            details.pop(key, None)
            self._bump(details, 1)

    def _filter_list(self, details: dict[str, Any], key: str, visible: Any) -> None:
        names = self._names(details, key)
        if key not in details:
            return
        kept = [n for n in names if visible(n)]
        details[key] = kept
        self._bump(details, len(names) - len(kept))

    def _reason(self, view_id: int | None, facts: dict[str, Any], top: dict[str, Any]) -> dict[str, Any]:
        v = self.v
        out = {**facts}
        hidden = 0
        # IP status: by key; rows without a key are shown only to a user who may view every IP address.
        if "ip_status" in out:
            ip_id = facts.get("ip_id")
            ok = v.has("ip", int(ip_id)) if ip_id is not None else v.unconstrained(IPAddress)
            if not ok:
                out.pop("ip_status")
                hidden += 1
        host = self._host(facts)
        for key in ("host", "host_status"):
            if key not in out or out[key] is None:
                continue
            if host is not None:
                ok = v.has(*host)
            else:
                name = str(facts.get("host"))
                ok = v.has("device_name", name) or v.has("vm_name", name)
            if not ok:
                out.pop(key)
                hidden += 1
        if facts.get("target_zone") and not v.has("zone", (view_id, str(facts["target_zone"]).lower())):
            out.pop("target_zone")
            hidden += 1
        parts = self._chain(facts)
        if parts and not all(v.has("rrset", (view_id, p)) for p in parts):
            out.pop("chain")
            hidden += sum(1 for p in parts if not v.has("rrset", (view_id, p)))
        if hidden:  # the keys of hidden objects must not travel with the data either
            out.pop("ip_id", None)
            out.pop("host_id", None)
            out.pop("host_model", None)
        self._bump(top, hidden)
        return out


def _marker(user: Any) -> Any:
    return _STRICT if user is None else getattr(user, "pk", _STRICT)


def redact_findings(findings: Sequence[Any], user: Any) -> None:
    """
    Replace ``details`` of every finding in the list by the copy ``user`` may see (in place, batched). A superuser
    keeps the stored data without any query. ``user=None`` keeps target-only data. Idempotent per user.
    """
    if user is not None and getattr(user, "is_superuser", False) and getattr(user, "is_active", False):
        return
    marker = _marker(user)
    todo = [f for f in findings if getattr(f, "_dnsinv_redacted_for", None) != marker and isinstance(f.details, dict)]
    if not todo:
        return
    redactor = _Redactor(user)
    for finding in todo:
        redactor.collect(finding.kind, finding.view_id, finding.details)
    redactor.v.resolve()
    for finding in todo:
        stored = finding.details
        finding._dnsinv_stored_details = stored
        finding.details = redactor.apply(finding.kind, finding.view_id, stored)
        finding._dnsinv_redacted_for = marker


def details_for_user(finding: Any, user: Any) -> dict[str, Any]:
    """The ``details`` of ``finding`` as ``user`` may see them (``None``: target-only data). Does not mutate."""
    details = finding.details if isinstance(finding.details, dict) else {}
    if getattr(finding, "_dnsinv_redacted_for", None) == _marker(user):
        return dict(details)
    if user is not None and getattr(user, "is_superuser", False) and getattr(user, "is_active", False):
        return dict(details)
    redactor = _Redactor(user)
    redactor.collect(finding.kind, finding.view_id, details)
    redactor.v.resolve()
    return redactor.apply(finding.kind, finding.view_id, details)
