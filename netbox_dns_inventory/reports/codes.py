"""Finding kinds and reason codes of the reports, their default scores and the "why" explanations.

The database stores codes and facts only; the explanation text is rendered in the reader's language when it is shown
(UI, API, export), so changing the language or the wording never rewrites findings.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from django.utils.translation import gettext_lazy as _

from netbox_dns_inventory.choices import DNSFindingSeverityChoices as Severity

__all__ = (
    "CONSISTENCY_KINDS",
    "DEFAULT_SCORES",
    "KIND_FWD_REV_MISMATCH",
    "KIND_IP_MULTI_NAME",
    "KIND_NAME_MULTI_ENV",
    "KIND_NAMING_POLICY",
    "KIND_TTL_HIGH",
    "KIND_TTL_INCONSISTENT",
    "KIND_TTL_LOW",
    "KIND_UNUSED",
    "REPORT_KINDS",
    "UNUSED_REASONS",
    "explain",
    "kind_label",
    "reason_label",
    "severity_for_score",
)

KIND_UNUSED = "unused_candidate"

NO_NETBOX_IP = "no_netbox_ip"
IP_DEPRECATED = "ip_deprecated"
IP_UNASSIGNED = "ip_unassigned"
ORPHAN_PTR = "orphan_ptr"
ORPHAN_FORWARD = "orphan_forward"
DANGLING_CNAME = "dangling_cname"
CNAME_LOOP = "cname_loop"
STALE_DYNAMIC = "stale_dynamic"
NOT_SEEN = "not_seen"
NAME_MISMATCH = "name_mismatch"
EMPTY_ZONE = "empty_zone"

UNUSED_REASONS = (
    NO_NETBOX_IP,
    IP_DEPRECATED,
    IP_UNASSIGNED,
    ORPHAN_PTR,
    ORPHAN_FORWARD,
    DANGLING_CNAME,
    CNAME_LOOP,
    STALE_DYNAMIC,
    NOT_SEEN,
    NAME_MISMATCH,
    EMPTY_ZONE,
)

# Default score per reason (0-100). The score of a finding is the sum of its reasons' scores, capped at 100.
DEFAULT_SCORES: dict[str, int] = {
    NO_NETBOX_IP: 40,
    IP_DEPRECATED: 50,
    IP_UNASSIGNED: 30,
    ORPHAN_PTR: 40,
    ORPHAN_FORWARD: 5,
    DANGLING_CNAME: 60,
    CNAME_LOOP: 70,
    STALE_DYNAMIC: 50,
    NOT_SEEN: 60,
    NAME_MISMATCH: 20,
    EMPTY_ZONE: 30,
}

KIND_FWD_REV_MISMATCH = "fwd_rev_mismatch"
KIND_IP_MULTI_NAME = "ip_multi_name"
KIND_NAME_MULTI_ENV = "name_multi_env"
KIND_TTL_LOW = "ttl_low"
KIND_TTL_HIGH = "ttl_high"
KIND_TTL_INCONSISTENT = "ttl_inconsistent"
KIND_NAMING_POLICY = "naming_policy"

CONSISTENCY_KINDS = (
    KIND_FWD_REV_MISMATCH,
    KIND_IP_MULTI_NAME,
    KIND_NAME_MULTI_ENV,
    KIND_TTL_LOW,
    KIND_TTL_HIGH,
    KIND_TTL_INCONSISTENT,
    KIND_NAMING_POLICY,
)

# Severity of each consistency kind (unused candidates derive theirs from the score).
CONSISTENCY_SEVERITY: dict[str, str] = {
    KIND_FWD_REV_MISMATCH: Severity.SEVERITY_LOW,
    KIND_IP_MULTI_NAME: Severity.SEVERITY_LOW,
    KIND_NAME_MULTI_ENV: Severity.SEVERITY_MEDIUM,
    KIND_TTL_LOW: Severity.SEVERITY_INFO,
    KIND_TTL_HIGH: Severity.SEVERITY_INFO,
    KIND_TTL_INCONSISTENT: Severity.SEVERITY_LOW,
    KIND_NAMING_POLICY: Severity.SEVERITY_INFO,
}

# Kinds that have a report page (the plugin's own reports plus replica divergence of the sync engine).
REPORT_KINDS = (KIND_UNUSED, *CONSISTENCY_KINDS, "replica_divergence")

_KIND_LABELS: dict[str, Any] = {
    KIND_UNUSED: _("Unused DNS records"),
    KIND_FWD_REV_MISMATCH: _("Forward/reverse mismatch"),
    KIND_IP_MULTI_NAME: _("Address with several names"),
    KIND_NAME_MULTI_ENV: _("Name in several environments"),
    KIND_TTL_LOW: _("Very low TTL"),
    KIND_TTL_HIGH: _("Very high TTL"),
    KIND_TTL_INCONSISTENT: _("Inconsistent TTL"),
    KIND_NAMING_POLICY: _("Naming policy"),
    "replica_divergence": _("Replica divergence"),
}

_REASON_LABELS: dict[str, Any] = {
    NO_NETBOX_IP: _("No IP address in NetBox"),
    IP_DEPRECATED: _("IP address or host retired"),
    IP_UNASSIGNED: _("IP address not in use"),
    ORPHAN_PTR: _("Orphan PTR"),
    ORPHAN_FORWARD: _("No PTR"),
    DANGLING_CNAME: _("Dangling alias"),
    CNAME_LOOP: _("Alias loop"),
    STALE_DYNAMIC: _("Stale dynamic record"),
    NOT_SEEN: _("Not seen"),
    NAME_MISMATCH: _("Name does not match host"),
    EMPTY_ZONE: _("Empty zone"),
}

_WHY: dict[str, Any] = {
    NO_NETBOX_IP: _("The address {address} has no IP address in NetBox within the correlation scope ({reason})."),
    IP_DEPRECATED: _("The IP address {ip} has status {ip_status}; its host {host} has status {host_status}."),
    IP_UNASSIGNED: _(
        "The IP address {ip} is not assigned to an interface and has no NAT partner, service, FHRP group or load "
        "balancer role."
    ),
    ORPHAN_PTR: _("No A or AAAA record named {target} points back to {address} in this view."),
    ORPHAN_FORWARD: _("No PTR record exists for the address {address}."),
    DANGLING_CNAME: _("The alias target {target} does not exist in the inventoried zone {target_zone}."),
    CNAME_LOOP: _("The alias chain loops: {chain}."),
    STALE_DYNAMIC: _("Dynamic record last refreshed at {timestamp}, more than {days} days ago."),
    NOT_SEEN: _("The record has not been seen in a complete snapshot since {since} (more than {days} days)."),
    NAME_MISMATCH: _("The address {ip} belongs to {host}, whose name does not match {name}."),
    EMPTY_ZONE: _("The zone contains only SOA and NS records."),
    KIND_FWD_REV_MISMATCH: _("The PTR records of {address} name {ptr_names}, not this name."),
    KIND_IP_MULTI_NAME: _("The address {address} also has the names {other_names} (not a VIP)."),
    KIND_NAME_MULTI_ENV: _("The addresses of this name are in different environments: {environments}."),
    KIND_TTL_LOW: _("The TTL {ttl} is below {threshold} seconds."),
    KIND_TTL_HIGH: _("The TTL {ttl} is above {threshold} seconds."),
    KIND_TTL_INCONSISTENT: _("The records of this set have different TTLs ({ttl_min} to {ttl_max})."),
    KIND_NAMING_POLICY: _("The name {name} does not match the naming policy {pattern} of the zone."),
}


class _Facts(dict[str, Any]):
    """Format mapping: missing facts render as an em dash, lists as comma-separated text."""

    def __missing__(self, key: str) -> str:
        return "—"

    def __getitem__(self, key: str) -> Any:
        value = super().__getitem__(key) if key in self else self.__missing__(key)
        if isinstance(value, list | tuple):
            return ", ".join(str(item) for item in value) or "—"
        if value is None or value == "":
            return "—"
        return value


def explain(code: str, facts: Mapping[str, Any] | None = None) -> str:
    """The "why" sentence of a reason code or consistency kind, in the active language."""
    template = _WHY.get(code)
    if template is None:
        return str(code)
    text = str(template).format_map(_Facts(facts or {}))
    hidden = (facts or {}).get("hidden_count")
    if isinstance(hidden, int) and not isinstance(hidden, bool) and hidden > 0:
        # Entries the reader may not view were removed from the facts (reports/visibility.py).
        text += " " + str(_("({count} more not shown: no permission to view them.)")).format(count=hidden)
    return text


def reason_label(code: str) -> str:
    return str(_REASON_LABELS.get(code, code))


def kind_label(kind: str) -> str:
    return str(_KIND_LABELS.get(kind, kind))


SEVERITY_THRESHOLDS = ((70, Severity.SEVERITY_HIGH), (40, Severity.SEVERITY_MEDIUM), (20, Severity.SEVERITY_LOW))


def severity_for_score(score: int) -> str:
    """Severity of an unused candidate from its score (high >= 70, medium >= 40, low >= 20, else info)."""
    for threshold, severity in SEVERITY_THRESHOLDS:
        if score >= threshold:
            return str(severity)
    return str(Severity.SEVERITY_INFO)
