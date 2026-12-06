"""Correlation engine and read-only resolution services (docs/correlation.md, ADR-0003, ADR-0010).

Public API for UI code (every function takes the requesting user and applies ``restrict(user, 'view')``):

* :func:`resolve_rrset` - forward chain of a record set: CNAMEs, addresses, IP, interface, host, NAT, VIPs, members.
* :func:`names_for_object` - DNS names reaching an IP address, VM, device or service (direct, via NAT, via VIP).
* :func:`vip_marks_for_rrsets`, :func:`vip_marks_for_records`, :func:`vip_marks_for_ips` - VIP badges for lists.
* :func:`compare_views` / :func:`views_differ` - split-horizon comparison of one name.

Engine API (jobs, sync engine, management command): :func:`correlate_zone`, :func:`correlate_one_zone`,
:func:`recompute`.

The package imports NetBox models: import it only after Django is set up.
"""

from .compare import ViewAnswer, compare_views, views_differ
from .engine import correlate_zone
from .marks import vip_marks_for_records, vip_marks_for_rrsets
from .resolve import (
    AddressHop,
    CnameStep,
    NameRef,
    ResolutionChain,
    ReverseResult,
    VipGroup,
    names_for_object,
    resolve_rrset,
)
from .run import correlate_one_zone, recompute
from .vips import MemberHop, VipHop, VipMark, vip_hops_for_ips, vip_marks_for_ips

__all__ = (
    "AddressHop",
    "CnameStep",
    "MemberHop",
    "NameRef",
    "ResolutionChain",
    "ReverseResult",
    "ViewAnswer",
    "VipGroup",
    "VipHop",
    "VipMark",
    "compare_views",
    "correlate_one_zone",
    "correlate_zone",
    "names_for_object",
    "recompute",
    "resolve_rrset",
    "views_differ",
    "vip_hops_for_ips",
    "vip_marks_for_ips",
    "vip_marks_for_records",
    "vip_marks_for_rrsets",
)
