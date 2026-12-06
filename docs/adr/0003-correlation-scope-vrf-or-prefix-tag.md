# 0003. Correlation scope by VRF or prefix tag

- Status: Proposed
- Date: 2026-12-06

## Context
Records are linked to NetBox `IPAddress` objects by address. The same private address can exist several times in
NetBox (for example in DMZ and test environments). The target environment uses no VRFs yet; environments are
expressed as **prefix tags** (e.g. `local`, `dmz`, `test`, `dr`).

## Decision
- Each DNS source (or view) declares a correlation scope: a VRF, or a prefix tag, or none (global).
- With a tag scope, an address matches only `IPAddress` objects whose address lies inside a prefix carrying that
  tag (`address__net_host` containment), within the same VRF (the global table today).
- Candidates are matched by host address regardless of mask length (`10.1.2.3/24` and `10.1.2.3/32` both match
  `10.1.2.3`); IPv6 is compared in canonical form.
- Every link has a state:
  - **confirmed**: exactly one candidate in an explicitly declared scope;
  - **inferred**: exactly one candidate in a fallback scope (the source declares none), or no IP object but a
    containing prefix in scope (the smallest such prefix is stored as context);
  - **ambiguous**: two or more candidates in scope; all are listed, none is linked;
  - **unresolved**: no candidate in scope. If the address exists in another scope, that is shown as a hint, but it is
    **never linked across scopes**.
- Optional rule: for A/AAAA records, a candidate with role `vip` or `anycast` may be preferred over interface
  addresses; the result is marked inferred.
- Onward hops (interface → device/VM, NAT, services) are read live, not copied.
- Administrators can pin or reject a link manually; the decision is change-logged and survives recomputation.
- Correlation runs after each sync and on a schedule (NetBox data changes too); it is idempotent.

## Consequences
- Acceptance criterion A10: with a `dmz` scope only the DMZ object is linked; without a scope the result is ambiguous.
- Moving to VRFs later only changes source configuration, not the model.
- Prefix tag changes require re-correlation (a job), not a re-sync.

## Alternatives considered
- Match by address only: wrong links when address space is reused.
- Match by tenant or site: not how these environments are modelled.
