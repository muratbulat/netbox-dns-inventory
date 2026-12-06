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
- Every link has a state: **confirmed** (exactly one candidate in scope), **inferred** (one candidate found through
  a documented fallback), **ambiguous** (several candidates), **unresolved** (none). No guessing between candidates.
- Administrators can pin or reject a link manually; manual decisions survive re-syncs.

## Consequences
- Acceptance criterion A10: with a `dmz` scope only the DMZ object is linked; without a scope the result is ambiguous.
- Moving to VRFs later only changes source configuration, not the model.
- Prefix tag changes require re-correlation (a job), not a re-sync.

## Alternatives considered
- Match by address only: wrong links when address space is reused.
- Match by tenant or site: not how these environments are modelled.
