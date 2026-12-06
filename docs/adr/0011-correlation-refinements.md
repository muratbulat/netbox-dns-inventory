# 0011. Correlation refinements: tag precedence, prefix-only matches, audit of pin decisions

- Status: Accepted
- Date: 2026-12-06

## Context
ADR-0003 scopes correlation by VRF or by prefix tag and never links an address across scopes. Building the
correlation engine (Phase 5) showed three gaps:

1. **Duplicate addresses in identical prefixes.** When the same address exists as several IP objects in prefixes
   tagged with the same scope tag, a prefix tag alone cannot pick one, so acceptance case A10 could not be decided.
2. **Addresses without an IP object.** An A record can point at an address that is inside a prefix in scope but has
   no `IPAddress` object.
3. **Auditing pin decisions.** ADR-0003 says operators' pin and reject decisions are change-logged. `IPAssociation`
   is a sync-owned inventory model without ObjectChange records (ADR-0006), so this cannot hold as written.

## Decision
1. **Direct tags win over prefix tags.** Within a scope, IP addresses that carry the scope tag themselves are
   preferred over addresses that only sit inside a tagged prefix. If exactly one directly tagged candidate remains,
   the association is `confirmed`; otherwise the normal ambiguity rules apply.
2. **Prefix-only matches.** An address with no IP object but a containing prefix in scope becomes `inferred` with
   reason `prefix_only` and an empty `ip_address`. The prefix is kept for navigation.
3. **Frozen decisions.** Rows that an operator pinned or rejected are never changed by a recompute.
4. **Audit of pin decisions.** Pin and reject actions are not stored as ObjectChange rows. When the pin action is
   added to the UI and API, the row gets `pinned_by` and `pinned_at` fields, and every action is written to the
   plugin's structured log. This supersedes the change-log statement in ADR-0003.

## Consequences
- A10 is decided deterministically: with a `dmz` scope, only the `dmz` object is linked; without a scope, the
  duplicates are `ambiguous`.
- Tagging an individual IP address with the scope tag is now a supported way to resolve ambiguity.
- Prefix-only associations show up as `inferred`, so reports can list names that point into managed space but at
  addresses that NetBox does not model.
- Pin history lives on the row (latest decision) and in logs (full trail), not in NetBox's change log.

## Alternatives considered
- **Make `IPAssociation` change-logged.** Rejected: recomputes would write ObjectChange rows on every run, against
  ADR-0006 and acceptance criterion A7.
- **Separate decision model (change-logged) for pins.** Possible later if operators need a NetBox-native history;
  not needed for the current scope.
- **Leave ambiguous duplicates unresolved.** Rejected: A10 requires a deterministic answer with a scoped source.
