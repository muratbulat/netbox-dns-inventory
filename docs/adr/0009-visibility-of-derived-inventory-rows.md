# 0009. Visibility of derived inventory rows and findings

- Status: Accepted
- Date: 2026-12-06

## Context
Sightings, IP associations and change records are derived from records: they show, or carry a copy of, the FQDN and
record data (and `before`/`after` JSON of a change). NetBox restricts each model by its own object permissions only, so
a user who may view sightings, but only records that match a constraint (for example one zone), would still read the
FQDN and data of every other record through the derived models, their search filter and the export.

A finding points at an arbitrary object through a generic relation. If users could choose the target type, a user with
`add_dnsfinding` or `change_dnsfinding` could make the API and UI show the name of any object they cannot view.

## Decision
- **Option (b): restrict the derived rows.** `restrict(user, 'view')` of `DNSRecord`, `DNSRecordSighting`,
  `IPAssociation` and `DNSRecordChange` additionally keeps only rows whose linked record (and record set) the user may
  view. The extra filter is a sub-query on the linked model's own restricted queryset, so every interface that calls
  `restrict()` (UI lists and details, REST, GraphQL, exports, filters, embedded tables, search) behaves the same. This
  uses only `RestrictedQuerySet`, a documented class. Nested serializers need no extra code: a visible row implies a
  visible link.
- When the user is unconstrained on a linked model the sub-query is skipped, so change rows whose record was deleted
  (link `NULL`) stay visible to such users. A constrained user does not see them: there is nothing to check them against
  and they carry a copy of the FQDN.
- A user needs `view` on the derived model **and** on the linked models. Without `view` on records the derived models
  list nothing.
- **Findings are written by the sync engine.** REST and UI offer no create; only the workflow fields (status, assignee,
  suppression time, acknowledgement comment, tags, custom fields) are writable. The target of a finding is validated
  (`netbox_dns_inventory.*`, `ipam.ipaddress`, `ipam.prefix`, `dcim.device`, `virtualization.virtualmachine`), and shown
  in the API, tables and panels only to users who may view it (`restrict(user, 'view')`); otherwise it is `null` or
  "hidden".
- **Exports neutralize formulas** (`=`, `+`, `-`, `@`, tab, carriage return get a leading `'`) through the column
  `value` of the table classes, which both the buffered and the streaming CSV export use.
- **GraphQL `display`** of sync runs and source zone states is built from the row's own columns, because `str()` of the
  object names the source and the zone.

## Consequences
- Operators who constrain record permissions get consistent results everywhere; the permission sets are documented in
  the security page.
- Existing permission sets that grant only `view_dnsrecordsighting` (and similar) now also need `view_dnsrecord` and
  `view_dnsrrset`.
- Each restricted request adds a sub-query per constrained linked model.
- `netbox.object_actions` (documented only in the NetBox 4.4 release notes) is used to drop the "add" action from the
  findings list; the plugin already uses the same mechanism (`actions = ()`) for the read-only inventory views. The
  panels for tags and custom fields are plugin-owned (NetBox's `extras.ui.panels` classes are not part of the plugin
  API).

## Alternatives considered
- Option (a), document that permissions on derived models must be written with matching constraints: error-prone, and
  `q` filters can still probe hidden data.
- Denormalize a zone or view column onto every derived row and constrain on it: wider tables and a second source of
  truth for the same visibility.
- Row-level visibility inside every serializer and table: misses filters, search and exports.

## Amendment (Gate 7 review)
Findings are derived rows too, and they copy data into `details`: the FQDN, data, address and zone of their target, and
for some kinds the names of other objects (other record sets on the address, PTR names of reverse zones, the device or
virtual machine behind an IP address, source names of a divergence, CNAME chain members). Two rules apply.

1. **Target gate.** `DNSFinding.objects` is a `RestrictedQuerySet` whose `restrict()` also applies
   `reports.visibility.visible_findings` (single source of truth; it restricts only the target models and cannot
   recurse). A finding is visible if the user may view its target through the target type's own `restrict(user,
   "view")`: record, record set, zone, view, source, sync run, VIP or member. Any other target type, and findings
   without a target, are visible to superusers only (fail closed).
2. **Redaction.** `reports.visibility.details_for_user` removes every entry about another object that the user may
   not view (checked against that object's restricted queryset, by key where the row stores one, by name for older
   rows) and records only the number of removed entries in `details.hidden_count`. `restrict()` applies it to every
   finding it loads, in one batch per object type; superusers and users without constraints pay no query. The
   redacted copy is never written back (`save()` omits `details`). Without a request user (event rule payloads) only
   target data is kept. The count is accepted because the finding already states that the other entries exist and a
   number names nothing; `other_count` stays for the same reason.

`DNSFinding.serialize_object()` (the documented `ChangeLoggingMixin` hook) omits `details` and `fingerprint` from
change-log snapshots, and `__str__` (the logged `object_repr`) is the kind and the ID. Fingerprint values are unchanged,
so open findings keep matching.
