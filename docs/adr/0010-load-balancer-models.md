# 0010. Load balancer, VIP and member models

- Status: Accepted
- Date: 2026-12-06

## Context
DNS names often point at a virtual IP (VIP) of a load balancer or reverse proxy (F5, HAProxy, NGINX) rather than at
the server that answers. To answer "which names reach this VM?" and "where does this name end up?", the plugin needs
to know which addresses are VIPs and which backends sit behind them.

NetBox has no load balancer model. It has two native signals: the IP address roles `vip` and `anycast`, and FHRP
groups (with member interfaces). The research report proposed a generic `InfraRelationship` edge model (VIP to member,
NAT, port forward, proxy route). The project brief asks for explicit `LoadBalancer`, `LoadBalancerVIP` and
`LoadBalancerMember` models, entered by hand, imported, or derived from data another tool already writes into NetBox
(for example an external synchronization that records load balancer VIPs and NAT rules as tags or custom fields).

## Decision
- **Three primary models** with the fields of the brief (section 5.3), all change-logged NetBox `PrimaryModel`s with
  description, comments, owner, tags and custom fields:
  - `LoadBalancer`: name (unique), kind (`f5`, `haproxy`, `nginx`, `other`), optional host (device or virtual machine,
    generic relation), tenant, environment tag, origin.
  - `LoadBalancerVIP`: load balancer, IP address (NetBox `IPAddress`, required), protocol (`any`, `tcp`, `udp`),
    port (empty = all), name, host names (normalized, at most 100), origin. Unique per load balancer, IP address,
    protocol and port.
  - `LoadBalancerMember`: VIP, target (IP address, virtual machine or device, generic relation) **or** an address only
    (for backends that are not in NetBox), port, weight, state (`enabled`, `disabled`, `drain`), match (routing rule
    such as `host:app.example.com`), origin.
- **Origin** records who maintains a row: `manual`, `import` (bulk import) or `netbox_mapping` (the mapping adapter).
  The adapter only creates, changes and deletes rows of its own origin.
- **NAT** uses only NetBox's native `IPAddress.nat_inside`. The plugin adds no NAT model.
- **PAT, port forwards and proxy routes beyond load balancer membership are deferred.** They will be modelled later as
  a generic `InfraRelationship` (the report's proposal) once a concrete source exists; the current models do not
  preclude it.
- **Native signals** (role `vip`/`anycast`, FHRP group addresses) are read live and reported with origin
  `netbox_native`; they are never copied into plugin rows.
- **Mapping adapter**: a generic, read-only `lb_mapping` setting (default `None`, disabled) tells the plugin which tags,
  roles and custom fields mean "VIP" and "member". It is configured once the fields of the external sync are
  confirmed. Member addresses that match exactly one IP address are linked to it; any other address is stored as an
  address-only member (the adapter never guesses).

## Consequences
- Load balancers appear in navigation ("Load balancing"), REST (`load-balancers/`, `lb-vips/`, `lb-members/`),
  GraphQL (`dns_load_balancer`, `dns_lb_vip`, `dns_lb_member`) and global search, with standard object permissions.
- Correlation and the resolution service (see [Correlation](../correlation.md)) treat plugin VIPs and native signals
  the same way, so a name reaching an F5 VIP and one reaching a VRRP gateway are both shown "via VIP".
- Findings: `vip_without_dns`, `dns_to_vip_without_members`, `member_ip_not_in_netbox`.
- An address-only member cannot be followed to a host; it raises `member_ip_not_in_netbox` until the address is
  documented in NetBox.

## Alternatives considered
- `InfraRelationship` only (report): flexible, but the brief needs load balancers as first-class objects with their own
  pages, permissions and imports; a generic edge model would make simple manual entry harder.
- Custom fields on `IPAddress`: no place for members, ports or routing rules, and no change history per VIP.
- Writing NAT or VIP data into NetBox core objects: the plugin does not write `ipam` objects.
