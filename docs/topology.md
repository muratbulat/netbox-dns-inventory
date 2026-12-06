# Topology view

The **Topology** tab shows how a DNS name, IP address, virtual machine, device or load balancer VIP is connected:

```text
name -> CNAME chain -> IP address -> NAT -> VIP -> members -> virtual machine / device
```

The tab exists on record sets, IP addresses, virtual machines, devices and load balancer VIPs. It is hidden, and the
page refuses access, for users without `netbox_dns_inventory.view_dnsrecord`; the user also needs `view` on the object
itself.

## What the page contains

* A **diagram** (Cytoscape.js, vendored, see [third-party components](third-party.md)). Select a node to load its
  neighbours (expand-on-click). Hover an edge to read the relationship. Shapes differ by type, not only colours; VIPs
  carry the same purple VIP marking as the VIP badge everywhere else. Colours come from NetBox's theme variables, so
  light and dark mode both work.
* A **legend** in text.
* **Two tables** below the diagram: *Nodes* (name with link, type, details, VIP badge, hops from this object, an
  **Expand** button) and *Relationships* (from, relationship, to). The tables are rendered on the server, are always
  present, and carry exactly the same information as the diagram. They are the equivalent of the graph for assistive
  technology and for keyboard use: the Expand buttons are real buttons and work without the diagram. When you expand a
  node, the script adds the new rows to both tables and announces the number of added nodes and relationships in a
  live region.
* The diagram itself is hidden from assistive technology (`aria-hidden`) and says so in a note that points to the
  tables.

The **Hops** selector (1 to 3, default 2) sets how far the first graph reaches from the page's object. Every expansion
loads one more hop around the selected node.

## Node and relationship types

| Node | Meaning | Expandable |
| --- | --- | --- |
| DNS record set | A name and type in a zone, with zone and record type as details | yes |
| IP address | NetBox IP address; carries the VIP badge when it is a VIP | yes |
| Virtual machine, Device | Host an IP address is assigned to, or a VIP member | yes |
| Load balancer VIP | A VIP row of this plugin, with its load balancer, protocol and port | yes |
| Address | An address in a DNS record that no visible NetBox IP address is linked to, or a member entered as an address | no |
| Name outside the inventory | The target of a CNAME that has no visible record set in the same view | no |

Relationships: *is an alias (CNAME) for*, *resolves to* (record set to IP address, from confirmed or inferred
associations), *is translated (NAT) to*, *is assigned to* (IP address to host), *has the VIP*, *has the member*.

## REST endpoint

```text
GET /api/plugins/dns-inventory/topology/?object_type=<type>&object_id=<id>&depth=<1..3>
```

`object_type` is one of `rrset`, `ipaddress`, `vm`, `device`, `lb_vip`. `depth` defaults to 1 and must be 1 to 3
(anything else is a `400`). The response lists `nodes` (`id`, `type`, `type_label`, `pk`, `label`, `detail`, `url`,
`distance`, `expandable`, `vip`) and `edges` (`id`, `source`, `target`, `kind`, `label`) plus `anchor`, `depth`,
`truncated` and `max_nodes`. Labels are in the language of the request.

### Permissions (A15)

| Request | Result |
| --- | --- |
| No `view_dnsrecord` | `403` |
| Anchor object not visible to the user | `404` |
| Any object in the graph the user may not view | **omitted**: no node, no edge, no placeholder |

Every lookup uses `restrict(user, "view")`. A user without `view` on IP addresses gets name nodes and the addresses of
the visible records but no NetBox IP address, VIP, virtual machine or device nodes. With a constrained permission, a
hidden record set or IP address disappears together with everything that is only reachable through it. A CNAME whose
target record set is hidden is shown as a bare name only because that name is the value of a record the user may view.

### Limits

* Depth is at most **3**.
* At most `topology_max_nodes` nodes per response (default 200, hard limit 500). When a limit cuts the graph, `truncated`
  is `true` and the page shows a warning. The browser script stops adding nodes at 1000.
* Every query is bounded with the same limit.

### Query count

The graph is built breadth-first, one level per hop, with set-based queries. The number of queries depends on the
depth and on which kinds of objects occur, not on how many there are. The automated tests compare the number of
queries for a small graph and for the same graph with 25 more aliases and 25 more members: the counts are equal
(measured on the test database: 18 queries for a record set at depth 2, 22 for a VIP at depth 2, 31 for an IP address
at depth 2, including authentication and session queries).

## Content Security Policy and assets

The page loads two local scripts (`vendor/cytoscape/cytoscape.min.js`, `topology.js`) and one stylesheet from the
plugin's static files. It uses no inline script and no inline style, no `eval`, no CDN and no other request: the graph is
passed in a `<script type="application/json">` data block, and all names are inserted with `textContent`. NetBox 4.7
itself sets no CSP; a policy of `script-src 'self'` is sufficient for this page. DNS data and comments are escaped by the
template engine (no `|safe`), and in the data block `<`, `>` and `&` are escaped.

## Browser tests

The opt-in Playwright tests (`tests/ui`, see [user interface](ui.md#browser-tests)) check that the tab draws a canvas and
the tables in English and Turkish, in light and dark mode; that clicking a node on the canvas and pressing Enter on an
Expand button add nodes to the canvas and to the tables; that the VIP badge in the table meets the 4.5:1 contrast ratio;
and that the page loads no resource from another origin.

## Not done

* Keyboard navigation inside the canvas (nodes are not focusable): the tables and their buttons replace it.
* axe-core has not been run (not available offline); the checks listed in the user interface page were.
* The diagram is not exported as an image.
