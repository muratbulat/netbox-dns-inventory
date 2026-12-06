# User interface integration

The plugin adds DNS information to the pages of NetBox objects people already use, built only from documented NetBox
plugin APIs (`register_model_view` with `ViewTab`, `PluginTemplateExtension`, the declarative UI panels and tables). The
data comes from the [correlation services](correlation.md); every surface below respects object permissions.

Screenshots are not part of this repository (they would show data). The browser tests produce them locally.

## DNS tab on IP addresses, virtual machines and devices

Each of these pages gets a **DNS** tab with a count of names. It lists the names that reach the object:

| Section | Content |
| --- | --- |
| IP addresses | The addresses of the object that were considered (a virtual machine or device: all addresses of its interfaces). |
| Virtual IP (VIP) | Shown when an address of the object is a VIP: the VIP badge, protocol and port, host names and the **members** (target, address, host, port, weight, state). |
| Names pointing here | A and AAAA names whose records are linked to the object's addresses, with CNAME aliases ("alias of ..."). |
| Reverse (PTR) records | PTR records of the object's addresses. |
| Names through NAT | Names that point at a NAT outside address translating to one of the object's addresses; the "Through" column names that address. |
| via VIP | One block per load balancer (or FHRP group) the object is a member of: the **via VIP** badge, the VIPs, and the names that point at the VIP and therefore reach the object. |

Every name links to its record set. The **association** column is a badge with the state written out (confirmed,
inferred, ambiguous, unresolved); the border colour is only a hint. A truncation notice appears when more names exist
than the bounded result holds.

The tab is hidden, and its URL returns "permission denied", for users without the `view_dnsrecord` permission, and the
count is not computed for them. With a constrained permission the user sees only the permitted names.

The count is computed on every page load of these objects (it is shown in the tab bar); it costs a bounded number of
queries that does not depend on the number of names. The result is computed once per request.

## DNS names panel on services

The page of a service (`ipam.Service`) shows a compact **DNS names** panel: up to ten names that reach the service's IP
addresses (direct, through NAT, through a VIP) with their badges, and a link to the DNS tab of the first address. It is
rendered only for users with `view_dnsrecord`.

## Record set detail page

* **VIP** panel: the VIP badges of the record set (with "via CNAME" when the VIP is reached through an alias).
* **Resolution chain** panel: the status (resolved, no address, dangling CNAME target, target outside the inventoried
  zones, CNAME loop, chain too long), the CNAME chain, and a table of addresses with association state, IP address,
  interface, host, **NAT** (inside and outside addresses) and **VIP**. Each VIP is followed by its members and their
  hosts. The same table is the accessible equivalent of the path.
* **Split-horizon comparison** panel: shown only when the same name also exists in another DNS view the user may see.
  It lists the answers per view side by side and says whether they differ. Different answers are expected and are not
  an error. Record data is escaped.

## VIP badges

One function renders the badge (`netbox_dns_inventory.ui.vip_badge`), so it looks the same everywhere:

| Badge | Meaning |
| --- | --- |
| `VIP haproxy-1 (HAProxy)` | The record, address or IP is the address of a VIP of the load balancer `haproxy-1`, kind HAProxy. |
| `VIP haproxy-1 (HAProxy) · via CNAME` | The record set reaches the VIP through one or more CNAME records. |
| `VIP ... · via NAT` | The address is the NAT outside address of a VIP. |
| `VIP (anycast)`, `VIP (vip)`, `VIP (FHRP)` | NetBox-native signals: IP address role, FHRP group address. |
| `via VIP haproxy-1 (HAProxy)` | On a backend (virtual machine, device, member): names reach it through that VIP. |

Where badges appear: the **VIP** column of the record set, record, sighting, IP association and change lists (also
when these lists are embedded in a detail page, and for the list filter `q`, the plugin's own search); the VIP panel of
the record set, record, sighting, association and change pages; the IP DNS tab; and the VIP and load balancer pages.
A plugin VIP badge links to the VIP page. The global search results of NetBox itself are rendered by NetBox and carry
no badge.

The VIP and load balancer pages add a **DNS names** column to the VIP table (the number of record sets that point at
the VIP address or at its NAT outside address) and, on the VIP page, a panel with the names that point at the VIP.

Accessibility: every badge has visible text (never colour alone) and a `title`; badges use NetBox's Bootstrap/Tabler
classes and follow the light and dark colour modes. The VIP badge text meets a 4.5:1 contrast ratio in both modes
(measured in the browser tests). State and status badges use the theme text colour with a coloured border because the
Tabler "green", "cyan" and "orange" backgrounds do not reach 4.5:1 with their text.

## Topology tab, health page and widgets

* The **Topology** tab (record sets, IP addresses, virtual machines, devices, VIPs) draws the path from a name to the
  hosts behind a VIP and always carries an equivalent table: see [Topology view](topology.md).
* **Source health** (`DNS Inventory > Sources`) and the dashboard widgets: see [Dashboards and metrics](dashboards.md).

## Permissions

| Surface | Requires |
| --- | --- |
| DNS tab | `view` on the core object and `netbox_dns_inventory.view_dnsrecord` |
| Service panel | `view_dnsrecord` (and `view` on the service) |
| Topology tab | `view` on the core object and `view_dnsrecord`; the graph omits every object the user may not view |
| Source health page and widget | `view_dnssource` |
| Resolution, split-horizon and VIP panels, VIP columns, name counts | `view_dnsrecord`; the VIP column and the count column are removed from the table for other users |

Content is restricted object by object: a user who may view a record but not the IP address sees the address without
the IP object; a user who may not view load balancers sees no VIPs; a member whose target is hidden is shown as its
address or ID only.

## Language and colour mode

All strings are translatable and the Turkish catalog is complete. NetBox picks the language from the user's
preference (stored as the `django_language` cookie at login) and the colour mode from `localStorage` (`netbox-color-mode`).

## Browser tests

The Gate 5 tests drive a headless Chromium against Django's live server and the **test** database (they never use a
running NetBox). They are opt-in and skipped when Playwright, a browser or the flag is missing:

```bash
uv pip install -p .venv playwright==1.65.3           # pinned in the dev extras
.venv/bin/playwright install chromium                # or reuse an existing download in ~/.cache/ms-playwright
DNSINV_UI_TESTS=1 DJANGO_ALLOW_ASYNC_UNSAFE=true \
  DNSINV_UI_SHOTS=/tmp/dnsinv-ui-shots \
  python manage.py test netbox_dns_inventory.tests.ui --keepdb
```

NetBox's Python environment needs Playwright on its path for this run: install it with
`uv pip install --target <dir> --python <netbox-venv>/bin/python playwright==1.65.3` and add `<dir>` to `PYTHONPATH`.
The tests cover the IP DNS tab with the VIP badge, the VM tab "via VIP", the record set list and resolution chain, and
the absence of the tab for a user without DNS permission, each in English and Turkish and in light and dark mode.
Live-server tests flush the test database after each test; run them with a separate test database name if the same
database is used by other runs.

Accessibility checks done in the browser tests: every badge has text, every VIP badge has a title, images have `alt`,
every plugin table has a caption and its header cells a `scope`, every link has a name, and the contrast ratio of the
VIP, state and status badges is at least 4.5:1 in light and dark mode. axe-core is not available offline and was not
run; keyboard navigation and screen reader behaviour were not tested automatically.
