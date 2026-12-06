# Load balancers

The plugin keeps a small model of load balancers and reverse proxies so that names reaching a VIP can be followed to
the servers behind it ([ADR-0010](adr/0010-load-balancer-models.md)). Menu: **DNS Inventory > Load balancing**.

| Model | Fields |
| --- | --- |
| Load balancer | name (unique), kind (`f5`, `haproxy`, `nginx`, `other`), host (device or virtual machine, optional), tenant, environment tag, origin |
| VIP | load balancer, IP address (must exist in NetBox), protocol (`any`, `tcp`, `udp`), port (empty: all ports), name, host names, origin |
| Member | VIP, target (IP address, virtual machine or device) or an address only, port, weight, state (`enabled`, `disabled`, `drain`), match, origin |

All three are change-logged and have description, comments, tags and custom fields. Host names are stored absolute
and lower-case (`app.example.com.`). `match` is a free-form routing rule of a reverse proxy, for example
`host:app.example.com`, `sni:app.example.com` or `path:/api`.

The origin tells who maintains a row: `manual` (entered in the UI or API), `import` (bulk import) or `netbox_mapping`
(the mapping adapter below).

## Manual entry

HAProxy and NGINX front ends are entered by hand:

1. Add a load balancer, for example `haproxy-1` of kind `haproxy`, optionally on the virtual machine it runs on.
2. Add a VIP: the load balancer, the NetBox IP address of the front end (`192.0.2.10`), protocol `tcp`, port `443`, and
   the host names it routes (`app.example.com`, one per line).
3. Add members: the VIP and a target (the backend's IP address, virtual machine or device). A backend that is not in
   NetBox is entered by address; it raises a `member_ip_not_in_netbox` finding until the address is documented.

## Bulk import

All three models support CSV, JSON and YAML import (origin `import` unless given).

Load balancers (`host_type`: `device` or `virtual_machine`; `host`: its name):

```csv
name,kind,host_type,host,environment_tag
haproxy-1,haproxy,virtual_machine,lb-vm-1,dmz
nginx-1,nginx,,,
```

VIPs (`ip_address` is the address of an existing NetBox IP address; add `vrf` if the address exists in several VRFs;
`hostnames` separated by spaces or commas):

```csv
load_balancer,name,ip_address,protocol,port,hostnames
haproxy-1,web,192.0.2.10,tcp,443,app.example.com www.example.com
nginx-1,api,198.51.100.20,tcp,443,api.example.com
```

Members, by VIP name (or VIP address) and target address or name. `target_type` is `ip_address` (default),
`virtual_machine` or `device`; `load_balancer` is needed only when the VIP name is not unique. An address that is no IP
address in NetBox becomes an address-only member:

```csv
load_balancer,vip,target_type,target,port,weight,state,match
haproxy-1,web,ip_address,10.1.0.11,8443,10,enabled,
haproxy-1,web,virtual_machine,web-2,8443,10,drain,
nginx-1,api,ip_address,203.0.113.77,8080,,,path:/v1
```

The same in YAML:

```yaml
- load_balancer: haproxy-1
  vip: web
  target: 10.1.0.11
  port: 8443
- vip: 192.0.2.10
  target_type: virtual_machine
  target: web-2
  state: drain
```

## NetBox-native signals

Without any plugin rows, the plugin already recognizes VIPs from NetBox data (origin `netbox_native`):

- IP addresses with role **VIP** or **Anycast**;
- IP addresses assigned to an **FHRP group** (VRRP, HSRP, CARP, ...); the members are the devices and virtual machines
  whose interfaces are assigned to the group.

NAT uses NetBox's `IPAddress.nat_inside`: a name on a public address whose inside address is a VIP reaches that VIP.

## Mapping adapter (disabled by default)

Another tool may already write load balancer data into NetBox, for example a sync that tags F5 virtual server addresses
and stores pool members in a custom field. The `lb_mapping` setting maps those fields to plugin rows with origin
`netbox_mapping`. It is **disabled by default (`None`)**: configure it once the fields written by the external sync
are confirmed. The adapter only reads NetBox objects and only maintains rows of its own origin; manual and imported
rows are never changed. It runs with the full correlation job.

Example (the tag and custom field names are placeholders):

```python
PLUGINS_CONFIG = {
    "netbox_dns_inventory": {
        "lb_mapping": {
            # Load balancer of the VIPs; created with origin netbox_mapping when missing.
            "load_balancer": {"name": "f5-dmz", "kind": "f5"},
            # Optional: custom field on the VIP IP address with the load balancer name.
            "load_balancer_field": "f5_device",
            # IP addresses that are VIPs: every given condition must hold (tag slug, custom field set, role).
            "vip": {"tag": "f5-vip", "custom_field": "f5_vip"},
            # Members: a custom field on the VIP IP address listing "192.0.2.21:8443, 192.0.2.22:8443" ...
            "members": {"custom_field": "f5_pool_members"},
            # ... or instead a custom field on each member IP address holding the VIP address it serves:
            # "members": {"vip_field": "f5_serves"},
            "port_field": "f5_vip_port",  # optional: custom field with the VIP port
            "protocol": "tcp",  # tcp, udp or any
        },
    },
}
```

A member address that matches exactly one IP address in NetBox is linked to it. An address with no match, or with
several matches, is stored as an address-only member; the adapter never guesses. An invalid mapping stops the job with
an error naming the key.

## Findings

| Kind | Severity | Meaning |
| --- | --- | --- |
| `vip_without_dns` | info | No A/AAAA record reaches the VIP. |
| `dns_to_vip_without_members` | medium | Names reach the VIP, but it has no members. |
| `member_ip_not_in_netbox` | medium | A member given by address only, and no IP address in NetBox has it. |

See [Correlation](correlation.md) for how names, NAT and VIPs are followed.

See [user interface](ui.md) for the VIP badges, the DNS tab of VIP addresses and backends, and the VIP and load balancer pages.
