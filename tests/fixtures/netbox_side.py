"""NetBox-side synthetic objects for a generated dataset (for the Django test database only).

Creates, deterministically for a given seed: prefixes tagged ``local``, ``dmz``, ``test`` and ``dr``; IP addresses for a
configurable share of the addresses the DNS dataset uses; virtual machines with two interfaces each (a share of the
addresses is assigned to them); a few NAT pairs; and a few load balancers with VIPs and members. Only
documentation-reserved addresses are used. Import it only after Django is set up; never run it against the lab
database.
"""

# ruff: noqa: S311  (a seeded pseudo-random generator for synthetic data, not for security)

from __future__ import annotations

import ipaddress
import random
from dataclasses import dataclass
from typing import Any

from .generate import Dataset

ENVIRONMENTS = ("local", "dmz", "test", "dr")
CHUNK = 5000


@dataclass
class NetBoxSideStats:
    prefixes: int = 0
    ip_addresses: int = 0
    duplicate_ips: int = 0
    virtual_machines: int = 0
    interfaces: int = 0
    assigned_ips: int = 0
    nat_pairs: int = 0
    load_balancers: int = 0
    vips: int = 0
    members: int = 0

    def as_dict(self) -> dict[str, int]:
        return dict(self.__dict__)


def _prefix_for(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Prefix of an address: the /16 for 10.0.0.0/8 and 172.16.0.0/12, the /24 for the documentation ranges (None: IPv6)."""
    if isinstance(addr, ipaddress.IPv6Address):
        return None
    length = 16 if addr in ipaddress.ip_network("10.0.0.0/8") or addr in ipaddress.ip_network("172.16.0.0/12") else 24
    return str(ipaddress.ip_network(f"{addr}/{length}", strict=False))


def populate(  # noqa: PLR0912, PLR0915
    dataset: Dataset,
    *,
    seed: int = 1,
    share: float = 0.7,
    vm_share: float = 0.3,
    nat_pairs: int = 5,
    load_balancers: int = 3,
) -> NetBoxSideStats:
    """Create the NetBox objects of ``dataset`` and return what was created.

    ``share`` is the part of the distinct DNS addresses that exist as IP address objects; ``vm_share`` the part of
    those that is assigned to a VM interface.
    """
    from django.contrib.contenttypes.models import ContentType  # noqa: PLC0415
    from extras.models import Tag  # noqa: PLC0415
    from ipam.models import IPAddress, Prefix  # noqa: PLC0415
    from virtualization.models import Cluster, ClusterType, VirtualMachine, VMInterface  # noqa: PLC0415

    from netbox_dns_inventory.models import LoadBalancer, LoadBalancerMember, LoadBalancerVIP  # noqa: PLC0415

    rng = random.Random(seed)
    stats = NetBoxSideStats()
    tags = {name: Tag.objects.get_or_create(name=name, slug=name)[0] for name in ENVIRONMENTS}

    addresses = [ipaddress.ip_address(a) for a in dataset.addresses]
    # -- prefixes: one /16 per used IPv4 range, the four environments in turn; /48 for IPv6 documentation space ----
    wanted: dict[str, None] = {}
    for a in addresses:
        p = _prefix_for(a)
        wanted[p or "2001:db8::/32"] = None
    prefixes = []
    for p in sorted(wanted):
        prefixes.append(Prefix(prefix=p))
    Prefix.objects.bulk_create(prefixes, batch_size=CHUNK)
    stats.prefixes = len(prefixes)
    prefix_ct = ContentType.objects.get_for_model(Prefix)
    through = Prefix.tags.through
    tagged = []
    for i, prefix in enumerate(Prefix.objects.order_by("pk")):
        tagged.append(through(content_type=prefix_ct, object_id=prefix.pk, tag=tags[ENVIRONMENTS[i % 4]]))
    through.objects.bulk_create(tagged, batch_size=CHUNK)

    # -- IP addresses: a share of the DNS addresses -------------------------------------------------------------
    chosen = [a for a in addresses if rng.random() < share]
    duplicates = [a for a in chosen if rng.random() < 0.001]  # a second object of the same address (ambiguity)
    versions = [a.version for a in chosen]
    ip_objects = [IPAddress(address=f"{a}/{'32' if a.version == 4 else '128'}", status="active") for a in chosen]
    ip_objects += [IPAddress(address=f"{a}/{'32' if a.version == 4 else '128'}", status="active") for a in duplicates]
    stats.duplicate_ips = len(duplicates)

    # -- VMs with two interfaces; a share of the IPv4 addresses is assigned to interfaces -------------------------
    ctype, _created = ClusterType.objects.get_or_create(name="Synthetic", slug="synthetic")
    cluster, _created = Cluster.objects.get_or_create(name="bench-cluster.test", type=ctype)
    vm_count = max(10, len(chosen) // 40)
    vm_kwargs: dict[str, Any] = {"cluster": cluster, "status": "active"}
    vm_type_model = VirtualMachine._meta.get_field("virtual_machine_type").related_model
    if vm_type_model is not None:
        vm_kwargs["virtual_machine_type"] = vm_type_model.objects.get_or_create(
            name="bench-vm", slug="bench-vm", defaults={}
        )[0]
    vms = [VirtualMachine(name=f"vm{i:05d}.internal.example", **vm_kwargs) for i in range(vm_count)]
    for start in range(0, len(vms), CHUNK):
        VirtualMachine.objects.bulk_create(vms[start : start + CHUNK])
    vm_ids = list(VirtualMachine.objects.order_by("pk").values_list("pk", flat=True))
    stats.virtual_machines = len(vm_ids)
    ifaces = [VMInterface(virtual_machine_id=pk, name=f"eth{n}") for pk in vm_ids for n in (0, 1)]
    for start in range(0, len(ifaces), CHUNK):
        VMInterface.objects.bulk_create(ifaces[start : start + CHUNK])
    iface_ids = list(VMInterface.objects.order_by("pk").values_list("pk", flat=True))
    stats.interfaces = len(iface_ids)
    iface_ct = ContentType.objects.get_for_model(VMInterface)
    cursor = 0
    for ip, version in zip(ip_objects[: len(chosen)], versions, strict=True):
        if cursor < len(iface_ids) and version == 4 and rng.random() < vm_share:
            ip.assigned_object_type = iface_ct
            ip.assigned_object_id = iface_ids[cursor]
            cursor += 1
    stats.assigned_ips = cursor
    for start in range(0, len(ip_objects), CHUNK):
        IPAddress.objects.bulk_create(ip_objects[start : start + CHUNK])
    stats.ip_addresses = len(ip_objects)

    # -- NAT pairs: an outside address in 203.0.113.0/24 whose inside is a created, VM-assigned address ---------------
    assigned = list(IPAddress.objects.filter(assigned_object_type=iface_ct).order_by("pk")[:nat_pairs])
    for i, inside in enumerate(assigned):
        IPAddress.objects.create(address=f"203.0.113.{200 + i}/32", status="active", nat_inside=inside)
        stats.nat_pairs += 1

    # -- load balancers: VIPs on documentation addresses, three VM members each ------------------------------------
    vm_ct = ContentType.objects.get_for_model(VirtualMachine)
    for n in range(load_balancers):
        lb = LoadBalancer.objects.create(name=f"lb{n}.internal.example", kind="haproxy")
        stats.load_balancers += 1
        for v in range(2):
            vip_ip = IPAddress.objects.create(address=f"198.51.100.{10 + n * 4 + v}/32", status="active")
            vip = LoadBalancerVIP.objects.create(
                load_balancer=lb, ip_address=vip_ip, protocol="tcp", port=443, name=f"vip{n}-{v}"
            )
            stats.vips += 1
            for m in range(3):
                LoadBalancerMember.objects.create(
                    vip=vip,
                    target_object_type=vm_ct,
                    target_object_id=vm_ids[(n * 6 + v * 3 + m) % len(vm_ids)],
                    port=8443,
                )
                stats.members += 1
    return stats
