"""Fixtures of the correlation tests. Only documentation-reserved names and addresses (and synthetic 10/8) are used."""

from __future__ import annotations

from itertools import count
from typing import Any

from dcim.models import Device, DeviceRole, DeviceType, Manufacturer, Site
from django.test import TestCase
from extras.models import Tag
from ipam.models import IPAddress, Prefix
from users.models import ObjectPermission, User
from virtualization.models import Cluster, ClusterType, VirtualMachine, VMInterface

from netbox_dns_inventory import normalize
from netbox_dns_inventory.models import DNSRecord, DNSRRset, DNSSource, DNSView, DNSZone, IPAssociation
from netbox_dns_inventory.tests.helpers import NOW, digest, make_rrset, make_run, make_sighting

_n = count(1)
RRTYPES = {"A": 1, "CNAME": 5, "PTR": 12, "AAAA": 28}


class CorrelationFixtures:
    """Builds views, zones, records with sightings, and NetBox IP addresses, VMs and devices (no TestCase base, so
    that live-server tests, which need committed data, can use the same builders)."""

    _runs: dict[int, Any]

    # -- DNS -------------------------------------------------------------------------------------------------------
    def view(self, name: str | None = None, **kwargs: Any) -> DNSView:
        return DNSView.objects.create(name=name or f"view-{next(_n)}.internal.example", **kwargs)

    def zone(self, view: DNSView, name: str = "example.com.") -> DNSZone:
        return DNSZone.objects.create(view=view, name=name)

    def source(self, view: DNSView, **kwargs: Any) -> DNSSource:
        return DNSSource.objects.create(name=f"src-{next(_n)}", provider="example", view=view, **kwargs)

    def record(
        self,
        zone: DNSZone,
        fqdn: str,
        rrtype: str,
        rdata: str,
        *,
        source: DNSSource | None = None,
    ) -> DNSRecord:
        code = RRTYPES[rrtype]
        rrset = DNSRRset.objects.filter(zone=zone, fqdn_ci=fqdn.lower(), rrtype=code).first()
        if rrset is None:
            rrset = make_rrset(zone, fqdn, rrtype=code)
        address: str | None = None
        target: str | None = None
        if rrtype in ("A", "AAAA"):
            address = normalize.canonical_ip(rdata)
        elif rrtype == "PTR":
            address = normalize.ptr_owner_to_address(fqdn)
            target = normalize.fqdn_ci(rdata)
        else:
            target = normalize.fqdn_ci(rdata)
        record = DNSRecord.objects.create(
            rrset=rrset,
            rdata_text=rdata,
            rdata_digest=digest(f"{fqdn.lower()}|{rdata}"),
            address=address,
            target_ci=target,
            first_seen=NOW,
            last_seen=NOW,
        )
        if source is not None:
            runs = self.__dict__.setdefault("_runs", {})
            run = runs.get(source.pk) or make_run(source)
            runs[source.pk] = run
            make_sighting(record, source, run)
        return record

    def association(self, record: DNSRecord) -> IPAssociation:
        return IPAssociation.objects.get(record=record)

    # -- NetBox ----------------------------------------------------------------------------------------------------
    @staticmethod
    def tag(slug: str) -> Tag:
        return Tag.objects.get_or_create(slug=slug, defaults={"name": slug})[0]

    @staticmethod
    def prefix(cidr: str, *tags: Tag, **kwargs: Any) -> Prefix:
        prefix = Prefix.objects.create(prefix=cidr, **kwargs)
        if tags:
            prefix.tags.add(*tags)
        return prefix

    @staticmethod
    def ip(address: str, *tags: Tag, **kwargs: Any) -> IPAddress:
        ip = IPAddress.objects.create(address=address, **kwargs)
        if tags:
            ip.tags.add(*tags)
        return ip

    @staticmethod
    def vm(name: str, *addresses: str) -> tuple[VirtualMachine, list[IPAddress]]:
        cluster_type = ClusterType.objects.get_or_create(name="Lab", slug="lab")[0]
        cluster = Cluster.objects.get_or_create(name="lab-cluster", defaults={"type": cluster_type})[0]
        vm = VirtualMachine.objects.create(name=name, cluster=cluster)
        iface = VMInterface.objects.create(virtual_machine=vm, name="eth0")
        ips = [IPAddress.objects.create(address=a, assigned_object=iface) for a in addresses]
        return vm, ips

    @staticmethod
    def device(name: str) -> Device:
        site = Site.objects.get_or_create(name="Lab site", slug="lab-site")[0]
        manufacturer = Manufacturer.objects.get_or_create(name="Generic", slug="generic")[0]
        device_type = DeviceType.objects.get_or_create(
            model="Server", slug="server", defaults={"manufacturer": manufacturer}
        )[0]
        role = DeviceRole.objects.get_or_create(name="Server", slug="server")[0]
        return Device.objects.create(name=name, site=site, device_type=device_type, role=role)

    # -- users -----------------------------------------------------------------------------------------------------
    @staticmethod
    def user_with(*models: str, name: str | None = None) -> User:
        """A user with unconstrained ``view`` on the given models (``app_label.model``)."""
        from core.models import ObjectType  # noqa: PLC0415

        user = User.objects.create_user(username=name or f"user-{next(_n)}")
        if models:
            permission = ObjectPermission.objects.create(name=f"view-{user.username}", actions=["view"])
            for label in models:
                app_label, model = label.split(".")
                permission.object_types.add(ObjectType.objects.get(app_label=app_label, model=model))
            permission.users.add(user)
        return user


class CorrelationTestCase(CorrelationFixtures, TestCase):
    """Fixture builders on a transactional ``TestCase``."""


ALL_VIEW_MODELS = (
    "netbox_dns_inventory.dnsrrset",
    "netbox_dns_inventory.dnsrecord",
    "netbox_dns_inventory.dnszone",
    "netbox_dns_inventory.dnsview",
    "netbox_dns_inventory.ipassociation",
    "netbox_dns_inventory.loadbalancer",
    "netbox_dns_inventory.loadbalancervip",
    "netbox_dns_inventory.loadbalancermember",
    "ipam.ipaddress",
    "ipam.prefix",
    "ipam.fhrpgroup",
    "ipam.fhrpgroupassignment",
    "virtualization.virtualmachine",
    "virtualization.vminterface",
    "dcim.device",
    "dcim.interface",
)
