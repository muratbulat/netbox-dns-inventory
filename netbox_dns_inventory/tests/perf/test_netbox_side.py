"""The NetBox-side synthetic generator (tests/fixtures/netbox_side.py): reserved addresses only, deterministic."""

from __future__ import annotations

import ipaddress
import sys
import unittest
from pathlib import Path

from django.db import transaction
from django.test import TestCase
from extras.models import Tag
from ipam.models import IPAddress, Prefix
from virtualization.models import VirtualMachine

from netbox_dns_inventory.models import LoadBalancerMember, LoadBalancerVIP

REPO_ROOT = Path(__file__).resolve().parents[3]
if (REPO_ROOT / "tests" / "fixtures" / "netbox_side.py").exists():
    sys.path.insert(0, str(REPO_ROOT))
    from tests.fixtures import generate, netbox_side

    AVAILABLE = True
else:  # installed package without the repository's test fixtures
    AVAILABLE = False


@unittest.skipUnless(AVAILABLE, "tests/fixtures is not part of the installed package")
class NetBoxSideGeneratorTest(TestCase):
    def test_creates_objects_with_reserved_addresses_only(self) -> None:
        dataset = generate.generate(1, 3000, 4)
        stats = netbox_side.populate(dataset, seed=1, share=0.7)

        self.assertEqual(set(Tag.objects.values_list("name", flat=True)), {"local", "dmz", "test", "dr"})
        self.assertEqual(stats.prefixes, Prefix.objects.count())
        self.assertGreater(stats.ip_addresses, 0.6 * len(dataset.addresses))
        self.assertLess(stats.ip_addresses, 0.8 * len(dataset.addresses) + stats.duplicate_ips + 30)
        allowed = generate.ALLOWED_NETWORKS
        for ip in IPAddress.objects.all():
            addr = ip.address.ip
            self.assertTrue(
                any(ipaddress.ip_address(str(addr)) in net for net in allowed if net.version == addr.version),
                str(addr),
            )
        for prefix in Prefix.objects.all():
            net = ipaddress.ip_network(str(prefix.prefix))
            self.assertTrue(any(net.subnet_of(a) for a in allowed if a.version == net.version), str(net))  # type: ignore[arg-type]
        self.assertGreater(VirtualMachine.objects.count(), 0)
        self.assertEqual(stats.nat_pairs, IPAddress.objects.exclude(nat_inside=None).count())
        self.assertEqual(stats.vips, LoadBalancerVIP.objects.count())
        self.assertEqual(stats.members, LoadBalancerMember.objects.count())
        self.assertTrue(all(vm.name.endswith(".internal.example") for vm in VirtualMachine.objects.all()))

    def test_is_deterministic(self) -> None:
        class Rollback(Exception):
            pass

        def run(seed: int) -> tuple[dict[str, int], list[str]]:
            dataset = generate.generate(2, 3000, 4)
            captured: list[tuple[dict[str, int], list[str]]] = []
            try:
                with transaction.atomic():
                    stats = netbox_side.populate(dataset, seed=seed)
                    addresses = sorted(str(a) for a in IPAddress.objects.values_list("address", flat=True))
                    captured.append((stats.as_dict(), addresses))
                    raise Rollback
            except Rollback:
                pass
            return captured[0]

        first, again, other = run(5), run(5), run(6)
        self.assertEqual(first, again)
        self.assertNotEqual(first[1], other[1])
