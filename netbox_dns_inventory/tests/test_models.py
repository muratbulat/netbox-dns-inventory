"""Model, constraint, index and validator tests."""

from core.models import ObjectChange, ObjectType
from django.core.exceptions import ValidationError
from django.db import IntegrityError, connection, transaction
from django.db.models import ProtectedError, RestrictedError
from django.test import TestCase
from ipam.models import VRF, IPAddress
from netbox.models.features import ChangeLoggingMixin
from utilities.querysets import RestrictedQuerySet

from netbox_dns_inventory import models
from netbox_dns_inventory.models import (
    DNSFinding,
    DNSRecord,
    DNSRecordSighting,
    DNSRRset,
    DNSSource,
    DNSView,
    DNSZone,
    IPAssociation,
    SourceZoneState,
    ZoneGroup,
)
from netbox_dns_inventory.validators import validate_non_secret_config, validate_secret_ref

from .helpers import (
    digest,
    make_association,
    make_change,
    make_finding,
    make_group,
    make_record,
    make_rrset,
    make_run,
    make_sighting,
    make_source,
    make_state,
    make_view,
    make_zone,
)

CONFIG_MODELS = (DNSSource, DNSView, ZoneGroup, DNSZone, DNSFinding)
INVENTORY_MODELS = (
    models.SyncRun,
    SourceZoneState,
    DNSRRset,
    DNSRecord,
    DNSRecordSighting,
    IPAssociation,
    models.DNSRecordChange,
)


class ModelKindTest(TestCase):
    def test_inventory_models_are_not_change_logged(self) -> None:
        for model in INVENTORY_MODELS:
            with self.subTest(model=model.__name__):
                self.assertFalse(issubclass(model, ChangeLoggingMixin))
                self.assertIsInstance(model.objects.all(), RestrictedQuerySet)

    def test_config_models_are_change_logged(self) -> None:
        for model in CONFIG_MODELS:
            with self.subTest(model=model.__name__):
                self.assertTrue(issubclass(model, ChangeLoggingMixin))
                self.assertIsInstance(model.objects.all(), RestrictedQuerySet)

    def test_inventory_writes_create_no_object_changes(self) -> None:
        before = ObjectChange.objects.count()
        record = make_record()
        make_sighting(record)
        make_association(record)
        make_change(record.rrset)
        self.assertEqual(ObjectChange.objects.count(), before)

    def test_all_models_are_public_object_types(self) -> None:
        for model in (*CONFIG_MODELS, *INVENTORY_MODELS):
            with self.subTest(model=model.__name__):
                self.assertTrue(
                    ObjectType.objects.public()
                    .filter(app_label="netbox_dns_inventory", model=model._meta.model_name)
                    .exists()
                )

    def test_absolute_urls(self) -> None:
        instances = (
            make_source(),
            make_view(),
            make_group(),
            make_zone(),
            make_run(),
            make_state(),
            make_rrset(),
            make_record(),
            make_sighting(),
            make_association(),
            make_change(),
            make_finding(),
        )
        for instance in instances:
            with self.subTest(model=type(instance).__name__):
                url = instance.get_absolute_url()
                self.assertTrue(url.startswith("/plugins/dns-inventory/"), url)
                self.assertTrue(url.rstrip("/").endswith(str(instance.pk)))


class ValidatorTest(TestCase):
    def test_secret_ref_accepts_references(self) -> None:
        for value in ("env:DNS_PASSWORD", "env:_X1", "file:/run/secrets/dns"):
            with self.subTest(value=value):
                validate_secret_ref(value)

    def test_secret_ref_rejects_secrets(self) -> None:
        for value in ("hunter2", "env:lower", "env:", "file:relative/path", "file:", "ENV:X", "env:A B", "env:A\nB"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                validate_secret_ref(value)

    def test_config_must_be_object(self) -> None:
        values: list[object] = [[], "text", 5, None]
        for value in values:
            with self.subTest(value=value), self.assertRaises(ValidationError):
                validate_non_secret_config(value)

    def test_config_rejects_secret_like_keys(self) -> None:
        for config in (
            {"password": "x"},
            {"auth": {"api_key": "x"}},
            {"servers": [{"token": "x"}]},
            {"clientSecret": "x"},
            {"private-key": "x"},
        ):
            with self.subTest(config=config), self.assertRaises(ValidationError):
                validate_non_secret_config(config)

    def test_config_accepts_plain_settings(self) -> None:
        validate_non_secret_config({"servers": ["dns1.internal.example"], "bypass_cache": True, "port": 53})
        validate_non_secret_config({})

    def test_source_full_clean_applies_validators(self) -> None:
        source = DNSSource(name="s1", provider="example", view=make_view(), secret_ref="plain-secret")  # noqa: S106
        with self.assertRaises(ValidationError) as ctx:
            source.full_clean()
        self.assertIn("secret_ref", ctx.exception.message_dict)
        source.secret_ref = "env:DNS_SECRET"  # noqa: S105
        source.config = {"password": "x"}
        with self.assertRaises(ValidationError) as ctx:
            source.full_clean()
        self.assertIn("config", ctx.exception.message_dict)
        source.config = {"servers": ["dns1.internal.example"]}
        source.full_clean()


class ZoneTest(TestCase):
    def test_name_ci_is_derived(self) -> None:
        zone = make_zone(name="Example.COM.")
        self.assertEqual(zone.name_ci, "example.com.")

    def test_clean_requires_absolute_ascii_name(self) -> None:
        view = make_view()
        with self.assertRaises(ValidationError) as ctx:
            DNSZone(view=view, name="example.com").full_clean()
        self.assertIn("name", ctx.exception.message_dict)
        with self.assertRaises(ValidationError) as ctx:
            DNSZone(view=view, name="bücher.example.com.").full_clean()
        self.assertIn("name", ctx.exception.message_dict)
        DNSZone(view=view, name="xn--bcher-kva.example.com.").full_clean()

    def test_duplicate_name_in_view_is_a_validation_error(self) -> None:
        view = make_view()
        make_zone(view, "example.com.")
        with self.assertRaises(ValidationError) as ctx:
            DNSZone(view=view, name="EXAMPLE.com.").full_clean()
        self.assertIn("name", ctx.exception.message_dict)
        # The same name in another view is fine.
        DNSZone(view=make_view(), name="example.com.").full_clean()

    def test_duplicate_name_in_view_hits_the_database_constraint(self) -> None:
        view = make_view()
        make_zone(view, "example.com.")
        with self.assertRaises(IntegrityError), transaction.atomic():
            make_zone(view, "Example.Com.")

    def test_editing_a_zone_does_not_conflict_with_itself(self) -> None:
        zone = make_zone(name="example.org.")
        zone.full_clean()


class UniqueConstraintTest(TestCase):
    def assertViolates(self, factory) -> None:  # type: ignore[no-untyped-def]
        with self.assertRaises(IntegrityError), transaction.atomic():
            factory()

    def test_names(self) -> None:
        make_source(name="dup")
        make_view(name="dup")
        make_group(name="dup")
        self.assertViolates(lambda: make_source(name="dup"))
        self.assertViolates(lambda: make_view(name="dup"))
        self.assertViolates(lambda: make_group(name="dup"))
        with self.assertRaises(IntegrityError), transaction.atomic():
            ZoneGroup.objects.create(name="other", slug="dup")

    def test_rrset(self) -> None:
        zone = make_zone()
        make_rrset(zone, "www.example.com.", 1)
        self.assertViolates(lambda: make_rrset(zone, "WWW.example.com.", 1))
        make_rrset(zone, "www.example.com.", 28)
        make_rrset(make_zone(), "www.example.com.", 1)

    def test_record(self) -> None:
        rrset = make_rrset()
        make_record(rrset, "192.0.2.1")
        self.assertViolates(lambda: make_record(rrset, "192.0.2.1"))
        make_record(rrset, "192.0.2.2")

    def test_sighting(self) -> None:
        record = make_record()
        source = make_source()
        make_sighting(record, source, server="dns1.internal.example", scope="")
        self.assertViolates(lambda: make_sighting(record, source, server="dns1.internal.example", scope=""))
        make_sighting(record, source, server="dns1.internal.example", scope="dmz")
        make_sighting(record, source, server="dns2.internal.example", scope="")

    def test_source_zone_state(self) -> None:
        source, zone = make_source(), make_zone()
        make_state(source, zone)
        self.assertViolates(lambda: make_state(source, zone))

    def test_ip_association_treats_null_vrf_as_equal(self) -> None:
        record = make_record()
        make_association(record, address="192.0.2.5", vrf=None)
        self.assertViolates(lambda: make_association(record, address="192.0.2.5", vrf=None))
        vrf = VRF.objects.create(name="dmz-test")
        make_association(record, address="192.0.2.5", vrf=vrf)
        self.assertViolates(lambda: make_association(record, address="192.0.2.5", vrf=vrf))
        make_association(record, address="198.51.100.5", vrf=None)

    def test_finding(self) -> None:
        make_finding(kind="a", fingerprint="x")
        self.assertViolates(lambda: make_finding(kind="a", fingerprint="x"))
        make_finding(kind="b", fingerprint="x")


class RelationBehaviourTest(TestCase):
    def test_ip_association_survives_ip_address_deletion(self) -> None:
        ip = IPAddress.objects.create(address="192.0.2.77/24")
        association = make_association(ip_address=ip, address="192.0.2.77")
        ip.delete()
        association.refresh_from_db()
        self.assertIsNone(association.ip_address)

    def test_deleting_source_cascades_to_runs_and_sightings(self) -> None:
        source = make_source()
        run = make_run(source)
        sighting = make_sighting(source=source, run=run)
        source.delete()
        self.assertFalse(DNSRecordSighting.objects.filter(pk=sighting.pk).exists())
        self.assertFalse(models.SyncRun.objects.filter(pk=run.pk).exists())

    def test_deleting_run_with_sightings_is_restricted(self) -> None:
        sighting = make_sighting()
        with self.assertRaises(RestrictedError):
            sighting.last_run.delete()

    def test_view_with_zones_is_protected(self) -> None:
        zone = make_zone()
        with self.assertRaises(ProtectedError):
            zone.view.delete()

    def test_deleting_record_keeps_change_history(self) -> None:
        record = make_record()
        change = make_change(record.rrset, record=record)
        record.delete()
        change.refresh_from_db()
        self.assertIsNone(change.record)


class IndexTest(TestCase):
    """The PostgreSQL index definitions required by the design note."""

    @staticmethod
    def index_definitions() -> dict[str, str]:
        with connection.cursor() as cursor:
            cursor.execute("SELECT indexname, indexdef FROM pg_indexes WHERE tablename LIKE 'netbox_dns_inventory_%%'")
            return dict(cursor.fetchall())

    def test_inet_columns(self) -> None:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT table_name, column_name, udt_name FROM information_schema.columns "
                "WHERE table_name IN ('netbox_dns_inventory_dnsrecord', 'netbox_dns_inventory_ipassociation') "
                "AND column_name = 'address'"
            )
            self.assertEqual({row[2] for row in cursor.fetchall()}, {"inet"})

    def test_required_indexes_exist(self) -> None:
        definitions = self.index_definitions()
        expected = {
            "dnsinv_record_address_gist": ("gist", "inet_ops"),
            "dnsinv_record_target_trgm": ("gin", "gin_trgm_ops"),
            "dnsinv_rrset_fqdn_ci_trgm": ("gin", "gin_trgm_ops"),
            "dnsinv_record_target_pat": ("btree", "text_pattern_ops"),
            "dnsinv_rrset_fqdn_ci_pat": ("btree", "text_pattern_ops"),
        }
        for name, (method, opclass) in expected.items():
            with self.subTest(index=name):
                self.assertIn(name, definitions)
                self.assertIn(f"USING {method}", definitions[name])
                self.assertIn(opclass, definitions[name])
        for name in (
            "dnsinv_record_address",
            "dnsinv_rrset_fqdn_rev_pat",
            "dnsinv_sighting_src_scope",
            "dnsinv_sighting_record",
            "dnsinv_ipassoc_ip_address",
            "dnsinv_ipassoc_addr_vrf",
        ):
            with self.subTest(index=name):
                self.assertIn(name, definitions)

    def test_nulls_not_distinct_constraint(self) -> None:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'dnsinv_unique_ipassociation'"
            )
            self.assertIn("NULLS NOT DISTINCT", cursor.fetchone()[0])

    def test_cidr_containment_and_trigram_queries(self) -> None:
        make_record(rdata="192.0.2.10", address="192.0.2.10")
        make_record(rdata="198.51.100.4", address="198.51.100.4")
        make_record(rdata="2001:db8::1", address="2001:db8::1")
        found = DNSRecord.objects.extra(where=["address << %s::inet"], params=["192.0.2.0/24"])
        self.assertEqual([str(r.address) for r in found], ["192.0.2.10"])
        make_record(rdata="target", target_ci="mail.example.com.")
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT count(*) FROM netbox_dns_inventory_dnsrecord WHERE target_ci %% %s", ["mail.example.com."]
            )
            self.assertEqual(cursor.fetchone()[0], 1)

    def test_binary_digests_round_trip(self) -> None:
        record = make_record(rdata="192.0.2.1")
        record.refresh_from_db()
        self.assertEqual(bytes(record.rdata_digest), digest("192.0.2.1"))
        self.assertEqual(record.rdata_digest_hex, digest("192.0.2.1").hex())
        self.assertEqual(len(record.rdata_digest_hex or ""), 64)
        self.assertEqual(record.rrset.content_hash_hex, digest(record.rrset.fqdn).hex())
