"""Choice sets for NetBox DNS Inventory.

The choice sets deliberately define no ``key``: administrators cannot extend them through ``FIELD_CHOICES``, because
the sync engine and the correlation logic only know the values defined here.
"""

from django.utils.translation import gettext_lazy as _
from utilities.choices import ChoiceSet


class DNSSourceStatusChoices(ChoiceSet):
    STATUS_NEW = "new"
    STATUS_OK = "ok"
    STATUS_PARTIAL = "partial"
    STATUS_FAILED = "failed"
    STATUS_HELD = "held"
    STATUS_DISABLED = "disabled"

    CHOICES = [
        (STATUS_NEW, _("New"), "blue"),
        (STATUS_OK, _("OK"), "green"),
        (STATUS_PARTIAL, _("Partial"), "orange"),
        (STATUS_FAILED, _("Failed"), "red"),
        (STATUS_HELD, _("Held"), "yellow"),
        (STATUS_DISABLED, _("Disabled"), "gray"),
    ]


class DNSViewKindChoices(ChoiceSet):
    KIND_INTERNAL = "internal"
    KIND_EXTERNAL = "external"
    KIND_SCOPE = "scope"
    KIND_INSTANCE = "instance"

    CHOICES = [
        (KIND_INTERNAL, _("Internal"), "blue"),
        (KIND_EXTERNAL, _("External"), "orange"),
        (KIND_SCOPE, _("Scope"), "cyan"),
        (KIND_INSTANCE, _("Instance"), "purple"),
    ]


class DNSZoneKindChoices(ChoiceSet):
    KIND_PRIMARY = "primary"
    KIND_SECONDARY = "secondary"
    KIND_STUB = "stub"
    KIND_FORWARDER = "forwarder"
    KIND_OTHER = "other"

    CHOICES = [
        (KIND_PRIMARY, _("Primary"), "green"),
        (KIND_SECONDARY, _("Secondary"), "blue"),
        (KIND_STUB, _("Stub"), "cyan"),
        (KIND_FORWARDER, _("Forwarder"), "orange"),
        (KIND_OTHER, _("Other"), "gray"),
    ]


class SyncRunModeChoices(ChoiceSet):
    MODE_FULL = "full"
    MODE_SERIAL_GATED = "serial_gated"
    MODE_DRY_RUN = "dry_run"

    CHOICES = [
        (MODE_FULL, _("Full")),
        (MODE_SERIAL_GATED, _("Serial-gated")),
        (MODE_DRY_RUN, _("Dry run")),
    ]


class SyncRunStatusChoices(ChoiceSet):
    STATUS_RUNNING = "running"
    STATUS_OK = "ok"
    STATUS_PARTIAL = "partial"
    STATUS_FAILED = "failed"
    STATUS_HELD = "held"
    STATUS_SKIPPED = "skipped"

    CHOICES = [
        (STATUS_RUNNING, _("Running"), "blue"),
        (STATUS_OK, _("OK"), "green"),
        (STATUS_PARTIAL, _("Partial"), "orange"),
        (STATUS_FAILED, _("Failed"), "red"),
        (STATUS_HELD, _("Held"), "yellow"),
        (STATUS_SKIPPED, _("Skipped"), "gray"),
    ]


class DNSRecordStateChoices(ChoiceSet):
    STATE_PRESENT = "present"
    STATE_STALE = "stale"
    STATE_ABSENT = "absent"

    CHOICES = [
        (STATE_PRESENT, _("Present"), "green"),
        (STATE_STALE, _("Stale"), "orange"),
        (STATE_ABSENT, _("Absent"), "gray"),
    ]


class IPAssociationStateChoices(ChoiceSet):
    STATE_CONFIRMED = "confirmed"
    STATE_INFERRED = "inferred"
    STATE_AMBIGUOUS = "ambiguous"
    STATE_UNRESOLVED = "unresolved"

    CHOICES = [
        (STATE_CONFIRMED, _("Confirmed"), "green"),
        (STATE_INFERRED, _("Inferred"), "cyan"),
        (STATE_AMBIGUOUS, _("Ambiguous"), "orange"),
        (STATE_UNRESOLVED, _("Unresolved"), "red"),
    ]


class IPAssociationPinChoices(ChoiceSet):
    PIN_NONE = "none"
    PIN_PINNED = "pinned"
    PIN_REJECTED = "rejected"

    CHOICES = [
        (PIN_NONE, _("None"), "gray"),
        (PIN_PINNED, _("Pinned"), "blue"),
        (PIN_REJECTED, _("Rejected"), "red"),
    ]


class DNSRecordChangeActionChoices(ChoiceSet):
    ACTION_ADDED = "added"
    ACTION_REMOVED = "removed"
    ACTION_VALUE_CHANGED = "value_changed"
    ACTION_TTL_CHANGED = "ttl_changed"
    ACTION_BECAME_STALE = "became_stale"
    ACTION_REAPPEARED = "reappeared"

    CHOICES = [
        (ACTION_ADDED, _("Added"), "green"),
        (ACTION_REMOVED, _("Removed"), "red"),
        (ACTION_VALUE_CHANGED, _("Value changed"), "blue"),
        (ACTION_TTL_CHANGED, _("TTL changed"), "cyan"),
        (ACTION_BECAME_STALE, _("Became stale"), "orange"),
        (ACTION_REAPPEARED, _("Reappeared"), "teal"),
    ]


class DNSFindingSeverityChoices(ChoiceSet):
    SEVERITY_INFO = "info"
    SEVERITY_LOW = "low"
    SEVERITY_MEDIUM = "medium"
    SEVERITY_HIGH = "high"

    CHOICES = [
        (SEVERITY_INFO, _("Info"), "blue"),
        (SEVERITY_LOW, _("Low"), "cyan"),
        (SEVERITY_MEDIUM, _("Medium"), "orange"),
        (SEVERITY_HIGH, _("High"), "red"),
    ]


class DNSFindingStatusChoices(ChoiceSet):
    STATUS_OPEN = "open"
    STATUS_ACKNOWLEDGED = "acknowledged"
    STATUS_SUPPRESSED = "suppressed"
    STATUS_RESOLVED = "resolved"

    CHOICES = [
        (STATUS_OPEN, _("Open"), "red"),
        (STATUS_ACKNOWLEDGED, _("Acknowledged"), "blue"),
        (STATUS_SUPPRESSED, _("Suppressed"), "gray"),
        (STATUS_RESOLVED, _("Resolved"), "green"),
    ]


class LoadBalancerKindChoices(ChoiceSet):
    KIND_F5 = "f5"
    KIND_HAPROXY = "haproxy"
    KIND_NGINX = "nginx"
    KIND_OTHER = "other"

    CHOICES = [
        (KIND_F5, _("F5"), "red"),
        (KIND_HAPROXY, _("HAProxy"), "blue"),
        (KIND_NGINX, _("NGINX"), "green"),
        (KIND_OTHER, _("Other"), "gray"),
    ]


class LoadBalancerOriginChoices(ChoiceSet):
    ORIGIN_MANUAL = "manual"
    ORIGIN_NETBOX_MAPPING = "netbox_mapping"
    ORIGIN_IMPORT = "import"

    CHOICES = [
        (ORIGIN_MANUAL, _("Manual"), "blue"),
        (ORIGIN_NETBOX_MAPPING, _("NetBox mapping"), "purple"),
        (ORIGIN_IMPORT, _("Import"), "cyan"),
    ]


class LoadBalancerProtocolChoices(ChoiceSet):
    PROTOCOL_ANY = "any"
    PROTOCOL_TCP = "tcp"
    PROTOCOL_UDP = "udp"

    CHOICES = [
        (PROTOCOL_ANY, _("Any")),
        (PROTOCOL_TCP, _("TCP")),
        (PROTOCOL_UDP, _("UDP")),
    ]


class LoadBalancerMemberStateChoices(ChoiceSet):
    STATE_ENABLED = "enabled"
    STATE_DISABLED = "disabled"
    STATE_DRAIN = "drain"

    CHOICES = [
        (STATE_ENABLED, _("Enabled"), "green"),
        (STATE_DISABLED, _("Disabled"), "red"),
        (STATE_DRAIN, _("Drain"), "orange"),
    ]


class DNSFindingDispositionChoices(ChoiceSet):
    """What an operator decided about a finding (reports workflow)."""

    DISPOSITION_NONE = ""
    DISPOSITION_KEEP = "keep"
    DISPOSITION_REMOVE = "remove"

    CHOICES = [
        (DISPOSITION_NONE, _("None"), "gray"),
        (DISPOSITION_KEEP, _("Keep"), "green"),
        (DISPOSITION_REMOVE, _("Removal candidate"), "red"),
    ]
