"""Background jobs of the reports (documented ``netbox.jobs.JobRunner`` and ``system_job`` API).

* ``ReportJob`` evaluates every report rule of every zone (or of one zone) and reactivates expired suppressions. It is
  a system job with the interval of ``reports_interval`` (minutes; 0 disables the schedule). Rules also run right
  after each zone's correlation, so the schedule mainly catches the time-based rules (``stale_dynamic``,
  ``not_seen``) and changes of NetBox data.
* ``DigestJob`` sends the daily digest notifications; it is registered (daily) only when ``digest_enabled`` is set.

Both settings are read at start-up.
"""

from __future__ import annotations

from typing import Any

from netbox.jobs import JobRunner, system_job

from netbox_dns_inventory.conf import plugin_setting
from netbox_dns_inventory.models import DNSZone

from .digest import send_digest
from .run import run_reports
from .settings import get_report_settings

__all__ = ("DIGEST_INTERVAL", "DigestJob", "ReportJob", "enqueue_reports")

DIGEST_INTERVAL = 24 * 60


class ReportJob(JobRunner):
    """Evaluate the report rules (unused candidates and consistency findings)."""

    class Meta:
        name = "DNS reports"

    def run(self, *args: Any, **kwargs: Any) -> None:
        zones = DNSZone.objects.filter(pk=kwargs["zone"]) if kwargs.get("zone") else None
        self.job.data = run_reports(zones=zones, log=self.logger).as_dict()


class DigestJob(JobRunner):
    """Create the daily digest notifications for subscribed users."""

    class Meta:
        name = "DNS daily digest"

    def run(self, *args: Any, **kwargs: Any) -> None:
        self.job.data = send_digest(log=self.logger).as_dict()


def enqueue_reports(zone: DNSZone | None = None, *, user: Any = None, immediate: bool = False) -> Any:
    """Enqueue (or with ``immediate`` run synchronously) an evaluation of every zone, or of one zone."""
    kwargs = {"zone": zone.pk} if zone is not None else {}
    return ReportJob.enqueue(user=user, immediate=immediate, **kwargs)


_interval = get_report_settings().interval
if _interval > 0:
    system_job(interval=_interval)(ReportJob)
if plugin_setting("digest_enabled"):
    system_job(interval=DIGEST_INTERVAL)(DigestJob)
